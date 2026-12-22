package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SessionRef 线程安全地持有当前活跃会话与分块确认路由器，采用会话指针与重试代际水位实现真·单飞重连。
type SessionRef struct {
	mu              sync.RWMutex
	baseCtx         context.Context
	sess            *MuxSession
	ackRouter       *ChunkAckRouter
	minFreshAttempt int
	reconnectFn     func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error)
	reconnectMu     sync.Mutex
}

func NewSessionRef(
	sess *MuxSession,
	ackRouter *ChunkAckRouter,
	reconnectFn func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
) *SessionRef {
	return &SessionRef{
		sess:        sess,
		ackRouter:   ackRouter,
		reconnectFn: reconnectFn,
	}
}

func (r *SessionRef) SetBaseContext(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.baseCtx = ctx
	r.mu.Unlock()
}

func (r *SessionRef) Get() (*MuxSession, *ChunkAckRouter) {
	if r == nil {
		return nil, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.sess, r.ackRouter
}

func (r *SessionRef) Session() *MuxSession {
	s, _ := r.Get()
	return s
}

// Swap 原子替换最新重连成功的会话，并异步关闭已失效的旧会话。
func (r *SessionRef) Swap(nextSess *MuxSession, nextRouter *ChunkAckRouter) {
	r.swapWithAttempt(nextSess, nextRouter, 0)
}

func (r *SessionRef) swapWithAttempt(nextSess *MuxSession, nextRouter *ChunkAckRouter, freshAttempt int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	prev := r.sess
	r.sess = nextSess
	r.ackRouter = nextRouter
	r.minFreshAttempt = freshAttempt
	r.mu.Unlock()
	if prev != nil && prev != nextSess {
		go prev.CloseGracefully("会话已切换至新重连通道")
	}
}

// AcquireReconnect 执行基于失败会话指针（CAS 代际比对）的单飞重连：
// 若其他并发协程已完成重连（r.sess != failedSess 且存活），直接 0ms 复用新会话，彻底杜绝并发重复拨号与误杀健康新连接。
func (r *SessionRef) AcquireReconnect(ctx context.Context, failedSess *MuxSession) (*MuxSession, *ChunkAckRouter, error) {
	if r == nil {
		return nil, nil, errUploadReconnectUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	r.reconnectMu.Lock()
	defer r.reconnectMu.Unlock()

	curSess, curRouter := r.Get()
	if curSess != nil && !isSessionClosed(curSess) {
		if failedSess == nil || curSess != failedSess {
			return curSess, curRouter, nil
		}
	}
	return r.reconnectLocked(ctx, failedSess, 1)
}

// AcquireForTransfer 供大文件上传/下载/归档/代码回传流水线获取会话：
// - attempt <= 0 时返回当前健康连接并重置重试代际水位，确保后续第 2/N 次半开闪断必能触发真实重拨；
// - attempt > 0 时若其他并发协程刚完成同代或更高代重连，直接 0ms 单飞复用，否则强制关闭半死旧连接重拨。
func (r *SessionRef) AcquireForTransfer(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
	if r == nil {
		return nil, nil, errUploadReconnectUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	entrySess := r.Session()

	r.reconnectMu.Lock()
	defer r.reconnectMu.Unlock()

	r.mu.Lock()
	curSess := r.sess
	curRouter := r.ackRouter
	freshAttempt := r.minFreshAttempt
	if curSess != nil && !isSessionClosed(curSess) {
		if attempt <= 0 {
			r.minFreshAttempt = 0
			r.mu.Unlock()
			return curSess, curRouter, nil
		}
		if curSess != entrySess || attempt <= freshAttempt {
			r.mu.Unlock()
			return curSess, curRouter, nil
		}
	}
	r.mu.Unlock()
	return r.reconnectLocked(ctx, curSess, max(attempt, 1))
}

func (r *SessionRef) reconnectLocked(callerCtx context.Context, failedSess *MuxSession, attempt int) (*MuxSession, *ChunkAckRouter, error) {
	if r.reconnectFn == nil {
		curSess, curRouter := r.Get()
		if curSess != nil && !isSessionClosed(curSess) {
			return curSess, curRouter, nil
		}
		return nil, nil, errUploadReconnectUnavailable
	}
	if failedSess != nil {
		failedSess.ForceClose(errors.New("会话断线重连切换"))
	}

	r.mu.RLock()
	baseCtx := r.baseCtx
	r.mu.RUnlock()

	// 优先基于协助会话总生命周期派生独立重连超时上下文，防止单个短 HTTP 请求中途取消连累其他并发等待者。
	var dialCtx context.Context
	var cancel context.CancelFunc
	if baseCtx != nil && baseCtx.Err() == nil {
		dialCtx, cancel = context.WithTimeout(baseCtx, 45*time.Second)
	} else {
		dialCtx, cancel = context.WithTimeout(callerCtx, 45*time.Second)
	}
	defer cancel()

	nextSess, nextRouter, err := r.reconnectFn(dialCtx, attempt)
	if err != nil {
		if callerCtx.Err() != nil {
			return nil, nil, callerCtx.Err()
		}
		return nil, nil, err
	}
	r.swapWithAttempt(nextSess, nextRouter, max(attempt, 1))
	return nextSess, nextRouter, nil
}

// uncertainMutationError 标记非幂等请求已写出到网络后遭遇断流或响应超时，严禁自动重放。
type uncertainMutationError struct {
	cause error
}

func (e *uncertainMutationError) Error() string {
	return fmt.Sprintf("指令已发出但连接中断或响应超时（为防重复执行已禁止自动重放，请先核实远端状态）：%v", e.cause)
}

func (e *uncertainMutationError) Unwrap() error { return e.cause }

// callIdempotentWithReconnect 专供纯只读幂等指令（sys.info / fs.list / fs.read / fs.read_lines / fs.search）：
// 断线或超时后安全通过单飞重连恢复会话并自动重试一次。
func callIdempotentWithReconnect(
	ctx context.Context,
	ref *SessionRef,
	method string,
	arg any,
	result any,
	timeout time.Duration,
	onStream func([]byte),
) error {
	sess := ref.Session()
	if sess == nil || isSessionClosed(sess) {
		var rErr error
		sess, _, rErr = ref.AcquireReconnect(ctx, sess)
		if rErr != nil {
			return rErr
		}
	}
	err := sess.CallContext(ctx, method, arg, result, timeout, onStream)
	if err == nil {
		return nil
	}
	if !uploadRPCNeedsReconnect(sess, err) {
		return err
	}
	go sess.ForceClose(err)
	reconnected, _, rErr := ref.AcquireReconnect(ctx, sess)
	if rErr != nil {
		return rErr
	}
	return reconnected.CallContext(ctx, method, arg, result, timeout, onStream)
}

// callMutatingOnce 专供非幂等变更指令（cmd.exec / fs.write / fs.edit / fs.mkdir / fs.move / fs.delete）：
// - 仅当发包前连接已断，或底层明确返回 IsNotSentError(err)（尚未加密写入线路）时才重连发送一次；
// - 一旦报文已进入或完成底层写出后发生超时/断流，绝不自动重放，立即返回状态未决提示。
func callMutatingOnce(
	ctx context.Context,
	ref *SessionRef,
	method string,
	arg any,
	result any,
	timeout time.Duration,
	onStream func([]byte),
) error {
	sess := ref.Session()
	if sess == nil || isSessionClosed(sess) {
		var rErr error
		sess, _, rErr = ref.AcquireReconnect(ctx, sess)
		if rErr != nil {
			return rErr
		}
	}

	err := sess.CallContext(ctx, method, arg, result, timeout, onStream)
	if err == nil {
		return nil
	}
	var remoteErr *rpcRemoteError
	if errors.As(err, &remoteErr) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}

	if IsNotSentError(err) {
		reconnected, _, rErr := ref.AcquireReconnect(ctx, sess)
		if rErr != nil {
			return rErr
		}
		err2 := reconnected.CallContext(ctx, method, arg, result, timeout, onStream)
		if err2 == nil {
			return nil
		}
		if errors.As(err2, &remoteErr) || errors.Is(err2, context.Canceled) || errors.Is(err2, context.DeadlineExceeded) || IsNotSentError(err2) {
			return err2
		}
		go reconnected.ForceClose(err2)
		return &uncertainMutationError{cause: err2}
	}

	go sess.ForceClose(err)
	return &uncertainMutationError{cause: err}
}

type toolParamError struct {
	msg string
}

func (e *toolParamError) Error() string { return e.msg }

type unknownToolError struct {
	name string
}

func (e *unknownToolError) Error() string { return "未知的 MCP 工具名称：" + e.name }

const aiSessionFileName = "ai-session.json"

type AISessionMeta struct {
	ConfiguredRelayURL string
	PeerOS             string
	PeerArch           string
	PeerHostname       string
	Scope              string
	SandboxMode        string
	VirtualRoot        string
	ExecAllowed        bool
	BackupMode         string
	BackupSessionID    string
	BackupGuide        string
	PathRule           string
}

type AISessionDiscoveryFile struct {
	Version            string `json:"version"`
	PID                int    `json:"pid"`
	UpdatedAt          string `json:"updated_at"`
	Addr               string `json:"addr"`
	BaseURL            string `json:"base_url"`
	Token              string `json:"token"`
	MCPURL             string `json:"mcp_url"`
	MCPURLWithToken    string `json:"mcp_url_with_token"`
	Transport          string `json:"transport"`
	ConfiguredRelayURL string `json:"configured_relay_url"`
	PeerOS             string `json:"peer_os"`
	PeerArch           string `json:"peer_arch"`
	PeerHostname       string `json:"peer_hostname"`
	Scope              string `json:"scope"`
	SandboxMode        string `json:"sandbox_mode"`
	VirtualRoot        string `json:"virtual_root"`
	ExecAllowed        bool   `json:"exec_allowed"`
	BackupMode         string `json:"backup_mode,omitempty"`
	BackupSessionID    string `json:"backup_session_id,omitempty"`
	BackupGuide        string `json:"backup_guide,omitempty"`
	PathRule           string `json:"path_rule"`
}

type RelayGuide struct {
	CurrentTransport   string            `json:"current_transport"`
	ConfiguredRelayURL string            `json:"configured_relay_url"`
	UsingCustomRelay   bool              `json:"using_custom_relay"`
	UpgradeRecommended bool              `json:"upgrade_recommended"`
	Recommendation     string            `json:"recommendation"`
	WhenToUse          map[string]string `json:"when_to_use"`
	ServerDeploy       map[string]string `json:"server_deploy"`
	ClientConnect      map[string]string `json:"client_connect"`
	CodeEntrypoints    map[string]string `json:"code_entrypoints"`
}

func buildRelayGuide(transport, configuredRelayURL string) RelayGuide {
	tr := strings.TrimSpace(transport)
	if tr == "" {
		tr = "disconnected"
	}
	relayURL := strings.TrimSpace(configuredRelayURL)
	usingCustom := strings.Contains(tr, "自建") || (relayURL != "" && tr != "disconnected" && !strings.Contains(tr, "直连") && !strings.Contains(tr, "Cloudflare") && !strings.Contains(tr, "MQTT"))
	isLowSpeedBus := strings.Contains(tr, "MQTT") || strings.Contains(tr, "低速")
	upgradeRec := isLowSpeedBus

	var rec string
	switch {
	case tr == "disconnected":
		rec = "当前尚未建立远端会话。默认无需配置中继（自动竞速局域网直连 -> Cloudflare 隧道 -> 内置 3 节点公共 MQTT-TLS 保底）；若处于纯 TCP 443 严苛内网或需跨网满速传大文件，请按 client_connect 配置自建 relay-server。"
	case isLowSpeedBus:
		rec = "当前处于公共 MQTT-TLS 低速保底通道（适合终端命令与轻量文件排查）；若需高带宽大文件/目录传输或更低延迟，建议部署并配置自建 relay-server。"
	case usingCustom:
		rec = "当前已工作在高速自建 WSS/WS 加密中继链路（端到端 X25519 + AES-256-GCM 密文转发）。"
	default:
		rec = "当前链路高速健康（" + tr + "），无需额外配置中继服务器。"
	}

	return RelayGuide{
		CurrentTransport:   tr,
		ConfiguredRelayURL: relayURL,
		UsingCustomRelay:   usingCustom,
		UpgradeRecommended: upgradeRec,
		Recommendation:     rec,
		WhenToUse: map[string]string{
			"zero_config":  "同局域网/VPN 组网直连、常规宽带 Cloudflare 临时隧道（B 端出站 7844 可通）、或跨网轻量协助（双端出站 8883/8886 走内置公共 MQTT-TLS 保底），开箱零参数直接使用。",
			"custom_relay": "① 当前落入公共 MQTT-TLS 低速保底通道但需高速传大文件；② 严苛企业内网封禁 7844 与 8883/8886、仅放行出站 TCP 443（或仅能走 HTTP 代理出网）；③ 私有化鉴权合规要求。",
		},
		ServerDeploy: map[string]string{
			"binary":         "Linux 直接运行 bin/relay-server/linux-amd64/relay-server（或 linux-arm64）；其他平台在 源码/ 目录执行 CGO_ENABLED=0 go build -trimpath -ldflags=\"-s -w\" -o relay-server ./cmd/relay-server",
			"domain_tls_443": "./relay-server --listen :443 --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem --token <SECRET> （需受信任域名证书如 Let's Encrypt；若前置 Caddy/Nginx 反代，请改监听 127.0.0.1:8080 并加 --trusted-proxy 127.0.0.1/32,::1/128）",
			"plain_ip_ws":    "./relay-server --listen :8080 --token <SECRET> （无域名纯公网 IP 方案，客户端接 http://<IP>:8080；切勿使用未导入系统根证书库的自签名 https:// 证书；内层仍有 X25519+AES-256-GCM 端到端加密防窃听）",
			"cost_guard":     "安全默认必须配 --token（或 ASSIST_RELAY_TOKEN；仅测试免密需显式加 --allow-open）；按量付费云服务器建议加 --max-active-per-ip 16 --max-room-mbps 50 --max-room-gb 20 防止盗刷流量爆账单",
			"health_check":   "curl -fsSL http(s)://<host>:<port>/healthz 返回 200 ok",
		},
		ClientConnect: map[string]string{
			"url_config":          "通过 CLI 参数 --relay http(s)://<host>:<port> 或环境变量 ASSIST_RELAY_URL 指定（纯基础地址，严禁带 ?查询参数 或 #片段）。",
			"auth_token_rule":     "若服务端启用了 --token，客户端无 --relay-token CLI 参数，必须且只能通过环境变量 ASSIST_RELAY_TOKEN=<SECRET> 传入！",
			"single_vs_dual_side": "服务端开启 --allow-open 免密且公网 8883/8886 未封禁时，仅 B 端带 --relay 即可通过加密信标自动引导 A 端接入；若启用了 --token（默认强制推荐）或封禁了 8883/8886，A/B 双端均须配置相同 ASSIST_RELAY_URL 与 ASSIST_RELAY_TOKEN。",
			"corp_proxy":          "支持企业代理穿透：设置 HTTPS_PROXY / HTTP_PROXY，并务必同时设置 NO_PROXY=127.0.0.1,localhost 防止本机 AI 回环接口误走代理。",
			"windows_powershell":  "$env:ASSIST_RELAY_URL='https://relay.example.com'; $env:ASSIST_RELAY_TOKEN='<SECRET>'; .\\assist-windows.bat",
			"windows_cmd":         "set \"ASSIST_RELAY_URL=https://relay.example.com\" && set \"ASSIST_RELAY_TOKEN=<SECRET>\" && assist-windows.bat",
			"linux_sh":            "ASSIST_RELAY_URL='https://relay.example.com' ASSIST_RELAY_TOKEN='<SECRET>' ./assist-linux.sh",
		},
		CodeEntrypoints: map[string]string{
			"builtin_default_config": "源码/relay_config.go -> BuiltinDefaultRelayURL / BuiltinDefaultRelayToken（后续固化默认中继地址与令牌的唯一单点修改处，重编译即可免传环境变量打包分发）",
			"cli_flag_and_runtime":   "源码/main.go -> ResolveEffectiveRelayURL(--relay > ASSIST_RELAY_URL > BuiltinDefaultRelayURL) 注入 RuntimePaths.RelayURL",
			"client_ws_dialer":       "源码/relay_client.go -> dialRendezvousRelay() 拼接 /relay/<RendezvousID>/{a|b}、通过 ResolveEffectiveRelayToken() 注入 X-Relay-Token 并校验 RA05READY 就绪帧",
			"transport_race_engine":  "源码/connector.go -> HostEndpoint.acceptRelayLoop() (B 端常驻挂起) 与 ConnectByKey() startRelay (A 端多路并行竞速 + PeerBeacon.RelayURL 自动下发)",
			"proxy_and_ws_upgrade":   "源码/internal/ws/ws.go -> DialWithHeaders() 支持 HTTP_PROXY/HTTPS_PROXY CONNECT 企业代理穿透与 TLS/WS 升级",
			"relay_server_daemon":    "源码/cmd/relay-server/main.go -> 零依赖中继服务端（强制 Token/--allow-open、--trusted-proxy XFF 解析、单 IP 挂起/活跃上限、单房间 Mbps/GiB 流量熔断与脱敏元数据日志）",
		},
	}
}

func buildAISessionMeta(relayURL string, grant AccessGrant) AISessionMeta {
	sbMode := grant.SysInfo.SandboxMode
	vRoot := grant.SysInfo.VirtualRoot
	pRule := grant.SysInfo.PathRule
	if sbMode == "" {
		full := grant.SysInfo.ExecAllowed || strings.HasPrefix(grant.Scope, "全部可查") || strings.HasPrefix(grant.Scope, "全量开放")
		sbMode, vRoot, pRule = describePathContract(full, grant.SysInfo.OS)
	}
	bMode := grant.SysInfo.BackupMode
	bGuide := grant.SysInfo.BackupGuide
	if bMode != "" && bGuide == "" {
		bGuide = describeBackupGuide(bMode)
	}
	return AISessionMeta{
		ConfiguredRelayURL: strings.TrimSpace(relayURL),
		PeerOS:             grant.SysInfo.OS,
		PeerArch:           grant.SysInfo.Arch,
		PeerHostname:       grant.SysInfo.Hostname,
		Scope:              grant.Scope,
		SandboxMode:        sbMode,
		VirtualRoot:        vRoot,
		ExecAllowed:        grant.SysInfo.ExecAllowed,
		BackupMode:         bMode,
		BackupSessionID:    grant.SysInfo.BackupSessionID,
		BackupGuide:        bGuide,
		PathRule:           pRule,
	}
}

// AIServer 为 A 端本机 AI 助手/自动化脚本提供统一本地回环操控网关与原生 MCP 服务（仅绑 127.0.0.1，防跨站劫持）。
type AIServer struct {
	Addr            string
	Token           string
	httpSrv         *http.Server
	ln              net.Listener
	ref             *SessionRef
	audit           *AuditLogger
	projectWorkDir  string
	sessionFilePath string

	metaMu          sync.RWMutex
	meta            AISessionMeta
	metaInitialized bool

	activityMu sync.RWMutex
	onActivity func(source, tool, target string, dur time.Duration, err error)
}

func StartAIServer(ctx context.Context, sess *MuxSession, ackRouter *ChunkAckRouter, audit *AuditLogger) (*AIServer, error) {
	ref := NewSessionRef(sess, ackRouter, nil)
	ref.SetBaseContext(ctx)
	return StartAIServerWithRef(ctx, ref, audit)
}

func StartAIServerWithRef(ctx context.Context, ref *SessionRef, audit *AuditLogger) (*AIServer, error) {
	return startAIServer(ctx, ref, audit, "")
}

func startAIServer(ctx context.Context, ref *SessionRef, audit *AuditLogger, projectWorkDir string) (*AIServer, error) {
	return startAIServerInternal(ctx, ref, audit, projectWorkDir, AISessionMeta{}, false)
}

func startAIServerWithMeta(ctx context.Context, ref *SessionRef, audit *AuditLogger, projectWorkDir string, meta AISessionMeta) (*AIServer, error) {
	return startAIServerInternal(ctx, ref, audit, projectWorkDir, meta, true)
}

func startAIServerInternal(ctx context.Context, ref *SessionRef, audit *AuditLogger, projectWorkDir string, meta AISessionMeta, hasMeta bool) (*AIServer, error) {
	if ref != nil {
		ref.SetBaseContext(ctx)
	}
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(secret[:])

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("启动本机 AI 接口失败：%w", err)
	}
	addr := ln.Addr().String()

	var sessFile string
	if strings.TrimSpace(projectWorkDir) != "" {
		sessFile = filepath.Join(projectWorkDir, aiSessionFileName)
	}

	ai := &AIServer{
		Addr:            addr,
		Token:           token,
		ln:              ln,
		ref:             ref,
		audit:           audit,
		projectWorkDir:  projectWorkDir,
		sessionFilePath: sessFile,
		meta:            meta,
		metaInitialized: hasMeta,
	}

	srv := &http.Server{
		Handler:           ai.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       30 * time.Second,
	}
	ai.httpSrv = srv

	if sessFile != "" {
		_ = ai.persistSessionFile()
	}

	go func() {
		<-ctx.Done()
		_ = ai.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return ai, nil
}

func (a *AIServer) currentTransport() string {
	if a != nil && a.ref != nil {
		if s := a.ref.Session(); s != nil && !isSessionClosed(s) {
			return s.TransportDesc()
		}
	}
	return "disconnected"
}

func (a *AIServer) UpdateSessionMeta(meta AISessionMeta) {
	if a == nil {
		return
	}
	a.metaMu.Lock()
	if meta.ConfiguredRelayURL == "" && a.meta.ConfiguredRelayURL != "" {
		meta.ConfiguredRelayURL = a.meta.ConfiguredRelayURL
	}
	a.meta = meta
	a.metaInitialized = true
	a.metaMu.Unlock()
	_ = a.persistSessionFile()
}

func (a *AIServer) snapshotMeta(ctx context.Context) AISessionMeta {
	if a == nil {
		return AISessionMeta{}
	}
	a.metaMu.RLock()
	m := a.meta
	inited := a.metaInitialized
	a.metaMu.RUnlock()
	if inited {
		return m
	}
	if a.ref != nil {
		if s := a.ref.Session(); s != nil && !isSessionClosed(s) {
			probeCtx := ctx
			if probeCtx == nil {
				probeCtx = context.Background()
			}
			var info SysInfoReply
			if err := s.CallContext(probeCtx, "sys.info", nil, &info, 3*time.Second, nil); err == nil {
				sbMode := info.SandboxMode
				vRoot := info.VirtualRoot
				pRule := info.PathRule
				if sbMode == "" {
					full := info.ExecAllowed || strings.HasPrefix(info.Scope, "全部可查") || strings.HasPrefix(info.Scope, "全量开放")
					sbMode, vRoot, pRule = describePathContract(full, info.OS)
				}
				bGuide := info.BackupGuide
				if info.BackupMode != "" && bGuide == "" {
					bGuide = describeBackupGuide(info.BackupMode)
				}
				probed := AISessionMeta{
					ConfiguredRelayURL: m.ConfiguredRelayURL,
					PeerOS:             info.OS,
					PeerArch:           info.Arch,
					PeerHostname:       info.Hostname,
					Scope:              info.Scope,
					SandboxMode:        sbMode,
					VirtualRoot:        vRoot,
					ExecAllowed:        info.ExecAllowed,
					BackupMode:         info.BackupMode,
					BackupSessionID:    info.BackupSessionID,
					BackupGuide:        bGuide,
					PathRule:           pRule,
				}
				a.metaMu.Lock()
				if !a.metaInitialized {
					a.meta = probed
					a.metaInitialized = true
				}
				cur := a.meta
				a.metaMu.Unlock()
				return cur
			}
		}
	}
	return m
}

func (a *AIServer) buildDiscoveryRecord(ctx context.Context) AISessionDiscoveryFile {
	m := a.snapshotMeta(ctx)
	return AISessionDiscoveryFile{
		Version:            AppVersion,
		PID:                os.Getpid(),
		UpdatedAt:          time.Now().Format(time.RFC3339),
		Addr:               a.Addr,
		BaseURL:            "http://" + a.Addr,
		Token:              a.Token,
		MCPURL:             "http://" + a.Addr + "/mcp",
		MCPURLWithToken:    a.MCPURL(),
		Transport:          a.currentTransport(),
		ConfiguredRelayURL: m.ConfiguredRelayURL,
		PeerOS:             m.PeerOS,
		PeerArch:           m.PeerArch,
		PeerHostname:       m.PeerHostname,
		Scope:              m.Scope,
		SandboxMode:        m.SandboxMode,
		VirtualRoot:        m.VirtualRoot,
		ExecAllowed:        m.ExecAllowed,
		BackupMode:         m.BackupMode,
		BackupSessionID:    m.BackupSessionID,
		BackupGuide:        m.BackupGuide,
		PathRule:           m.PathRule,
	}
}

func (a *AIServer) persistSessionFile() error {
	if a == nil || a.sessionFilePath == "" {
		return nil
	}
	dir := filepath.Dir(a.sessionFilePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	rec := a.buildDiscoveryRecord(context.Background())
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rec); err != nil {
		return err
	}
	tf, err := os.CreateTemp(dir, ".ai-session-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tf.Name()
	_ = tf.Chmod(0600)
	_, wErr := tf.Write(buf.Bytes())
	sErr := tf.Sync()
	cErr := tf.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = os.Remove(tmpName)
		return errors.Join(wErr, sErr, cErr)
	}
	if rErr := os.Rename(tmpName, a.sessionFilePath); rErr != nil {
		_ = os.Remove(tmpName)
		return rErr
	}
	return nil
}

func (a *AIServer) removeSessionFileIfOwned() {
	if a == nil || a.sessionFilePath == "" {
		return
	}
	raw, err := os.ReadFile(a.sessionFilePath)
	if err != nil {
		return
	}
	var rec AISessionDiscoveryFile
	if json.Unmarshal(trimJSONBytes(raw), &rec) == nil && rec.Token != "" && rec.Token != a.Token {
		return
	}
	_ = os.Remove(a.sessionFilePath)
}

func (a *AIServer) SetActivityHook(fn func(source, tool, target string, dur time.Duration, err error)) {
	if a == nil {
		return
	}
	a.activityMu.Lock()
	a.onActivity = fn
	a.activityMu.Unlock()
}

func (a *AIServer) notifyActivity(source, tool, target string, mutating bool, dur time.Duration, err error) {
	if a == nil {
		return
	}
	if a.audit != nil {
		detail := fmt.Sprintf("耗时=%dms", dur.Milliseconds())
		if err != nil {
			detail += " | 错误: " + err.Error()
		}
		a.audit.Record(source, tool, target, detail, err == nil, nil)
	}
	if !mutating && err == nil {
		return
	}
	a.activityMu.RLock()
	fn := a.onActivity
	a.activityMu.RUnlock()
	if fn != nil {
		fn(source, tool, target, dur, err)
	}
}

func (a *AIServer) Close() error {
	if a == nil || a.httpSrv == nil {
		return nil
	}
	a.removeSessionFileIfOwned()
	_ = a.httpSrv.Close()
	return a.ln.Close()
}

func (a *AIServer) MCPURL() string {
	if a == nil {
		return ""
	}
	return "http://" + a.Addr + "/mcp/" + a.Token
}

func (a *AIServer) QuickPromptForAI() string {
	m := a.snapshotMeta(context.Background())
	toolsSummary := "bootstrap、sysinfo、backup_tx[写/执行命令前预锁事务基线]、list_files、read_file、read_lines、search_files、write_file[文本必须用text字段]、edit_file[带expected_sha256/expect_unique]、mkdir、move_path、delete_path"
	if m.ExecAllowed {
		toolsSummary += "、exec_command[支持backup_paths]"
	}
	toolsSummary += "、upload_file/download_file、upload_dir/download_dir、pull_project[需在操控台手动回传]"
	pathHint := m.PathRule
	if pathHint == "" {
		pathHint = "先调用 bootstrap 查看当前沙箱路径规则与根目录文件。"
	}
	return fmt.Sprintf(
		"你可通过本机「终端远程协助 v%s」接管远端设备 B：① 免配 CLI 直通车直接运行 `remote-assist --ai`（或 `.\\assist-windows.bat --ai` / `./assist-linux.sh --ai`，自动读取 ai-session.json 输出环境、备份策略与中继指南，支持 `--ai ls/read/grep/tx/edit/write/exec`）；② IDE 永久免改配置挂载 `remote-assist --mcp-stdio`，或用本次会话 HTTP MCP URL=%s ；③ HTTP REST 先请求 GET http://%s/v1/bootstrap （Header: Authorization: Bearer %s，Host 必须为 %s 禁写 localhost）。支持工具：%s。路径规则：%s",
		AppVersion, a.MCPURL(), a.Addr, a.Token, a.Addr, toolsSummary, pathHint,
	)
}

func clearHTTPWriteDeadline(w http.ResponseWriter) {
	if w == nil {
		return
	}
	if rc := http.NewResponseController(w); rc != nil {
		if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			_ = err
		}
	}
}

func isRemoteNotFoundMessage(msg string) bool {
	return strings.Contains(msg, "文件不存在") ||
		strings.Contains(msg, "目录不存在") ||
		strings.Contains(msg, "路径不存在") ||
		strings.Contains(msg, "待打包目标不存在") ||
		strings.Contains(msg, "命令工作目录不存在") ||
		strings.Contains(msg, "本地目录不存在")
}

func isRemoteForbiddenMessage(msg string) bool {
	if strings.Contains(msg, "path 禁止携带宿主机绝对路径前缀") {
		return false
	}
	return strings.Contains(msg, "单文件夹受限模式") ||
		strings.Contains(msg, "禁止远程命令") ||
		strings.Contains(msg, "禁止执行命令") ||
		strings.Contains(msg, "禁止越出授权根目录") ||
		strings.Contains(msg, "禁止访问或修改被操控端") ||
		strings.Contains(msg, "大文件接收专线") ||
		strings.Contains(msg, "尚未同意连接") ||
		strings.Contains(msg, "尚未授权") ||
		strings.Contains(msg, "无权限访问")
}

func classifyRPCErrorStatus(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var pErr *toolParamError
	if errors.As(err, &pErr) {
		return http.StatusBadRequest
	}
	if errors.Is(err, ErrTransferReconnectDenied) || errors.Is(err, errAssistWorkDirProtected) || errors.Is(err, fs.ErrPermission) {
		return http.StatusForbidden
	}
	if errors.Is(err, fs.ErrNotExist) {
		return http.StatusNotFound
	}
	var remoteErr *rpcRemoteError
	if errors.As(err, &remoteErr) {
		msg := remoteErr.Error()
		if isRemoteForbiddenMessage(msg) {
			return http.StatusForbidden
		}
		if isRemoteNotFoundMessage(msg) {
			return http.StatusNotFound
		}
		return http.StatusBadRequest
	}
	if isRemoteNotFoundMessage(err.Error()) {
		return http.StatusNotFound
	}
	var uncertain *uncertainMutationError
	if errors.As(err, &uncertain) {
		if errors.Is(err, errRPCResponseTimeout) || errors.Is(err, context.DeadlineExceeded) {
			return http.StatusGatewayTimeout
		}
		return http.StatusBadGateway
	}
	if errors.Is(err, errRPCResponseTimeout) || errors.Is(err, errDownloadHashTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	var sendErr *rpcSendError
	if errors.As(err, &sendErr) || errors.Is(err, errUploadReconnectUnavailable) || IsNotSentError(err) {
		return http.StatusBadGateway
	}
	return http.StatusBadGateway
}

func writeRPCError(w http.ResponseWriter, err error) {
	writeJSON(w, classifyRPCErrorStatus(err), map[string]any{"error": err.Error()})
}

func (a *AIServer) checkLocalHostAndOrigin(w http.ResponseWriter, r *http.Request) bool {
	if len(r.Header.Values("Origin")) > 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "仅允许本机进程直接调用，拒绝携带 Origin 请求头的浏览器跨源请求",
		})
		return false
	}
	if r.Host != a.Addr {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": fmt.Sprintf("Host 请求头不匹配（当前为 %q，要求严格为 %q）：请将 localhost 改为 127.0.0.1（即请求 http://%s）", r.Host, a.Addr, a.Addr),
		})
		return false
	}
	return true
}

func (a *AIServer) buildBootstrapPayload(ctx context.Context) map[string]any {
	m := a.snapshotMeta(ctx)
	transport := a.currentTransport()

	payload := map[string]any{
		"active":               true,
		"version":              AppVersion,
		"base_url":             "http://" + a.Addr,
		"bootstrap_url":        "http://" + a.Addr + "/v1/bootstrap",
		"help_url":             "http://" + a.Addr + "/v1/help",
		"mcp_url":              "http://" + a.Addr + "/mcp",
		"mcp_url_with_token":   a.MCPURL(),
		"mcp_stdio_bridge":     "remote-assist --mcp-stdio",
		"transport":            transport,
		"configured_relay_url": m.ConfiguredRelayURL,
		"peer_os":              m.PeerOS,
		"peer_arch":            m.PeerArch,
		"peer_hostname":        m.PeerHostname,
		"scope":                m.Scope,
		"sandbox_mode":         m.SandboxMode,
		"virtual_root":         m.VirtualRoot,
		"exec_allowed":         m.ExecAllowed,
		"backup_mode":          m.BackupMode,
		"backup_session_id":    m.BackupSessionID,
		"backup_guide":         m.BackupGuide,
		"path_rule":            m.PathRule,
		"recommended_workflow": []string{
			"1. 先查看本响应中的 sandbox_mode、exec_allowed、backup_mode、backup_guide、path_rule、sysinfo 与 root_files，切勿违背路径规则拼接宿主机路径。",
			"2. 搜索代码用 search_files，阅读文本用 read_lines（自动返回 <=32MiB 全文件 sha256）。",
			"3. 在全盘开放模式下，执行任何可能修改/覆盖/删除文件的 exec_command 命令或批量大改前，先调用 backup_tx(action=\"prepare\", paths=[...]) 或在 exec_command 中传 backup_paths=[...] 锁定初版事务基线（同一文件重复修改零重复备份）。",
			"4. 修改已有文件优先用 edit_file（带 expected_sha256 与 expect_unique=true）；新建或覆盖文件用 write_file 且文本字段名必须为 \"text\"（严禁误传 \"content\"）。",
			"5. 若当前链路为低速 MQTT-TLS 保底通道或处于纯 TCP 443 内网，请参考 relay_guide 配置自建 relay-server（固化入口见 relay_guide.code_entrypoints）。",
		},
		"cli_shortcuts": []string{
			"remote-assist --ai",
			"remote-assist --ai ls .",
			"remote-assist --ai read <path> 1 120",
			"remote-assist --ai grep <query> .",
			"remote-assist --ai tx <path1> [path2...] --note \"修改前事务留底\"",
			"remote-assist --ai edit <path> <target> <replacement>",
			"remote-assist --ai write <path> <text>",
			"remote-assist --ai exec --backup <path> <command>",
			"remote-assist --ai call <tool_name> '<json_args>'",
		},
		"relay_guide": buildRelayGuide(transport, m.ConfiguredRelayURL),
	}

	var probeErrors []string
	var sysOut SysInfoReply
	if err := callIdempotentWithReconnect(ctx, a.ref, "sys.info", nil, &sysOut, 10*time.Second, nil); err == nil {
		payload["sysinfo"] = sysOut
		payload["peer_os"] = sysOut.OS
		payload["peer_arch"] = sysOut.Arch
		payload["peer_hostname"] = sysOut.Hostname
		payload["scope"] = sysOut.Scope
		payload["sandbox_mode"] = sysOut.SandboxMode
		payload["virtual_root"] = sysOut.VirtualRoot
		payload["exec_allowed"] = sysOut.ExecAllowed
		payload["backup_mode"] = sysOut.BackupMode
		payload["backup_session_id"] = sysOut.BackupSessionID
		payload["backup_guide"] = sysOut.BackupGuide
		payload["path_rule"] = sysOut.PathRule
	} else {
		probeErrors = append(probeErrors, "sysinfo: "+err.Error())
	}

	var listOut ListReply
	if err := callIdempotentWithReconnect(ctx, a.ref, "fs.list", map[string]any{"path": ".", "offset": 0, "limit": 50}, &listOut, 10*time.Second, nil); err == nil {
		payload["root_files"] = listOut
	} else {
		probeErrors = append(probeErrors, "root_files: "+err.Error())
	}
	if len(probeErrors) > 0 {
		payload["probe_warnings"] = probeErrors
	}
	return payload
}

func (a *AIServer) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if !a.checkLocalHostAndOrigin(w, r) {
			return
		}

		// 原生 MCP JSON-RPC 2.0 端点（支持 Bearer Token 头或免配头路径 /mcp/<token>）
		if r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/") {
			a.handleMCPHTTP(w, r)
			return
		}

		auth := r.Header.Get("Authorization")
		expected := "Bearer " + a.Token
		if subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "缺少或无效的 Bearer 令牌",
				"hint":  "本机免令牌一键接入请直接运行 `remote-assist --ai`（或 `.\\assist-windows.bat --ai` / `./assist-linux.sh --ai`），或在 IDE 中配置永久桥接 `remote-assist --mcp-stdio`；如需手动 HTTP 调用，请在 A 端操控台输入 `ai` 获取当前会话 Bearer 令牌并请求 GET /v1/bootstrap。",
			})
			return
		}

		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case "/", "/v1", "/v1/bootstrap":
				writeJSON(w, http.StatusOK, a.buildBootstrapPayload(r.Context()))
				return
			case "/v1/help":
				m := a.snapshotMeta(r.Context())
				transport := a.currentTransport()
				endpoints := map[string]string{
					"POST /mcp":                     "原生 MCP (Model Context Protocol) JSON-RPC 2.0 入口（亦可用免配头地址 POST /mcp/<token>，或永久免改配置运行 remote-assist --mcp-stdio）",
					"GET  /v1/bootstrap":            "一键获取远端系统体征、沙箱路径规则、根目录前 50 项文件与自建中继配置指南（GET / 与 GET /v1 同效）",
					"GET  /v1/help":                 "获取所有可用 AI 操控接口说明与参数格式",
					"POST /v1/sysinfo":              `{} -> 获取远端 B 的系统、架构、盘符容量、实时 CPU%、可用内存、磁盘空间、负载、backup_mode、sandbox_mode、path_rule 及授权范围`,
					"POST /v1/backup/tx":            `{"action":"prepare","paths":["C:/app/conf.yaml"],"note":"更新配置前留底"} 或 {"action":"status"} -> AI 写前/执行命令前预锁事务备份基线或查询备份池状态`,
					"POST /v1/files/list":           `{"path":".","offset":0,"limit":100} -> 列出目录（单目录沙箱下严禁拼接 default_dir 宿主机前缀）`,
					"POST /v1/files/read":           `{"path":"a.log","offset":0,"length":262144} -> 分段读取文件（自动保护中文 UTF-8 边界，二进制返回 b64）`,
					"POST /v1/files/read_lines":     `{"path":"main.go","start_line":1,"end_line":200} -> 按行号区间流式读取文本并返回 <=32MiB 全文件 SHA-256`,
					"POST /v1/files/search":         `{"path":".","query":"panic","is_regex":false,"case_sensitive":false,"max_results":100} -> 沙箱内安全检索文件内容`,
					"POST /v1/files/write":          `{"path":"a.txt","text":"hello"} 或 {"path":"a.bin","b64":"...","offset":0,"truncate":true} -> 创建/覆盖/续写文件（文本字段必须为 text，严禁写 content）`,
					"POST /v1/files/edit":           `{"path":"conf.yaml","target":"old","replacement":"new","replace_all":false,"expect_unique":true,"expected_sha256":"..."} -> 带乐观锁与唯一性保护的流式文件编辑`,
					"POST /v1/files/mkdir":          `{"path":"dir/sub"} -> 递归创建文件夹`,
					"POST /v1/files/move":           `{"src":"a.txt","dst":"b.txt"} -> 移动或重命名文件/文件夹`,
					"POST /v1/files/delete":         `{"path":"tmp.txt","recursive":false} -> 删除文件或文件夹`,
					"POST /v1/exec":                 `{"command":"whoami","work_dir":"","timeout_sec":60,"raw_output":false,"backup_paths":[]} -> 在 B 端执行远程命令（仅 exec_allowed=true 可用，建议对将改动的文件传 backup_paths 预留底）`,
					"POST /v1/transfer/upload":      `{"local_path":"C:/big.iso","remote_path":"big.iso"} -> 分块校验断点续传上传大文件到 B`,
					"POST /v1/transfer/download":    `{"remote_path":"logs.bin","local_path":"./logs.bin"} -> 单句柄二进制流校验下载文件到 A 本地`,
					"POST /v1/archive/upload_dir":   `{"local_dir":"./src","remote_dir":"app/src"} -> 将本地目录安全打包为 tar.gz 上传并在 B 端防逃逸解包`,
					"POST /v1/archive/download_dir": `{"remote_dir":"logs","local_dir":"./pulled_logs"} -> 将 B 端目录安全打包为 tar.gz 下载到 A 本地解包`,
					"POST /v1/projects/pull":        `{"remote_dir":"app/src"} -> 创建可在终端 project 菜单继续编辑、手动确认回传的本机工作副本`,
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"base_url":           "http://" + a.Addr,
					"bootstrap_url":      "http://" + a.Addr + "/v1/bootstrap",
					"mcp_url":            "http://" + a.Addr + "/mcp",
					"mcp_url_with_token": a.MCPURL(),
					"transport":          transport,
					"sandbox_mode":       m.SandboxMode,
					"virtual_root":       m.VirtualRoot,
					"exec_allowed":       m.ExecAllowed,
					"backup_mode":        m.BackupMode,
					"backup_guide":       m.BackupGuide,
					"path_rule":          m.PathRule,
					"relay_guide":        buildRelayGuide(transport, m.ConfiguredRelayURL),
					"endpoints":          endpoints,
				})
				return
			default:
				writeJSON(w, http.StatusNotFound, map[string]any{
					"error": "未知 GET 接口路径，请请求 GET /v1/bootstrap 或 GET /v1/help 查看支持列表",
				})
				return
			}
		}

		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "除 GET /v1/bootstrap 与 GET /v1/help 外，其余接口均请使用 POST JSON 调用"})
			return
		}

		rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		if err != nil {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "单次 HTTP JSON 请求体超过 8 MiB，大文件请调用 /v1/transfer/upload"})
			return
		}
		rawBody = trimJSONBytes(rawBody)
		if len(rawBody) == 0 {
			rawBody = []byte("{}")
		}

		a.dispatchPost(w, r, rawBody)
	})
}

var restRouteToTool = map[string]string{
	"/v1/bootstrap":            "bootstrap",
	"/v1/sysinfo":              "sysinfo",
	"/v1/backup/tx":            "backup_tx",
	"/v1/files/list":           "list_files",
	"/v1/files/read":           "read_file",
	"/v1/files/read_lines":     "read_lines",
	"/v1/files/search":         "search_files",
	"/v1/files/write":          "write_file",
	"/v1/files/edit":           "edit_file",
	"/v1/files/mkdir":          "mkdir",
	"/v1/files/move":           "move_path",
	"/v1/files/delete":         "delete_path",
	"/v1/exec":                 "exec_command",
	"/v1/transfer/upload":      "upload_file",
	"/v1/transfer/download":    "download_file",
	"/v1/archive/upload_dir":   "upload_dir",
	"/v1/archive/download_dir": "download_dir",
	"/v1/projects/pull":        "pull_project",
}

func trimUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
}

func trimJSONBytes(b []byte) []byte {
	for {
		b = bytes.TrimSpace(b)
		next := trimUTF8BOM(b)
		if len(next) == len(b) {
			return b
		}
		b = next
	}
}

func decodeStrictToolArgs(toolName string, rawArgs []byte, dst any) error {
	trimmed := trimJSONBytes(rawArgs)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		msg := err.Error()
		const unkPrefix = "json: unknown field "
		if strings.HasPrefix(msg, unkPrefix) {
			field := strings.TrimSpace(strings.TrimPrefix(msg, unkPrefix))
			if toolName == "write_file" && field == `"content"` {
				return &toolParamError{msg: `write_file 不支持字段 "content"，请将文本字段名改为 "text"（二进制请用 "b64"）`}
			}
			return &toolParamError{msg: fmt.Sprintf("%s 参数包含未知字段 %s，请核对工具 Schema 支持的字段名", toolName, field)}
		}
		return &toolParamError{msg: "JSON 参数格式或字段类型无效：" + msg}
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return &toolParamError{msg: "JSON 参数体包含多余的尾部数据"}
	}
	return nil
}

func (a *AIServer) dispatchPost(w http.ResponseWriter, r *http.Request, rawBody []byte) {
	toolName, ok := restRouteToTool[r.URL.Path]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未知接口路径，请请求 GET /v1/bootstrap 或 GET /v1/help 查看支持列表"})
		return
	}
	res, err := a.executeUnifiedTool(r.Context(), w, "A-AI", toolName, rawBody)
	if err != nil {
		writeRPCError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// executeUnifiedTool 统一承载 REST /v1/* 与 MCP tools/call 全部 16 项工具的参数解析、远端调用、事后真实审计与终端协同反馈。
func (a *AIServer) executeUnifiedTool(
	ctx context.Context,
	w http.ResponseWriter,
	source string,
	toolName string,
	rawArgs []byte,
) (res any, err error) {
	t0 := time.Now()
	var target string
	var mutating bool

	defer func() {
		var unk *unknownToolError
		if !errors.As(err, &unk) {
			a.notifyActivity(source, toolName, target, mutating, time.Since(t0), err)
		}
	}()

	switch toolName {
	case "bootstrap":
		var in struct{}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		return a.buildBootstrapPayload(ctx), nil

	case "sysinfo":
		var in struct{}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		var out SysInfoReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "sys.info", nil, &out, 15*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "backup_tx":
		clearHTTPWriteDeadline(w)
		var in BackupTxRequest
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		act := strings.ToLower(strings.TrimSpace(in.Action))
		if act == "" {
			if len(in.Paths) > 0 {
				act = "prepare"
			} else {
				act = "status"
			}
		}
		if act != "prepare" && act != "status" {
			return nil, &toolParamError{msg: `backup_tx 的 action 仅支持 "prepare" 或 "status"`}
		}
		if act == "prepare" && len(in.Paths) == 0 {
			return nil, &toolParamError{msg: `backup_tx action="prepare" 必须提供非空的 paths 数组`}
		}
		in.Action = act
		if act == "prepare" {
			mutating = true
			target = strings.Join(in.Paths, ", ")
		} else {
			target = "status"
		}
		var out BackupTxReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "backup.tx", in, &out, 60*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "list_files":
		var in struct {
			Path   string `json:"path"`
			Offset int    `json:"offset"`
			Limit  int    `json:"limit"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			in.Path = "."
		}
		target = in.Path
		var out ListReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "fs.list", in, &out, 20*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "read_file":
		var in struct {
			Path   string `json:"path"`
			Offset int64  `json:"offset"`
			Length int    `json:"length"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			return nil, &toolParamError{msg: "必须提供有效的 path 参数"}
		}
		target = in.Path
		var out ReadReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "fs.read", map[string]any{
			"path":      in.Path,
			"offset":    in.Offset,
			"length":    in.Length,
			"utf8_safe": true,
		}, &out, 30*time.Second, nil); err != nil {
			return nil, err
		}
		resp := map[string]any{
			"path":        out.Path,
			"offset":      out.Offset,
			"next_offset": out.NextOff,
			"size":        out.Size,
			"done":        out.Done,
			"is_binary":   out.IsBinary,
		}
		if out.Text != nil {
			resp["text"] = *out.Text
		} else {
			resp["b64"] = base64.StdEncoding.EncodeToString(out.Data)
		}
		return resp, nil

	case "read_lines":
		var in ReadLinesRequest
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			return nil, &toolParamError{msg: "必须提供有效的 path 参数"}
		}
		target = in.Path
		var out ReadLinesReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "fs.read_lines", in, &out, 30*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "search_files":
		clearHTTPWriteDeadline(w)
		var in SearchRequest
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Query) == "" {
			return nil, &toolParamError{msg: "必须提供非空的 query 检索词"}
		}
		if strings.TrimSpace(in.Path) == "" {
			in.Path = "."
		}
		target = in.Path + " (" + in.Query + ")"
		var out SearchReply
		if err = callIdempotentWithReconnect(ctx, a.ref, "fs.search", in, &out, 60*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "write_file":
		mutating = true
		var in struct {
			Path     string  `json:"path"`
			Text     *string `json:"text"`
			B64      *string `json:"b64"`
			Offset   int64   `json:"offset"`
			Truncate *bool   `json:"truncate"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			return nil, &toolParamError{msg: "必须提供有效的 path 参数"}
		}
		if in.Text != nil && in.B64 != nil {
			return nil, &toolParamError{msg: `write_file 的 "text" 与 "b64" 字段只能二选一，请勿同时传入`}
		}
		if in.Text == nil && in.B64 == nil {
			return nil, &toolParamError{msg: `write_file 必须显式提供 "text"（如需创建 0 字节空文件请显式传 "text":""）或 "b64" 字段，已拒绝缺省覆写以防误清空原文件`}
		}
		target = in.Path
		var data []byte
		if in.Text != nil {
			data = []byte(*in.Text)
		} else {
			dec, dErr := base64.StdEncoding.DecodeString(*in.B64)
			if dErr != nil {
				return nil, &toolParamError{msg: "b64 Base64 解码失败"}
			}
			data = dec
		}
		trunc := true
		if in.Truncate != nil {
			trunc = *in.Truncate
		}
		var out map[string]any
		if err = callMutatingOnce(ctx, a.ref, "fs.write", map[string]any{
			"path":     in.Path,
			"data":     data,
			"offset":   in.Offset,
			"truncate": trunc,
		}, &out, 45*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "edit_file":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			Path           string  `json:"path"`
			Target         string  `json:"target"`
			Replacement    *string `json:"replacement"`
			ReplaceAll     bool    `json:"replace_all"`
			ExpectUnique   *bool   `json:"expect_unique"`
			ExpectedSHA256 string  `json:"expected_sha256"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" || in.Target == "" || in.Replacement == nil {
			return nil, &toolParamError{msg: `必须提供 path、非空 target 和显式 replacement（删除目标文本请传 "replacement":""）`}
		}
		q := EditRequest{Path: in.Path, Target: in.Target, Replacement: *in.Replacement,
			ReplaceAll: in.ReplaceAll, ExpectUnique: in.ExpectUnique == nil || *in.ExpectUnique, ExpectedSHA256: in.ExpectedSHA256}
		target = q.Path
		var out EditReply
		if err = callMutatingOnce(ctx, a.ref, "fs.edit", q, &out, 60*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "mkdir":
		mutating = true
		var in struct {
			Path string `json:"path"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			return nil, &toolParamError{msg: "必须提供有效的 path 参数"}
		}
		target = in.Path
		var out map[string]any
		if err = callMutatingOnce(ctx, a.ref, "fs.mkdir", in, &out, 15*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "move_path":
		mutating = true
		var in struct {
			Src string `json:"src"`
			Dst string `json:"dst"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Src) == "" || strings.TrimSpace(in.Dst) == "" {
			return nil, &toolParamError{msg: "必须提供 src 与 dst 参数"}
		}
		target = in.Src + " -> " + in.Dst
		var out map[string]any
		if err = callMutatingOnce(ctx, a.ref, "fs.move", in, &out, 20*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "delete_path":
		mutating = true
		var in struct {
			Path      string `json:"path"`
			Recursive bool   `json:"recursive"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Path) == "" {
			return nil, &toolParamError{msg: "必须提供有效的 path 参数"}
		}
		target = in.Path
		var out map[string]any
		if err = callMutatingOnce(ctx, a.ref, "fs.delete", in, &out, 30*time.Second, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "exec_command":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in ExecRequest
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Command) == "" {
			return nil, &toolParamError{msg: "必须提供非空的 command 命令内容"}
		}
		target = in.Command
		timeout := 65 * time.Second
		if in.TimeoutSec > 0 {
			timeout = time.Duration(in.TimeoutSec+10) * time.Second
		}
		var out ExecReply
		if err = callMutatingOnce(ctx, a.ref, "cmd.exec", in, &out, timeout, nil); err != nil {
			return nil, err
		}
		return out, nil

	case "upload_file":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			LocalPath  string `json:"local_path"`
			RemotePath string `json:"remote_path"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.LocalPath) == "" {
			return nil, &toolParamError{msg: "必须提供本机文件路径 local_path"}
		}
		target = in.LocalPath + " -> " + in.RemotePath
		resUp, uErr := SendFileResilient(ctx, a.ref.AcquireForTransfer, in.LocalPath, in.RemotePath, nil, nil)
		if uErr != nil {
			return nil, uErr
		}
		return resUp, nil

	case "download_file":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			RemotePath string `json:"remote_path"`
			LocalPath  string `json:"local_path"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.RemotePath) == "" {
			return nil, &toolParamError{msg: "必须提供远端文件路径 remote_path"}
		}
		target = in.RemotePath
		saved, dErr := DownloadRemoteFileResilient(
			ctx,
			func(dlCtx context.Context, attempt int) (*MuxSession, error) {
				s, _, acqErr := a.ref.AcquireForTransfer(dlCtx, attempt)
				return s, acqErr
			},
			in.RemotePath,
			in.LocalPath,
			nil,
		)
		if dErr != nil {
			return nil, dErr
		}
		return map[string]any{"saved_path": saved, "ok": true}, nil

	case "upload_dir":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			LocalDir  string `json:"local_dir"`
			RemoteDir string `json:"remote_dir"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.LocalDir) == "" {
			return nil, &toolParamError{msg: "必须提供本机目录路径 local_dir"}
		}
		target = in.LocalDir + " -> " + in.RemoteDir
		resDir, dErr := UploadDirectoryTarGz(ctx, a.ref, in.LocalDir, in.RemoteDir)
		if dErr != nil {
			return nil, dErr
		}
		return resDir, nil

	case "download_dir":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			RemoteDir string `json:"remote_dir"`
			LocalDir  string `json:"local_dir"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.RemoteDir) == "" {
			return nil, &toolParamError{msg: "必须提供远端目录路径 remote_dir"}
		}
		target = in.RemoteDir
		resDir, dErr := DownloadDirectoryTarGz(ctx, a.ref, in.RemoteDir, in.LocalDir)
		if dErr != nil {
			return nil, dErr
		}
		return resDir, nil

	case "pull_project":
		mutating = true
		clearHTTPWriteDeadline(w)
		var in struct {
			RemoteDir string `json:"remote_dir"`
		}
		if err = decodeStrictToolArgs(toolName, rawArgs, &in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.RemoteDir) == "" {
			return nil, &toolParamError{msg: "必须提供远端项目目录路径 remote_dir"}
		}
		target = in.RemoteDir
		resProj, pErr := a.pullRemoteProject(ctx, in.RemoteDir)
		if pErr != nil {
			return nil, pErr
		}
		return resProj, nil

	default:
		return nil, &unknownToolError{name: toolName}
	}
}

func (a *AIServer) pullRemoteProject(ctx context.Context, remoteDir string) (projectPullResult, error) {
	if a.projectWorkDir == "" {
		return projectPullResult{}, errors.New("请从操控端启动代码协助")
	}
	sess, _, err := a.ref.AcquireForTransfer(ctx, 0)
	if err != nil {
		return projectPullResult{}, err
	}
	if err := checkProjectSession(sess, ""); err != nil {
		return projectPullResult{}, err
	}
	store, err := createProjectStore(a.projectWorkDir, sess)
	if err != nil {
		return projectPullResult{}, err
	}
	return pullProject(ctx, sess, store, remoteDir, a.audit)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(data)
}
