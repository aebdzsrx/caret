// Global WAN multi-broker MQTT-TLS and Cloudflare tunnel transport.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"remoteassist/internal/ws"
)

// ============================================================================
// 1. WebSocket 隧道接入点与客户端拨号（统一复用 internal/ws RFC 6455 实现）
// ============================================================================

// StartLocalWSTunnelTarget 在本机回环启动 HTTP->WebSocket 升级端点，供便携 cloudflared 映射。
func StartLocalWSTunnelTarget(ctx context.Context, onConn func(io.ReadWriteCloser)) (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, uErr := ws.UpgradeHTTP(w, r)
		if uErr != nil {
			return
		}
		go onConn(conn)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = ln.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func DialWSTunnel(ctx context.Context, targetURL string, timeout time.Duration) (io.ReadWriteCloser, error) {
	return ws.Dial(ctx, targetURL, timeout)
}

const (
	TunnelStateNone     = "none"
	TunnelStateStarting = "starting"
	TunnelStateReady    = "ready"
	TunnelStateFailed   = "failed"

	pinnedCloudflaredVersion = "2026.12.0"
	maxCFDownloadBytes       = 128 << 20
)

type cloudflaredAssetSpec struct {
	FileName string
	URL      string
	SHA256   string
}

var (
	cfDownloadMu       sync.Mutex
	cfDownloadInFlight chan struct{}
)

func cloudflaredAssetCandidates(goos, goarch string) []cloudflaredAssetSpec {
	const base = "https://github.com/cloudflare/cloudflared/releases/download/" + pinnedCloudflaredVersion + "/"
	switch goos {
	case "windows":
		specAMD64 := cloudflaredAssetSpec{
			FileName: "cloudflared.exe",
			URL:      base + "cloudflared-windows-amd64.exe",
			SHA256:   "d0e5ea55d46d0d28e5b55029f5a960b08751594634eb75e43652aeeb0082bcba",
		}
		spec386 := cloudflaredAssetSpec{
			FileName: "cloudflared.exe",
			URL:      base + "cloudflared-windows-386.exe",
			SHA256:   "77b5d4ca359c6672b8a4904777cdb073f868cad23c52d5bedf7d245ed545e7c4",
		}
		switch goarch {
		case "arm64":
			return []cloudflaredAssetSpec{specAMD64, spec386}
		case "386":
			return []cloudflaredAssetSpec{spec386}
		case "amd64":
			return []cloudflaredAssetSpec{specAMD64}
		}
	case "linux":
		switch goarch {
		case "amd64":
			return []cloudflaredAssetSpec{{
				FileName: "cloudflared",
				URL:      base + "cloudflared-linux-amd64",
				SHA256:   "55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef",
			}}
		case "arm64":
			return []cloudflaredAssetSpec{{
				FileName: "cloudflared",
				URL:      base + "cloudflared-linux-arm64",
				SHA256:   "113022beb797eb4bb1fa4a32f451aac7ea013dbfad1a55ee22b59c424bf2d373",
			}}
		}
	}
	return nil
}

func cleanupStaleCFDownloads(toolsDir string) {
	entries, err := os.ReadDir(toolsDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".cf-tmp-") || strings.HasPrefix(name, ".cf-dl-") {
			_ = os.Remove(filepath.Join(toolsDir, name))
		}
	}
}

func downloadVerifiedBinary(ctx context.Context, client *http.Client, url, expectedSHA256, destDir, destName string, postVerify func(string) error) (string, error) {
	if strings.TrimSpace(destDir) == "" || strings.TrimSpace(destName) == "" {
		return "", errors.New("目标目录与文件名不能为空")
	}
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(wantHex) != 64 {
		return "", errors.New("期望的 SHA-256 摘要格式无效")
	}
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return "", err
	}

	pattern := ".cf-dl-*.tmp"
	if runtime.GOOS == "windows" && strings.HasSuffix(strings.ToLower(destName), ".exe") {
		pattern = ".cf-dl-*.exe"
	}
	tmpFile, err := os.CreateTemp(destDir, pattern)
	if err != nil {
		return "", err
	}
	tmpPath := tmpFile.Name()
	tmpClosed := false
	keepTmp := false
	defer func() {
		if !tmpClosed {
			_ = tmpFile.Close()
		}
		if !keepTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if client == nil {
		client = &http.Client{
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
			},
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("下载失败，HTTP 状态码 %d", resp.StatusCode)
	}

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxCFDownloadBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if copyErr != nil {
		return "", copyErr
	}
	if n > maxCFDownloadBytes {
		return "", errors.New("下载响应体积超过安全上限")
	}
	if err := tmpFile.Close(); err != nil {
		return "", err
	}
	tmpClosed = true

	gotHex := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(gotHex, wantHex) {
		return "", fmt.Errorf("SHA-256 校验失败: got=%s want=%s", gotHex, wantHex)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tmpPath, 0755); err != nil {
			return "", err
		}
	}
	if postVerify != nil {
		if err := postVerify(tmpPath); err != nil {
			return "", err
		}
	}

	destPath := filepath.Join(destDir, destName)
	if err := os.Rename(tmpPath, destPath); err != nil {
		// Windows 上杀软偶发短暂锁住刚执行过的临时文件，稍等重试一次；若并发侧已落位则直接复用
		if runtime.GOOS == "windows" {
			time.Sleep(300 * time.Millisecond)
			if retryErr := os.Rename(tmpPath, destPath); retryErr == nil {
				keepTmp = true
				return destPath, nil
			}
		}
		if info, statErr := os.Stat(destPath); statErr == nil && !info.IsDir() {
			return destPath, nil
		}
		return "", err
	}
	keepTmp = true
	return destPath, nil
}

// EnsurePortableCloudflared 使用固定版本 + 官方 SHA-256 在 Go 进程内安全拉取便携 cloudflared（单飞防重复下载）。
func EnsurePortableCloudflared(ctx context.Context, toolsDir string) (string, bool) {
	if strings.TrimSpace(toolsDir) == "" || strings.TrimSpace(os.Getenv("ASSIST_SKIP_TOOLS")) == "1" {
		return "", false
	}
	if found := findCloudflaredBinary(toolsDir); found != "" && verifyCloudflaredRunnable(ctx, found) {
		return found, true
	}

	cfDownloadMu.Lock()
	if waitCh := cfDownloadInFlight; waitCh != nil {
		cfDownloadMu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return "", false
		}
		if found := findCloudflaredBinary(toolsDir); found != "" && verifyCloudflaredRunnable(ctx, found) {
			return found, true
		}
		return "", false
	}
	inFlight := make(chan struct{})
	cfDownloadInFlight = inFlight
	cfDownloadMu.Unlock()

	defer func() {
		cfDownloadMu.Lock()
		if cfDownloadInFlight == inFlight {
			cfDownloadInFlight = nil
		}
		cfDownloadMu.Unlock()
		close(inFlight)
	}()

	if found := findCloudflaredBinary(toolsDir); found != "" && verifyCloudflaredRunnable(ctx, found) {
		return found, true
	}
	cleanupStaleCFDownloads(toolsDir)

	candidates := cloudflaredAssetCandidates(runtime.GOOS, runtime.GOARCH)
	if len(candidates) == 0 {
		return "", false
	}
	dlCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
		},
	}

	for _, spec := range candidates {
		if dlCtx.Err() != nil {
			return "", false
		}
		destPath, err := downloadVerifiedBinary(dlCtx, client, spec.URL, spec.SHA256, toolsDir, spec.FileName, func(tmpPath string) error {
			for attempt := 0; attempt < 3; attempt++ {
				if verifyCloudflaredRunnable(dlCtx, tmpPath) {
					return nil
				}
				if dlCtx.Err() != nil || attempt == 2 {
					break
				}
				select {
				case <-dlCtx.Done():
					return dlCtx.Err()
				case <-time.After(300 * time.Millisecond):
				}
			}
			return errors.New("cloudflared 自检运行失败")
		})
		if err == nil && destPath != "" {
			return destPath, true
		}
	}
	return "", false
}

// PrewarmPortableCloudflared 在交互主菜单空闲期间后台按需预热便携穿透组件。
func PrewarmPortableCloudflared(ctx context.Context, toolsDir string) {
	_, _ = EnsurePortableCloudflared(ctx, toolsDir)
}

var tryCloudflareRegex = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

func findCloudflaredBinary(toolsDir string) string {
	binName := "cloudflared"
	if runtime.GOOS == "windows" {
		binName = "cloudflared.exe"
	}
	var candidates []string
	if toolsDir != "" {
		candidates = append(candidates, filepath.Join(toolsDir, binName))
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates,
			filepath.Join(filepath.Dir(exe), binName),
			filepath.Join(filepath.Dir(exe), "tools", binName),
		)
	}
	if p, err := exec.LookPath(binName); err == nil {
		candidates = append(candidates, p)
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

func verifyCloudflaredRunnable(ctx context.Context, binPath string) bool {
	vctx, vcancel := context.WithTimeout(ctx, 5*time.Second)
	defer vcancel()
	vcmd := exec.CommandContext(vctx, binPath, "--version")
	vcmd.WaitDelay = time.Second
	return vcmd.Run() == nil
}

// StartPortableCloudflaredWithState 托管免安装 cloudflared 生命周期并实时通告 TunnelState。
func StartPortableCloudflaredWithState(ctx context.Context, toolsDir string, localWSPort int, onState func(state, url string)) {
	emit := func(state, url string) {
		if onState != nil {
			onState(state, url)
		}
	}

	found := findCloudflaredBinary(toolsDir)
	if found != "" {
		if !verifyCloudflaredRunnable(ctx, found) {
			emit(TunnelStateFailed, "")
			return
		}
		emit(TunnelStateStarting, "")
		go superviseCloudflared(ctx, found, localWSPort, emit)
		return
	}

	emit(TunnelStateNone, "")
	if strings.TrimSpace(os.Getenv("ASSIST_SKIP_TOOLS")) == "1" {
		return
	}

	// 由 Go 核心内置固定版本 + 官方 SHA-256 后台原生下载（支持 HTTP/HTTPS 代理，消除脚本隐藏 PowerShell 告警）
	go func() {
		binPath, ok := EnsurePortableCloudflared(ctx, toolsDir)
		if !ok || ctx.Err() != nil {
			return
		}
		emit(TunnelStateStarting, "")
		superviseCloudflared(ctx, binPath, localWSPort, emit)
	}()
}

func superviseCloudflared(ctx context.Context, bin string, localWSPort int, emit func(state, url string)) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		started := time.Now()
		wasReady := runCloudflaredOnce(ctx, bin, localWSPort, func(url string) {
			emit(TunnelStateReady, url)
		})
		if ctx.Err() != nil {
			return
		}
		if wasReady {
			emit(TunnelStateStarting, "")
		} else {
			emit(TunnelStateFailed, "")
		}
		if time.Since(started) > 2*time.Minute {
			backoff = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func runCloudflaredOnce(ctx context.Context, bin string, localWSPort int, onReady func(string)) bool {
	args := []string{"tunnel", "--url", fmt.Sprintf("http://127.0.0.1:%d", localWSPort), "--no-autoupdate"}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ASSIST_CLOUDFLARED_PROTOCOL"))) {
	case "http2", "quic":
		args = append(args, "--protocol", strings.ToLower(strings.TrimSpace(os.Getenv("ASSIST_CLOUDFLARED_PROTOCOL"))))
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return false
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		return false
	}

	var notified sync.Once
	var gotURL atomic.Bool
	// 持续排空子进程标准输出/错误直至管道关闭，绝不在提取到 URL 后提前停止读取导致 64KiB 管道写满死锁。
	drainAndMatch := func(r io.Reader) {
		if r == nil {
			return
		}
		br := bufio.NewReaderSize(r, 8*1024)
		matched := false
		for {
			line, rErr := br.ReadString('\n')
			if !matched && len(line) > 0 {
				if m := tryCloudflareRegex.FindString(line); m != "" {
					matched = true
					notified.Do(func() {
						gotURL.Store(true)
						if onReady != nil {
							onReady(m)
						}
					})
				}
			}
			if rErr != nil {
				return
			}
			if matched {
				_, _ = io.Copy(io.Discard, br)
				return
			}
		}
	}

	var drains sync.WaitGroup
	drains.Add(2)
	go func() { defer drains.Done(); drainAndMatch(stderr) }()
	go func() { defer drains.Done(); drainAndMatch(stdout) }()
	_ = cmd.Wait()
	drains.Wait()
	return gotURL.Load()
}

// ============================================================================
// 2. 多节点 MQTT v3.1.1 over TLS 信令寻址 + 零服务器保底可靠字节流总线（纯标准库）
// ============================================================================

var publicMQTTBrokers = []string{
	"broker.hivemq.com:8883",
	"broker.emqx.io:8883",
	"test.mosquitto.org:8886",
}

var (
	mqttTLSRootCAs     *x509.CertPool
	mqttInitialBackoff = time.Second
)

type mqttClient struct {
	addr     string
	conn     net.Conn
	br       *bufio.Reader
	outCh    chan mqttOutJob
	pingCh   chan struct{}
	onMsg    func(topic string, payload []byte)
	onClose  func(*mqttClient)
	lastPong atomic.Int64
	done     chan struct{}
	closed   atomic.Bool
}

// mqttOutJob 每个 Broker 独立一条有界发送队列：某个公共节点拥塞/半死时只拖慢自己，
// 不再让 SignalBus.Publish 串行等待所有节点，从而消除跨节点头阻塞。
type mqttOutJob struct {
	pkt  []byte
	done chan error
}

var errMQTTQueueFull = errors.New("MQTT 节点发送队列已满")

func dialMQTTTLS(ctx context.Context, addr string, onMsg func(string, []byte), onClose func(*mqttClient)) (*mqttClient, error) {
	return dialMQTTTLSWithRoots(ctx, addr, mqttTLSRootCAs, onMsg, onClose)
}

func dialMQTTTLSWithRoots(ctx context.Context, addr string, rootCAs *x509.CertPool, onMsg func(string, []byte), onClose func(*mqttClient)) (*mqttClient, error) {
	host, _, _ := net.SplitHostPort(addr)
	d := net.Dialer{Timeout: 4 * time.Second}
	dialCtx, cancelDial := context.WithTimeout(ctx, d.Timeout)
	defer cancelDial()
	tcpConn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
	})
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = tlsConn.Close() })
	defer stopCancel()
	raw := net.Conn(tlsConn)
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	clientID := "ra05-" + hex.EncodeToString(rnd[:])

	// MQTT 3.1.1 CONNECT 包：Protocol="MQTT"(4), Flags=0x02(CleanSession), KeepAlive=25s
	var body bytes.Buffer
	body.Write([]byte{0x00, 0x04, 'M', 'Q', 'T', 'T', 0x04, 0x02, 0x00, 25})
	writeMQTTString(&body, clientID)

	pkt := encodeMQTTPacket(0x10, body.Bytes())
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	if err := writeFullBytes(raw, pkt); err != nil {
		_ = raw.Close()
		return nil, err
	}
	br := bufio.NewReaderSize(raw, 64*1024)
	ptype, payload, err := readMQTTPacket(br)
	if err != nil || ptype>>4 != 2 || len(payload) < 2 || payload[1] != 0 {
		_ = raw.Close()
		return nil, errors.New("MQTT CONNACK 失败")
	}
	_ = raw.SetDeadline(time.Time{})
	if ctx.Err() != nil {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	if !stopCancel() && ctx.Err() != nil {
		_ = raw.Close()
		return nil, ctx.Err()
	}

	mc := &mqttClient{
		addr:    addr,
		conn:    raw,
		br:      br,
		outCh:   make(chan mqttOutJob, 64),
		pingCh:  make(chan struct{}, 1),
		onMsg:   onMsg,
		onClose: onClose,
		done:    make(chan struct{}),
	}
	mc.lastPong.Store(time.Now().UnixNano())
	go mc.readLoop()
	go mc.writeLoop(ctx)
	go mc.pingLoop(ctx)
	return mc, nil
}

func (m *mqttClient) writeLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			_ = m.Close()
			return
		case <-m.done:
			return
		case <-m.pingCh:
			if m.writePacket([]byte{0xC0, 0x00}) != nil {
				return
			}
			continue
		default:
		}

		select {
		case <-ctx.Done():
			_ = m.Close()
			return
		case <-m.done:
			return
		case <-m.pingCh:
			if m.writePacket([]byte{0xC0, 0x00}) != nil {
				return
			}
		case job := <-m.outCh:
			err := m.writePacket(job.pkt)
			if job.done != nil {
				job.done <- err
			}
			if err != nil {
				return
			}
		}
	}
}

// enqueue 非阻塞入队，用于可容忍丢弃的 PUBLISH。
func (m *mqttClient) enqueue(pkt []byte) error {
	if m.closed.Load() {
		return io.ErrClosedPipe
	}
	select {
	case m.outCh <- mqttOutJob{pkt: pkt}:
		return nil
	case <-m.done:
		return io.ErrClosedPipe
	default:
		return errMQTTQueueFull
	}
}

// enqueueWait 用于 SUBSCRIBE/UNSUBSCRIBE 等必须确认已写入的包，带整体超时避免卡死调用方。
func (m *mqttClient) enqueueWait(pkt []byte, timeout time.Duration) error {
	if m.closed.Load() {
		return io.ErrClosedPipe
	}
	job := mqttOutJob{pkt: pkt, done: make(chan error, 1)}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case m.outCh <- job:
	case <-m.done:
		return io.ErrClosedPipe
	case <-timer.C:
		return errMQTTQueueFull
	}
	select {
	case err := <-job.done:
		return err
	case <-m.done:
		return io.ErrClosedPipe
	case <-timer.C:
		return errors.New("等待 MQTT 节点写入超时")
	}
}

func (m *mqttClient) pingLoop(ctx context.Context) {
	ticker := time.NewTicker(18 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = m.Close()
			return
		case <-m.done:
			return
		case <-ticker.C:
			if m.closed.Load() {
				return
			}
			if time.Since(time.Unix(0, m.lastPong.Load())) > 45*time.Second {
				_ = m.Close()
				return
			}
			select {
			case m.pingCh <- struct{}{}:
			default:
			}
		}
	}
}

func (m *mqttClient) readLoop() {
	for !m.closed.Load() {
		ptype, payload, err := readMQTTPacket(m.br)
		if err != nil {
			_ = m.Close()
			return
		}
		m.lastPong.Store(time.Now().UnixNano())
		if ptype == 0xD0 {
			continue
		}
		if (ptype >> 4) == 3 { // PUBLISH
			if len(payload) < 2 {
				continue
			}
			tlen := int(binary.BigEndian.Uint16(payload[:2]))
			if len(payload) < 2+tlen {
				continue
			}
			topic := string(payload[2 : 2+tlen])
			pos := 2 + tlen
			qos := (ptype >> 1) & 0x03
			if qos > 0 {
				if len(payload) < pos+2 {
					continue
				}
				pos += 2
			}
			data := append([]byte(nil), payload[pos:]...)
			if m.onMsg != nil {
				m.onMsg(topic, data)
			}
		}
	}
}

func (m *mqttClient) Subscribe(topic string) error {
	var body bytes.Buffer
	var id [2]byte
	_, _ = rand.Read(id[:])
	if id[0] == 0 && id[1] == 0 {
		id[1] = 1
	}
	body.Write(id[:])
	writeMQTTString(&body, topic)
	body.WriteByte(0x00) // QoS 0
	pkt := encodeMQTTPacket(0x82, body.Bytes())
	return m.enqueueWait(pkt, 8*time.Second)
}

func (m *mqttClient) Unsubscribe(topic string) error {
	var body bytes.Buffer
	var id [2]byte
	_, _ = rand.Read(id[:])
	if id[0] == 0 && id[1] == 0 {
		id[1] = 1
	}
	body.Write(id[:])
	writeMQTTString(&body, topic)
	pkt := encodeMQTTPacket(0xA2, body.Bytes())
	return m.enqueue(pkt)
}

func (m *mqttClient) Publish(topic string, data []byte, retain bool) error {
	var body bytes.Buffer
	writeMQTTString(&body, topic)
	body.Write(data)
	hdr := byte(0x30)
	if retain {
		hdr |= 0x01
	}
	pkt := encodeMQTTPacket(hdr, body.Bytes())
	return m.enqueue(pkt)
}

func (m *mqttClient) writePacket(pkt []byte) error {
	if m.closed.Load() {
		return io.ErrClosedPipe
	}
	_ = m.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	err := writeFullBytes(m.conn, pkt)
	_ = m.conn.SetWriteDeadline(time.Time{})
	if err != nil {
		_ = m.Close()
	}
	return err
}

func (m *mqttClient) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	close(m.done)
	err := m.conn.Close()
	if m.onClose != nil {
		m.onClose(m)
	}
	return err
}

func writeMQTTString(buf *bytes.Buffer, s string) {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s)))
	buf.Write(l[:])
	buf.WriteString(s)
}

func encodeMQTTPacket(firstByte byte, payload []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(firstByte)
	x := len(payload)
	for {
		enc := byte(x % 128)
		x /= 128
		if x > 0 {
			enc |= 128
		}
		out.WriteByte(enc)
		if x == 0 {
			break
		}
	}
	out.Write(payload)
	return out.Bytes()
}

func readMQTTPacket(r *bufio.Reader) (byte, []byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	mul := 1
	length := 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		length += int(b&127) * mul
		if (b & 128) == 0 {
			break
		}
		mul *= 128
	}
	if length > 256*1024 {
		return 0, nil, errors.New("MQTT 包体超限")
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return first, payload, nil
}

type subEntry struct {
	id uint64
	fn func([]byte)
}

// SignalBus 聚合并发连接多个公共 TLS MQTT 节点，实现高可靠零服务器信令投递与保底可靠流传输。
type SignalBus struct {
	ctx          context.Context
	cancel       context.CancelFunc
	rootCAs      *x509.CertPool
	initBackoff  time.Duration
	mu           sync.RWMutex
	nextSubID    uint64
	clients      []*mqttClient
	handlers     map[string][]subEntry
	onAttach     func()
	parentCancel context.CancelFunc
}

func ConnectSignalBus(parent context.Context) (*SignalBus, error) {
	brokers := append([]string(nil), publicMQTTBrokers...)
	initBackoff := mqttInitialBackoff
	if initBackoff <= 0 {
		initBackoff = time.Second
	}
	ctx, cancel := context.WithCancel(parent)
	bus := &SignalBus{
		ctx:         ctx,
		cancel:      cancel,
		rootCAs:     mqttTLSRootCAs,
		initBackoff: initBackoff,
		handlers:    make(map[string][]subEntry),
	}

	var firstAttempts sync.WaitGroup
	ready := make(chan struct{}, 1)
	firstAttempts.Add(len(brokers))

	for _, addr := range brokers {
		go bus.maintainBroker(addr, &firstAttempts, ready)
	}

	firstAttemptsDone := make(chan struct{})
	go func() {
		firstAttempts.Wait()
		close(firstAttemptsDone)
	}()

	select {
	case <-ready:
		timer := time.NewTimer(120 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			bus.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
		return bus, nil
	case <-firstAttemptsDone:
		bus.mu.RLock()
		n := len(bus.clients)
		bus.mu.RUnlock()
		if n > 0 {
			return bus, nil
		}
		// 首轮全败不立即判死刑：maintainBroker 仍在按指数退避重连，
		// 公共节点常见的是短时 DNS/TLS 抖动，几十秒内即可自行恢复。
		select {
		case <-ready:
			timer := time.NewTimer(120 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				bus.Close()
				return nil, ctx.Err()
			case <-timer.C:
			}
			return bus, nil
		case <-ctx.Done():
			bus.Close()
			return nil, errors.New("当前网络无法连接公共信令节点（TCP 8883/8886 不可达或处于离线内网）")
		}
	case <-ctx.Done():
		bus.Close()
		return nil, ctx.Err()
	}
}

// SetOnBrokerAttach 注册单节点接入或断线重连完成订阅后的回调，供 B 端立即向新恢复节点补发 Retain 信标。
func (b *SignalBus) SetOnBrokerAttach(fn func()) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.onAttach = fn
	b.mu.Unlock()
}

func (b *SignalBus) maintainBroker(addr string, firstAttempts *sync.WaitGroup, ready chan<- struct{}) {
	firstAttempt := true
	backoff := b.initBackoff
	for {
		mc, err := dialMQTTTLSWithRoots(b.ctx, addr, b.rootCAs, b.dispatch, b.removeClient)
		if err != nil {
			if firstAttempt {
				firstAttempt = false
				firstAttempts.Done()
			}
			if !waitForMQTTReconnect(b.ctx, backoff) {
				return
			}
			backoff = nextMQTTBackoff(backoff)
			continue
		}

		added := b.addClient(mc)
		if firstAttempt {
			firstAttempt = false
			firstAttempts.Done()
		}
		if !added {
			if b.ctx.Err() != nil {
				return
			}
			if !waitForMQTTReconnect(b.ctx, backoff) {
				return
			}
			backoff = nextMQTTBackoff(backoff)
			continue
		}
		select {
		case ready <- struct{}{}:
		default:
		}

		connectedAt := time.Now()
		select {
		case <-mc.done:
		case <-b.ctx.Done():
		}
		b.removeClient(mc)
		if b.ctx.Err() != nil {
			_ = mc.Close()
			return
		}

		if time.Since(connectedAt) > time.Minute {
			backoff = time.Second
		}
		if !waitForMQTTReconnect(b.ctx, backoff) {
			return
		}
		backoff = nextMQTTBackoff(backoff)
	}
}

func (b *SignalBus) addClient(mc *mqttClient) bool {
	b.mu.Lock()
	if b.ctx.Err() != nil || mc.closed.Load() {
		b.mu.Unlock()
		_ = mc.Close()
		return false
	}
	b.clients = append(b.clients, mc)
	topics := make([]string, 0, len(b.handlers))
	for topic := range b.handlers {
		topics = append(topics, topic)
	}
	onAttach := b.onAttach
	b.mu.Unlock()

	if len(topics) > 0 {
		var wg sync.WaitGroup
		var subFailed atomic.Bool
		for _, topic := range topics {
			t := topic
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := mc.Subscribe(t); err != nil {
					subFailed.Store(true)
				}
			}()
		}
		wg.Wait()
		if subFailed.Load() || mc.closed.Load() {
			_ = mc.Close()
			return false
		}
	}

	if mc.closed.Load() {
		return false
	}
	if onAttach != nil {
		go onAttach()
	}
	return true
}

func (b *SignalBus) removeClient(mc *mqttClient) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i, client := range b.clients {
		if client == mc {
			b.clients = append(b.clients[:i], b.clients[i+1:]...)
			return
		}
	}
}

func waitForMQTTReconnect(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func nextMQTTBackoff(current time.Duration) time.Duration {
	next := current * 2
	if next > 30*time.Second {
		return 30 * time.Second
	}
	return next
}

func (b *SignalBus) dispatch(topic string, payload []byte) {
	b.mu.RLock()
	entries := append([]subEntry(nil), b.handlers[topic]...)
	b.mu.RUnlock()
	for _, entry := range entries {
		entry.fn(payload)
	}
}

func (b *SignalBus) Subscribe(topic string, fn func([]byte)) func() {
	b.mu.Lock()
	b.nextSubID++
	subID := b.nextSubID
	needBrokerSub := len(b.handlers[topic]) == 0
	b.handlers[topic] = append(b.handlers[topic], subEntry{id: subID, fn: fn})
	var clients []*mqttClient
	if needBrokerSub {
		clients = append([]*mqttClient(nil), b.clients...)
	}
	b.mu.Unlock()

	if len(clients) > 0 {
		var wg sync.WaitGroup
		for _, c := range clients {
			client := c
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := client.Subscribe(topic); err != nil {
					_ = client.Close()
				}
			}()
		}
		wg.Wait()
	}

	return func() {
		b.mu.Lock()
		list := b.handlers[topic]
		for i, item := range list {
			if item.id == subID {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		var unsubClients []*mqttClient
		if len(list) == 0 {
			delete(b.handlers, topic)
			unsubClients = append([]*mqttClient(nil), b.clients...)
		} else {
			b.handlers[topic] = list
		}
		b.mu.Unlock()

		for _, c := range unsubClients {
			client := c
			go func() {
				_ = client.Unsubscribe(topic)
			}()
		}
	}
}

func (b *SignalBus) Publish(topic string, payload []byte, retain bool) error {
	b.mu.RLock()
	clients := append([]*mqttClient(nil), b.clients...)
	b.mu.RUnlock()
	sent := 0
	queueFull := 0
	for _, c := range clients {
		err := c.Publish(topic, payload, retain)
		if err == nil {
			sent++
			continue
		}
		if errors.Is(err, errMQTTQueueFull) {
			// 单节点瞬时拥塞满队时仅跳过本次 QoS0 包，绝不调用 Close() 误杀健康连接。
			queueFull++
			continue
		}
		_ = c.Close()
	}
	if sent == 0 {
		if queueFull > 0 {
			return errMQTTQueueFull
		}
		return errors.New("所有公共信令连接均已断开")
	}
	return nil
}

func (b *SignalBus) Close() {
	if b == nil {
		return
	}
	b.cancel()
	b.mu.Lock()
	parentCancel := b.parentCancel
	b.parentCancel = nil
	b.onAttach = nil
	clients := b.clients
	b.clients = nil
	b.handlers = make(map[string][]subEntry)
	b.mu.Unlock()
	if parentCancel != nil {
		parentCancel()
	}
	for _, c := range clients {
		_ = c.Close()
	}
}

func (b *SignalBus) SetParentCancel(cancel context.CancelFunc) {
	if b == nil || cancel == nil {
		return
	}
	b.mu.Lock()
	if b.ctx.Err() != nil {
		b.mu.Unlock()
		cancel()
		return
	}
	b.parentCancel = cancel
	b.mu.Unlock()
}

// ============================================================================
// 3. 基于 SignalBus 的可靠有序 ARQ 字节流（Tier-4 终极穿透兜底）
// ============================================================================

const (
	arqFlagDATA         byte   = 2
	arqFlagACK          byte   = 3
	arqFlagFIN          byte   = 4
	arqMaxSeg                  = 24 * 1024
	arqInitWinSize             = 8
	arqHeaderLen               = 9
	arqWndMark          uint32 = 0x80000000
	arqRxHighWater             = 2 << 20 // 2 MiB 接收窗口通告水线
	arqRxHardCap               = 4 << 20 // 4 MiB 接收缓冲硬上限，防慢消费与零窗口探针无限涨内存
	arqMaxWndAdvertise         = 32
	arqZeroWndProbeWait        = 250 * time.Millisecond
	arqDupAckMinGap            = 250 * time.Millisecond
)

type arqStreamConn struct {
	bus            *SignalBus
	ownBus         bool
	unsub          func()
	key            InviteKey
	txTopic        string
	rxTopic        string
	txAAD          []byte
	rxAAD          []byte
	streamID       uint64
	sendMu         sync.Mutex
	winMu          sync.Mutex
	winCond        *sync.Cond
	nextTxSeq      uint32
	ackedUpTo      uint32
	peerWnd        uint16 // 对端通告的接收窗口（段），0 表示零窗口
	inFlight       map[uint32][]byte
	rxMu           sync.Mutex
	rxCond         *sync.Cond
	nextRxSeq      uint32
	peerFinSeq     uint32
	hasPeerFin     bool
	remoteEOF      bool
	oooBuf         map[uint32][]byte
	rxReady        bytes.Buffer
	lastWndSent    uint16
	lastAckSeqSent uint32
	lastAckAtNano  int64
	writeDeadline  atomic.Int64 // UnixNano，0 表示未设置
	lastRx         atomic.Int64
	closed         atomic.Bool
	closedCh       chan struct{}
	closeOnce      sync.Once
}

func newARQStreamConn(bus *SignalBus, key InviteKey, streamID uint64, isInitiator bool) *arqStreamConn {
	rv := key.RendezvousID()
	tx := fmt.Sprintf("ra05/s/%s/%x/a2b", rv, streamID)
	rx := fmt.Sprintf("ra05/s/%s/%x/b2a", rv, streamID)
	if !isInitiator {
		tx, rx = rx, tx
	}
	c := &arqStreamConn{
		bus:       bus,
		key:       key,
		txTopic:   tx,
		rxTopic:   rx,
		txAAD:     []byte(tx),
		rxAAD:     []byte(rx),
		streamID:  streamID,
		nextTxSeq: 1,
		nextRxSeq: 1,
		peerWnd:   arqInitWinSize,
		inFlight:  make(map[uint32][]byte),
		oooBuf:    make(map[uint32][]byte),
		closedCh:  make(chan struct{}),
	}
	c.winCond = sync.NewCond(&c.winMu)
	c.rxCond = sync.NewCond(&c.rxMu)
	c.lastRx.Store(time.Now().UnixNano())
	c.unsub = bus.Subscribe(rx, c.onPacket)
	go c.retransmitLoop()
	return c
}

func (c *arqStreamConn) packAndSend(flag byte, seq uint32, ack uint32, data []byte) error {
	plain := make([]byte, arqHeaderLen+len(data))
	plain[0] = flag
	binary.BigEndian.PutUint32(plain[1:5], seq)
	binary.BigEndian.PutUint32(plain[5:9], ack)
	copy(plain[arqHeaderLen:], data)
	sealed, err := c.key.SealBeaconWithAAD("arq", plain, c.txAAD)
	if err != nil {
		return err
	}
	return c.bus.Publish(c.txTopic, sealed, false)
}

// rxWindowLocked 必须在持有 rxMu 时调用，返回可再接收的段数。
func (c *arqStreamConn) rxWindowLocked() uint16 {
	avail := arqRxHighWater - c.rxReady.Len()
	if avail <= 0 {
		return 0
	}
	segs := avail / arqMaxSeg
	if segs > arqMaxWndAdvertise {
		segs = arqMaxWndAdvertise
	}
	return uint16(segs)
}

func (c *arqStreamConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadline.Store(0)
	} else {
		c.writeDeadline.Store(t.UnixNano())
	}
	c.winMu.Lock()
	c.winCond.Broadcast()
	c.winMu.Unlock()
	return nil
}

func (c *arqStreamConn) deadlinePassed() bool {
	ns := c.writeDeadline.Load()
	return ns != 0 && time.Now().UnixNano() >= ns
}

func (c *arqStreamConn) checkOrderedFinLocked() {
	if c.hasPeerFin && int32(c.nextRxSeq-c.peerFinSeq) >= 0 && !c.remoteEOF {
		c.remoteEOF = true
		c.rxCond.Broadcast()
	}
}

// drainOOOLocked 必须在持有 rxMu 时调用，按 nextRxSeq 尽量把已收到的连续乱序分段推进至 rxReady。
func (c *arqStreamConn) drainOOOLocked() {
	for {
		nxt, ok := c.oooBuf[c.nextRxSeq]
		if !ok || c.rxReady.Len()+len(nxt) > arqRxHardCap {
			break
		}
		delete(c.oooBuf, c.nextRxSeq)
		c.rxReady.Write(nxt)
		c.nextRxSeq++
	}
	c.checkOrderedFinLocked()
}

func (c *arqStreamConn) onPacket(cipherBytes []byte) {
	if c.closed.Load() {
		return
	}
	plain, err := c.key.OpenBeaconWithAAD("arq", cipherBytes, c.rxAAD)
	if err != nil || len(plain) < arqHeaderLen {
		return
	}
	c.lastRx.Store(time.Now().UnixNano())
	flag := plain[0]
	seq := binary.BigEndian.Uint32(plain[1:5])
	ack := binary.BigEndian.Uint32(plain[5:9])
	data := plain[arqHeaderLen:]

	c.winMu.Lock()
	isStaleAck := ack > 0 && int32(ack-c.ackedUpTo) < 0
	if ack > 0 && int32(ack-c.ackedUpTo) > 0 && int32(c.nextTxSeq-ack) > 0 {
		for s := c.ackedUpTo + 1; int32(ack-s) >= 0; s++ {
			delete(c.inFlight, s)
		}
		c.ackedUpTo = ack
		c.winCond.Broadcast()
	}
	if flag == arqFlagACK && seq&arqWndMark != 0 && !isStaleAck {
		w := uint16(seq & 0xFFFF)
		if w > arqMaxWndAdvertise {
			w = arqMaxWndAdvertise
		}
		if w != c.peerWnd {
			c.peerWnd = w
			c.winCond.Broadcast()
		}
	}
	c.winMu.Unlock()

	switch flag {
	case arqFlagDATA:
		nowNano := time.Now().UnixNano()
		c.rxMu.Lock()
		diff := int32(seq - c.nextRxSeq)
		shouldSendAck := true
		if diff == 0 {
			if c.rxReady.Len()+len(data) <= arqRxHardCap {
				c.rxReady.Write(data)
				c.nextRxSeq++
				c.drainOOOLocked()
				c.rxCond.Broadcast()
			}
		} else if diff > 0 && diff < 64 {
			if c.rxReady.Len()+len(data) <= arqRxHardCap {
				if _, exists := c.oooBuf[seq]; !exists {
					c.oooBuf[seq] = append([]byte(nil), data...)
				}
			}
		} else if diff < 0 {
			// 多节点 MQTT 并发投递同一 DATA 副本时节流重复 ACK，消除 1 包触发 9 次 ACK 广播风暴
			curAckCandidate := c.nextRxSeq - 1
			if curAckCandidate == c.lastAckSeqSent && nowNano-c.lastAckAtNano < int64(arqDupAckMinGap) {
				shouldSendAck = false
			}
		}
		curAck := c.nextRxSeq - 1
		curWnd := c.rxWindowLocked()
		if shouldSendAck {
			c.lastWndSent = curWnd
			c.lastAckSeqSent = curAck
			c.lastAckAtNano = nowNano
		}
		c.rxMu.Unlock()
		if shouldSendAck {
			_ = c.packAndSend(arqFlagACK, arqWndMark|uint32(curWnd), curAck, nil)
		}
	case arqFlagFIN:
		if seq == 0 {
			_ = c.Close()
			return
		}
		c.rxMu.Lock()
		if !c.hasPeerFin || int32(seq-c.peerFinSeq) < 0 {
			c.peerFinSeq = seq
			c.hasPeerFin = true
		}
		c.checkOrderedFinLocked()
		eofReady := c.remoteEOF && c.rxReady.Len() == 0
		c.rxMu.Unlock()
		if eofReady {
			_ = c.Close()
		}
	}
}

func (c *arqStreamConn) retransmitLoop() {
	rto := 1000 * time.Millisecond
	timer := time.NewTimer(rto)
	defer timer.Stop()
	lastAcked := uint32(0)

	for {
		select {
		case <-c.closedCh:
			return
		case <-c.bus.ctx.Done():
			_ = c.Close()
			return
		case <-timer.C:
			if c.closed.Load() {
				return
			}
			if time.Since(time.Unix(0, c.lastRx.Load())) > 45*time.Second {
				_ = c.Close()
				return
			}
			c.winMu.Lock()
			curAcked := c.ackedUpTo
			var resend []struct {
				seq  uint32
				data []byte
			}
			for s := c.ackedUpTo + 1; int32(c.nextTxSeq-s) > 0; s++ {
				if payload, ok := c.inFlight[s]; ok {
					resend = append(resend, struct {
						seq  uint32
						data []byte
					}{s, payload})
				}
			}
			c.winMu.Unlock()

			if len(resend) == 0 {
				rto = 1000 * time.Millisecond
			} else {
				if curAcked != lastAcked {
					lastAcked = curAcked
					rto = 1000 * time.Millisecond
				} else if rto < 4000*time.Millisecond {
					rto *= 2
					if rto > 4000*time.Millisecond {
						rto = 4000 * time.Millisecond
					}
				}
				c.rxMu.Lock()
				curAck := c.nextRxSeq - 1
				c.rxMu.Unlock()
				for _, item := range resend {
					if c.closed.Load() {
						return
					}
					_ = c.packAndSend(arqFlagDATA, item.seq, curAck, item.data)
				}
			}
			timer.Reset(rto)
		}
	}
}

func (c *arqStreamConn) Write(p []byte) (int, error) {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	total := 0
	for len(p) > 0 {
		if c.closed.Load() {
			return total, io.ErrClosedPipe
		}
		seg := p
		if len(seg) > arqMaxSeg {
			seg = p[:arqMaxSeg]
		}
		p = p[len(seg):]
		cp := append([]byte(nil), seg...)

		c.winMu.Lock()
		zeroWndProbing := false
		for {
			if c.closed.Load() {
				c.winMu.Unlock()
				return total, io.ErrClosedPipe
			}
			if c.deadlinePassed() {
				c.winMu.Unlock()
				return total, os.ErrDeadlineExceeded
			}
			limit := int(c.peerWnd)
			if limit <= 0 {
				// 零窗口退避放行 1 段探针：既避免零延迟刷爆接收缓冲，又能在窗口更新包丢失时靠 ACK 自愈。
				limit = 1
				zeroWndProbing = true
			} else {
				zeroWndProbing = false
			}
			inFlight := c.nextTxSeq - 1 - c.ackedUpTo
			if int(inFlight) < limit {
				break
			}
			var tm *time.Timer
			if ns := c.writeDeadline.Load(); ns != 0 {
				d := time.Until(time.Unix(0, ns))
				if d < 0 {
					d = 0
				}
				tm = time.AfterFunc(d, func() {
					c.winMu.Lock()
					c.winCond.Broadcast()
					c.winMu.Unlock()
				})
			}
			c.winCond.Wait()
			if tm != nil {
				tm.Stop()
			}
		}
		if zeroWndProbing {
			c.winMu.Unlock()
			time.Sleep(arqZeroWndProbeWait)
			c.winMu.Lock()
			if c.closed.Load() {
				c.winMu.Unlock()
				return total, io.ErrClosedPipe
			}
			if c.deadlinePassed() {
				c.winMu.Unlock()
				return total, os.ErrDeadlineExceeded
			}
		}
		seq := c.nextTxSeq
		c.nextTxSeq++
		c.inFlight[seq] = cp
		c.winMu.Unlock()

		c.rxMu.Lock()
		curAck := c.nextRxSeq - 1
		c.rxMu.Unlock()

		if err := c.packAndSend(arqFlagDATA, seq, curAck, cp); err != nil {
			if errors.Is(err, errMQTTQueueFull) {
				// 全部节点队列瞬时满时交由 1s RTO 重传循环补发（已放入 c.inFlight），不直接判死整条 ARQ 流。
				total += len(cp)
				continue
			}
			return total, err
		}
		total += len(cp)
	}
	return total, nil
}

func (c *arqStreamConn) Read(p []byte) (int, error) {
	c.rxMu.Lock()
	for c.rxReady.Len() == 0 {
		c.drainOOOLocked()
		if c.rxReady.Len() > 0 {
			break
		}
		if c.closed.Load() || c.remoteEOF {
			c.rxMu.Unlock()
			return 0, io.EOF
		}
		c.rxCond.Wait()
	}
	n, err := c.rxReady.Read(p)
	c.drainOOOLocked()
	curWnd := c.rxWindowLocked()
	curAck := c.nextRxSeq - 1
	// 接收缓冲被消费后主动补发窗口：否则零窗口期间双方会互等到天荒地老。
	advancedAck := int32(curAck-c.lastAckSeqSent) > 0
	needUpdate := (curWnd > c.lastWndSent && (c.lastWndSent == 0 || curWnd-c.lastWndSent >= 4)) || advancedAck
	if needUpdate {
		c.lastWndSent = curWnd
		c.lastAckSeqSent = curAck
		c.lastAckAtNano = time.Now().UnixNano()
	}
	eofDone := c.remoteEOF && c.rxReady.Len() == 0
	c.rxMu.Unlock()
	if needUpdate {
		go func() { _ = c.packAndSend(arqFlagACK, arqWndMark|uint32(curWnd), curAck, nil) }()
	}
	if eofDone {
		_ = c.Close()
	}
	return n, err
}

func (c *arqStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.closedCh != nil {
			close(c.closedCh)
		}
		if c.unsub != nil {
			c.unsub()
		}
		c.winMu.Lock()
		finalSeq := c.nextTxSeq
		c.winCond.Broadcast()
		c.winMu.Unlock()
		c.rxMu.Lock()
		c.rxCond.Broadcast()
		c.rxMu.Unlock()
		if c.ownBus && c.bus != nil {
			go func(b *SignalBus, fSeq uint32) {
				_ = c.packAndSend(arqFlagFIN, fSeq, 0, nil)
				time.Sleep(80 * time.Millisecond)
				b.Close()
			}(c.bus, finalSeq)
		} else {
			go func(fSeq uint32) { _ = c.packAndSend(arqFlagFIN, fSeq, 0, nil) }(finalSeq)
		}
	})
	return nil
}

func writeFullBytes(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
