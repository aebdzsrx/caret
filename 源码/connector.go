package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PeerBeacon 描述一个端点动态探测到的全部可达路径（全部经 InviteKey 端到端加密后在局域网或公共信令中交换）。
type PeerBeacon struct {
	TCPAddrs    []string `json:"tcp,omitempty"`
	TunnelURL   string   `json:"tunnel,omitempty"`
	TunnelState string   `json:"tunnel_state,omitempty"`
	RelayURL    string   `json:"relay,omitempty"`
	UnixMilli   int64    `json:"ts"`
}

type arqSynOffer struct {
	StreamID uint64     `json:"sid"`
	Peer     PeerBeacon `json:"peer"`
}

const maxSeenHelloNonces = 2048

func establishSecureFrameConn(ctx context.Context, raw io.ReadWriteCloser, key InviteKey, isInitiator bool) (*SecureFrameConn, error) {
	return establishSecureFrameConnChecked(ctx, raw, key, isInitiator, nil)
}

func establishSecureFrameConnChecked(ctx context.Context, raw io.ReadWriteCloser, key InviteKey, isInitiator bool, checkClientNonce func([16]byte) bool) (*SecureFrameConn, error) {
	handshakeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return establishSecureFrameConnWithReplayCheck(handshakeCtx, raw, key, isInitiator, checkClientNonce)
}

// HostEndpoint 负责在被连接侧（B 端或大文件接收端）同时挂载四级接入层，并支持断线后自动重连恢复。
type HostEndpoint struct {
	ctx         context.Context
	cancel      context.CancelFunc
	key         InviteKey
	tcpLn       net.Listener
	tcpPort     int
	primaryIP   net.IP
	signalMu    sync.Mutex
	bus         *SignalBus
	relayURL    string
	onNote      func(string)
	mu          sync.RWMutex
	tunnelURL   string
	tunnelState string
	nonceMu     sync.Mutex
	seenHelloA  map[[16]byte]struct{}
	incomingCh  chan acceptedStream
	dialedPeer  sync.Map
}

type acceptedStream struct {
	conn       *SecureFrameConn
	kind       TransportKind
	desc       string
	acceptedAt time.Time
	relayDone  chan struct{}
}

func StartHostEndpoint(parent context.Context, key InviteKey, toolsDir string, onNote func(string), relayURLs ...string) (*HostEndpoint, error) {
	ctx, cancel := context.WithCancel(parent)
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		cancel()
		return nil, fmt.Errorf("无法开启本地动态端口监听：%w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	eps := CollectLocalEndpoints()
	var primaryIP net.IP
	if len(eps.LANIPv4) > 0 {
		primaryIP = net.ParseIP(eps.LANIPv4[0])
	}

	h := &HostEndpoint{
		ctx:         ctx,
		cancel:      cancel,
		key:         key,
		tcpLn:       ln,
		tcpPort:     port,
		primaryIP:   primaryIP,
		tunnelState: TunnelStateNone,
		seenHelloA:  make(map[[16]byte]struct{}),
		incomingCh:  make(chan acceptedStream, 16),
		onNote:      onNote,
	}
	if len(relayURLs) > 0 {
		h.relayURL = strings.TrimSpace(relayURLs[0])
	}

	go h.acceptTCPLoop()

	if wsPort, wsErr := StartLocalWSTunnelTarget(ctx, func(wsConn io.ReadWriteCloser) {
		h.completeHandshake(wsConn, TransportTunnel, "Cloudflare 加密隧道 (WSS)")
	}); wsErr == nil {
		StartPortableCloudflaredWithState(ctx, toolsDir, wsPort, func(state, url string) {
			h.mu.Lock()
			prevURL := h.tunnelURL
			changed := (h.tunnelState != state) || (h.tunnelURL != url)
			h.tunnelState = state
			h.tunnelURL = url
			h.mu.Unlock()
			if changed {
				h.publishBeacon()
			}
			if onNote != nil && prevURL != url {
				if url == "" && prevURL != "" {
					onNote("Cloudflare 隧道连接断开，后台自动重连中...")
				} else if url != "" {
					onNote("Cloudflare 加密隧道已就绪（支持异地穿透）")
				}
			}
		})
	}

	if h.relayURL != "" {
		if onNote != nil {
			onNote("自建 WSS 加密中继已挂载，等待配对接入")
		}
		go h.acceptRelayLoop()
	}

	StartLANResponder(ctx, key, h.currentBeacon, func(peer PeerBeacon) {
		h.notePeerEndpoints(peer)
		h.tryReverseDialPeer(peer)
	})

	go h.startSignalBus()
	return h, nil
}

func (h *HostEndpoint) startSignalBus() {
	backoff := 2 * time.Second
	for {
		bus, err := ConnectSignalBus(h.ctx)
		if err == nil {
			h.attachSignalBus(bus)
			return
		}
		if h.ctx.Err() != nil {
			return
		}
		// 首轮全败并不代表公共节点永久不可用：DNS 抖动、TLS 握手被临时干扰都会自愈。
		select {
		case <-h.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (h *HostEndpoint) attachSignalBus(bus *SignalBus) {
	key := h.key
	rv := key.RendezvousID()
	_ = bus.Subscribe("ra05/join/"+rv, func(cipherBytes []byte) {
		plain, err := key.OpenBeacon("join", cipherBytes)
		if err != nil {
			return
		}
		var peer PeerBeacon
		if json.Unmarshal(plain, &peer) == nil {
			h.notePeerEndpoints(peer)
			go h.tryReverseDialPeer(peer)
			h.publishBeacon()
		}
	})
	_ = bus.Subscribe("ra05/syn/"+rv, func(cipherBytes []byte) {
		plain, err := key.OpenBeacon("syn", cipherBytes)
		if err != nil {
			return
		}
		var syn arqSynOffer
		if json.Unmarshal(plain, &syn) != nil || syn.StreamID == 0 {
			return
		}
		keyTag := fmt.Sprintf("arq-%x", syn.StreamID)
		if _, loaded := h.dialedPeer.LoadOrStore(keyTag, true); loaded {
			return
		}
		arq := newARQStreamConn(bus, key, syn.StreamID, false)
		go h.completeHandshake(arq, TransportMQTTBus, "公共信令保底通道 (MQTT-TLS · 低速)")
	})
	h.signalMu.Lock()
	if h.ctx.Err() != nil {
		h.signalMu.Unlock()
		bus.Close()
		return
	}
	h.bus = bus
	h.signalMu.Unlock()
	// 任意单节点断线重连完成订阅后立即补发 Retain 信标，消除 12s 轮询空窗。
	bus.SetOnBrokerAttach(h.publishBeacon)
	h.publishBeacon()
	h.beaconRefreshLoop()
}

// OfflineCode 优先输出短小且免受家庭光猫/防火墙 IPv6 入站拦截影响的 26 位局域网/组网 IPv4 直连码，
// 仅在无可用 IPv4 地址时才回退生成 45 位公网 IPv6 直连码。
func (h *HostEndpoint) OfflineCode() string {
	eps := CollectLocalEndpoints()
	if len(eps.LANIPv4) > 0 {
		return h.key.OfflineDirectCode(net.ParseIP(eps.LANIPv4[0]), h.tcpPort)
	}
	if h.primaryIP != nil {
		return h.key.OfflineDirectCode(h.primaryIP, h.tcpPort)
	}
	if len(eps.GlobalIPv6) > 0 {
		return h.key.OfflineDirectCode(net.ParseIP(eps.GlobalIPv6[0]), h.tcpPort)
	}
	return ""
}

func (h *HostEndpoint) OfflineCodeTarget() string {
	eps := CollectLocalEndpoints()
	if len(eps.LANIPv4) > 0 {
		return net.JoinHostPort(eps.LANIPv4[0], strconv.Itoa(h.tcpPort))
	}
	if h.primaryIP != nil {
		return net.JoinHostPort(h.primaryIP.String(), strconv.Itoa(h.tcpPort))
	}
	if len(eps.GlobalIPv6) > 0 {
		return net.JoinHostPort(eps.GlobalIPv6[0], strconv.Itoa(h.tcpPort))
	}
	return ""
}

func (h *HostEndpoint) DirectAddresses() []string {
	return append([]string(nil), h.currentBeacon().TCPAddrs...)
}

func (h *HostEndpoint) notePeerEndpoints(peer PeerBeacon) {
	if h.onNote == nil || len(peer.TCPAddrs) == 0 {
		return
	}
	h.onNote("对端直连地址与端口：" + formatDirectAddresses(peer.TCPAddrs))
}

func formatDirectAddresses(addrs []string) string {
	seen := make(map[string]struct{}, len(addrs))
	unique := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		clean := sanitizeSingleLine(addr)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		unique = append(unique, clean)
	}
	if len(unique) == 0 {
		return "无可用直连地址"
	}
	return strings.Join(unique, "、")
}

func (h *HostEndpoint) currentBeacon() PeerBeacon {
	eps := CollectLocalEndpoints()
	var addrs []string
	portStr := strconv.Itoa(h.tcpPort)
	for _, ip := range eps.LANIPv4 {
		addrs = append(addrs, net.JoinHostPort(ip, portStr))
	}
	for _, ip6 := range eps.GlobalIPv6 {
		addrs = append(addrs, net.JoinHostPort(ip6, portStr))
	}
	h.mu.RLock()
	turl := h.tunnelURL
	tstate := h.tunnelState
	h.mu.RUnlock()
	return PeerBeacon{
		TCPAddrs:    addrs,
		TunnelURL:   turl,
		TunnelState: tstate,
		RelayURL:    h.relayURL,
		UnixMilli:   time.Now().UnixMilli(),
	}
}

func (h *HostEndpoint) publishBeacon() {
	h.signalMu.Lock()
	defer h.signalMu.Unlock()
	if h.bus == nil {
		return
	}
	raw, _ := json.Marshal(h.currentBeacon())
	sealed, err := h.key.SealBeacon("wan-beacon", raw)
	if err != nil {
		return
	}
	_ = h.bus.Publish("ra05/b/"+h.key.RendezvousID(), sealed, true)
}

func (h *HostEndpoint) beaconRefreshLoop() {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-ticker.C:
			h.publishBeacon()
		}
	}
}

func (h *HostEndpoint) acceptTCPLoop() {
	// 限制并发握手数，防恶意端口连接洪泛
	handshakeSem := make(chan struct{}, 16)
	var ipMu sync.Mutex
	ipActive := make(map[string]int)
	for {
		conn, err := h.tcpLn.Accept()
		if err != nil {
			if h.ctx.Err() != nil {
				return
			}
			continue
		}
		ip := ""
		if host, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String()); splitErr == nil {
			ip = host
		}
		// 单 IP 最多占 4 个握手槽：避免一个来源用少量半开 TCP 就锁死全部门禁名额。
		ipMu.Lock()
		if ip != "" && ipActive[ip] >= 4 {
			ipMu.Unlock()
			_ = conn.Close()
			continue
		}
		if ip != "" {
			ipActive[ip]++
		}
		ipMu.Unlock()
		releaseIP := func() {
			if ip == "" {
				return
			}
			ipMu.Lock()
			ipActive[ip]--
			if ipActive[ip] <= 0 {
				delete(ipActive, ip)
			}
			ipMu.Unlock()
		}
		select {
		case handshakeSem <- struct{}{}:
		default:
			releaseIP()
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer func() { <-handshakeSem }()
			defer releaseIP()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			var dir [1]byte
			if _, err := io.ReadFull(c, dir[:]); err != nil || dir[0] != 'F' {
				_ = c.Close()
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			h.completeHandshake(c, TransportDirect, fmt.Sprintf("局域网/公网直连 (%s)", c.RemoteAddr().String()))
		}(conn)
	}
}

func (h *HostEndpoint) tryReverseDialPeer(peer PeerBeacon) {
	if len(peer.TCPAddrs) == 0 {
		return
	}
	candidates := peer.TCPAddrs
	if len(candidates) > 8 {
		candidates = candidates[:8]
	}
	conn, addr, err := RaceDirectTCP(h.ctx, candidates, 900*time.Millisecond)
	if err != nil {
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if err := writeFullBytes(conn, []byte{'R'}); err != nil {
		_ = conn.Close()
		return
	}
	h.completeHandshake(conn, TransportDirect, fmt.Sprintf("反向穿透直连 (%s)", addr))
}

func (h *HostEndpoint) checkHelloNonce(nonce [16]byte) bool {
	h.nonceMu.Lock()
	defer h.nonceMu.Unlock()
	if h.seenHelloA == nil {
		h.seenHelloA = make(map[[16]byte]struct{})
	}
	if _, dup := h.seenHelloA[nonce]; dup {
		return false
	}
	if len(h.seenHelloA) >= maxSeenHelloNonces {
		h.seenHelloA = make(map[[16]byte]struct{})
	}
	h.seenHelloA[nonce] = struct{}{}
	return true
}

func (h *HostEndpoint) completeHandshake(raw io.ReadWriteCloser, kind TransportKind, desc string) {
	sec, err := establishSecureFrameConnChecked(h.ctx, raw, h.key, false, h.checkHelloNonce)
	if err != nil {
		_ = raw.Close()
		return
	}
	item := acceptedStream{
		conn:       sec,
		kind:       kind,
		desc:       desc,
		acceptedAt: time.Now(),
	}
	for {
		select {
		case h.incomingCh <- item:
			return
		case <-h.ctx.Done():
			_ = sec.Close()
			return
		default:
			// 队列满时淘汰队首最老未消费的竞速落选连接，绝不误关对端刚选中的最新胜出通道
			select {
			case stale := <-h.incomingCh:
				_ = stale.conn.Close()
				if stale.relayDone != nil {
					close(stale.relayDone)
				}
			default:
			}
		}
	}
}

func (h *HostEndpoint) acceptRelayLoop() {
	for h.ctx.Err() == nil {
		raw, err := dialRendezvousRelay(h.ctx, h.relayURL, h.key, "b")
		if err != nil {
			if h.onNote != nil && h.ctx.Err() == nil {
				h.onNote("自建 WSS 中继暂不可达，稍后重试：" + sanitizeSingleLine(err.Error()))
			}
			if !waitForMQTTReconnect(h.ctx, 2*time.Second) {
				return
			}
			continue
		}
		sec, err := establishSecureFrameConnChecked(h.ctx, raw, h.key, false, h.checkHelloNonce)
		if err != nil {
			_ = raw.Close()
			if !waitForMQTTReconnect(h.ctx, 2*time.Second) {
				return
			}
			continue
		}
		relayDone := make(chan struct{})
		item := acceptedStream{
			conn:       sec,
			kind:       TransportRelay,
			desc:       "自建加密中继 (WSS)",
			acceptedAt: time.Now(),
			relayDone:  relayDone,
		}
		select {
		case h.incomingCh <- item:
		case <-h.ctx.Done():
			_ = sec.Close()
			return
		}
		select {
		case <-relayDone:
		case <-h.ctx.Done():
			_ = sec.Close()
			return
		}
	}
}

func (h *HostEndpoint) AcceptSession(ctx context.Context) (*MuxSession, error) {
	for {
		select {
		case item := <-h.incomingCh:
			// 过滤此前多路并发竞速时滞留在缓冲队列中、已被对端关闭的陈旧连接
			if item.conn.closed.Load() || time.Since(item.acceptedAt) > 4*time.Second {
				_ = item.conn.Close()
				if item.relayDone != nil {
					close(item.relayDone)
				}
				continue
			}
			sess := NewMuxSessionWithKind(item.conn, item.kind, item.desc)
			if item.relayDone != nil {
				go func() {
					<-sess.Done()
					close(item.relayDone)
				}()
			}
			return sess, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-h.ctx.Done():
			return nil, h.ctx.Err()
		}
	}
}

func (h *HostEndpoint) Close() {
	h.signalMu.Lock()
	if h.bus != nil {
		_ = h.bus.Publish("ra05/b/"+h.key.RendezvousID(), []byte{}, true)
		h.bus.Close()
		h.bus = nil
	}
	h.cancel()
	h.signalMu.Unlock()
	_ = h.tcpLn.Close()
	for {
		select {
		case item := <-h.incomingCh:
			_ = item.conn.Close()
			if item.relayDone != nil {
				close(item.relayDone)
			}
		default:
			return
		}
	}
}

// ConnectByKey 供发起方（A 端或大文件发送方）凭临时密钥在任意两台电脑间动态寻址并按最优链路并行建连：
// 持续接收晚到信标（如 B 端数秒后就绪的 TunnelURL），并行推进 Direct / Relay / Tunnel，
// 按 TunnelState 动态控制隧道优先等待窗口，并在纯 443 等严苛受限网络下输出精确诊断信息。
func ConnectByKey(parent context.Context, key InviteKey, onProgress func(string), relayURLs ...string) (*MuxSession, error) {
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()

	attemptCtx, cancelAttempts := context.WithCancel(ctx)
	defer cancelAttempts()

	busCtx, cancelBus := context.WithCancel(parent)
	var bus *SignalBus
	busTransferred := false
	defer func() {
		if !busTransferred {
			cancelBus()
			if bus != nil {
				bus.Close()
			}
		}
	}()

	type candidateWin struct {
		sec  *SecureFrameConn
		kind TransportKind
		desc string
	}
	winCh := make(chan candidateWin, 12)
	var candidateWG sync.WaitGroup
	var candMu sync.Mutex
	candClosed := false
	defer func() {
		cancelAttempts()
		candMu.Lock()
		candClosed = true
		candMu.Unlock()
		go func() {
			candidateWG.Wait()
			for {
				select {
				case loser := <-winCh:
					_ = loser.sec.Close()
				default:
					return
				}
			}
		}()
	}()

	pushCandidate := func(raw io.ReadWriteCloser, kind TransportKind, desc string) bool {
		sec, err := establishSecureFrameConn(attemptCtx, raw, key, true)
		if err != nil {
			_ = raw.Close()
			return false
		}
		select {
		case winCh <- candidateWin{sec: sec, kind: kind, desc: desc}:
			return true
		case <-attemptCtx.Done():
			_ = sec.Close()
			return false
		}
	}

	var myBeacon PeerBeacon
	revLn, _ := net.Listen("tcp", ":0")
	if revLn != nil {
		defer revLn.Close()
		revPort := strconv.Itoa(revLn.Addr().(*net.TCPAddr).Port)
		eps := CollectLocalEndpoints()
		for _, ip := range eps.LANIPv4 {
			myBeacon.TCPAddrs = append(myBeacon.TCPAddrs, net.JoinHostPort(ip, revPort))
		}
		for _, ip6 := range eps.GlobalIPv6 {
			myBeacon.TCPAddrs = append(myBeacon.TCPAddrs, net.JoinHostPort(ip6, revPort))
		}
		go func() {
			for {
				c, err := revLn.Accept()
				if err != nil {
					return
				}
				candMu.Lock()
				if candClosed {
					candMu.Unlock()
					_ = c.Close()
					return
				}
				candidateWG.Add(1)
				candMu.Unlock()
				go func(conn net.Conn) {
					defer candidateWG.Done()
					_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
					var dir [1]byte
					if _, err := io.ReadFull(conn, dir[:]); err != nil || dir[0] != 'R' {
						_ = conn.Close()
						return
					}
					_ = conn.SetReadDeadline(time.Time{})
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					addr := conn.RemoteAddr().String()
					_ = pushCandidate(conn, TransportDirect, "反向穿透直连 ("+addr+")")
				}(c)
			}
		}()
	}

	// 手动直连码优先绕过信令直接拨号
	if key.DirectIP != nil && key.DirectPt > 0 {
		target := net.JoinHostPort(key.DirectIP.String(), strconv.Itoa(key.DirectPt))
		if onProgress != nil {
			onProgress("正在尝试手动直连 " + target + " ...")
		}
		if c, addr, err := dialForwardTCP(ctx, []string{target}, 3*time.Second); err == nil {
			if sec, hErr := establishSecureFrameConn(ctx, c, key, true); hErr == nil {
				return NewMuxSessionWithKind(sec, TransportDirect, "手动直连 ("+addr+")"), nil
			}
		}
	}

	if onProgress != nil {
		onProgress("本机候选地址：" + formatDirectAddresses(myBeacon.TCPAddrs))
		onProgress("正在并行探测局域网直连、加密隧道与跨网信令...")
	}

	beaconCh := make(chan PeerBeacon, 8)
	hasRelay := false
	var relayOnce sync.Once
	startRelay := func(baseURL string) {
		trimmed := strings.TrimSpace(baseURL)
		if trimmed == "" {
			return
		}
		relayOnce.Do(func() {
			hasRelay = true
			candidateWG.Add(1)
			go func() {
				defer candidateWG.Done()
				backoff := time.Second
				for attemptCtx.Err() == nil {
					relay, err := dialRendezvousRelay(attemptCtx, trimmed, key, "a")
					if err == nil {
						if pushCandidate(relay, TransportRelay, "自建加密中继 (WSS)") {
							return
						}
					}
					if !waitForMQTTReconnect(attemptCtx, backoff) {
						return
					}
					backoff = nextMQTTBackoff(backoff)
				}
			}()
		})
	}
	if len(relayURLs) > 0 {
		startRelay(relayURLs[0])
	}

	lanCtx, stopLAN := context.WithCancel(attemptCtx)
	defer stopLAN()
	go func() {
		if b, ok := DiscoverLAN(lanCtx, key, myBeacon); ok {
			select {
			case beaconCh <- b:
			case <-attemptCtx.Done():
			}
		}
	}()

	busReady := make(chan *SignalBus, 1)
	go func() {
		b, err := ConnectSignalBus(busCtx)
		if err != nil {
			select {
			case busReady <- nil:
			case <-busCtx.Done():
			}
			return
		}
		rv := key.RendezvousID()
		_ = b.Subscribe("ra05/b/"+rv, func(cipherBytes []byte) {
			if len(cipherBytes) == 0 {
				return
			}
			plain, err := key.OpenBeacon("wan-beacon", cipherBytes)
			if err != nil {
				return
			}
			var peer PeerBeacon
			if json.Unmarshal(plain, &peer) == nil {
				select {
				case beaconCh <- peer:
				default:
				}
			}
		})
		rawJoin, _ := json.Marshal(myBeacon)
		if sealed, err := key.SealBeacon("join", rawJoin); err == nil {
			_ = b.Publish("ra05/join/"+rv, sealed, false)
		}
		select {
		case busReady <- b:
		case <-busCtx.Done():
			b.Close()
		}
	}()

	dialedTCP := make(map[string]bool)
	dialedTunnel := make(map[string]bool)
	directDoneCh := make(chan struct{}, 4)
	tunnelDoneCh := make(chan struct{}, 4)

	sawBeacon := false
	printedPeerTCP := false
	printedTunnel := false
	peerTunnelState := ""
	directInFlight := 0
	tunnelInFlight := 0
	directPreferActive := false
	directWindowExpired := false
	tunnelWindowExpired := false
	relayWindowExpired := true

	var stagedNonDirect *candidateWin
	defer func() {
		if stagedNonDirect != nil {
			_ = stagedNonDirect.sec.Close()
		}
	}()

	var directPreferCh <-chan time.Time
	var directWindowCh <-chan time.Time
	var tunnelWindowCh <-chan time.Time
	var relayWindowCh <-chan time.Time
	noBeaconARQTimer := time.NewTimer(6 * time.Second)
	defer noBeaconARQTimer.Stop()
	noBeaconARQReady := false

	if hasRelay {
		relayWindowExpired = false
		rt := time.NewTimer(1500 * time.Millisecond)
		defer rt.Stop()
		relayWindowCh = rt.C
	}

	type arqWin struct {
		arq *arqStreamConn
		sec *SecureFrameConn
	}
	arqWinCh := make(chan arqWin, 1)
	arqStarted := false
	var activeARQ *arqStreamConn
	defer func() {
		if activeARQ != nil && !busTransferred {
			_ = activeARQ.Close()
		}
	}()

	maybeStartARQ := func() {
		if arqStarted || bus == nil {
			return
		}
		if !sawBeacon {
			if !noBeaconARQReady {
				return
			}
		} else {
			if directInFlight > 0 && !directWindowExpired {
				return
			}
			if tunnelInFlight > 0 {
				return
			}
			if len(dialedTunnel) == 0 && !tunnelWindowExpired {
				return
			}
			if hasRelay && !relayWindowExpired {
				return
			}
		}

		arqStarted = true
		if onProgress != nil {
			onProgress("直连与隧道未通，正在切换公共信令保底通道（低速，大文件建议配直连或 --relay）...")
		}
		var sidBuf [8]byte
		_, _ = rand.Read(sidBuf[:])
		sid := binary.BigEndian.Uint64(sidBuf[:])
		if sid == 0 {
			sid = 1
		}
		arq := newARQStreamConn(bus, key, sid, true)
		activeARQ = arq
		rawSyn, _ := json.Marshal(arqSynOffer{StreamID: sid, Peer: myBeacon})
		synTopic := "ra05/syn/" + key.RendezvousID()
		sealedSyn, synErr := key.SealBeacon("syn", rawSyn)
		publishSyn := func() {
			if synErr == nil {
				_ = bus.Publish(synTopic, sealedSyn, false)
			}
		}
		publishSyn()

		candidateWG.Add(1)
		go func(b *SignalBus) {
			defer candidateWG.Done()
			type hsRes struct {
				sec *SecureFrameConn
				err error
			}
			hsCh := make(chan hsRes, 1)
			go func() {
				sec, err := establishSecureFrameConn(attemptCtx, arq, key, true)
				hsCh <- hsRes{sec: sec, err: err}
			}()
			synTicker := time.NewTicker(800 * time.Millisecond)
			defer synTicker.Stop()
			for {
				select {
				case res := <-hsCh:
					if res.err != nil {
						_ = arq.Close()
						return
					}
					select {
					case arqWinCh <- arqWin{arq: arq, sec: res.sec}:
					case <-attemptCtx.Done():
						_ = res.sec.Close()
						_ = arq.Close()
					}
					return
				case <-synTicker.C:
					publishSyn()
				case <-attemptCtx.Done():
					_ = arq.Close()
					return
				}
			}
		}(bus)
	}

	handleBeacon := func(b PeerBeacon) {
		firstBeacon := !sawBeacon
		sawBeacon = true
		stopLAN()

		if b.RelayURL != "" {
			wasRelay := hasRelay
			startRelay(b.RelayURL)
			if !wasRelay && hasRelay {
				relayWindowExpired = false
				rt := time.NewTimer(1500 * time.Millisecond)
				relayWindowCh = rt.C
			}
		}

		var freshTCP []string
		for _, addr := range b.TCPAddrs {
			clean := strings.TrimSpace(addr)
			if clean != "" && !dialedTCP[clean] {
				dialedTCP[clean] = true
				freshTCP = append(freshTCP, clean)
			}
		}
		if len(freshTCP) > 0 {
			if !printedPeerTCP && onProgress != nil {
				printedPeerTCP = true
				onProgress("对端直连地址与端口：" + formatDirectAddresses(b.TCPAddrs))
			}
			if firstBeacon {
				directPreferActive = true
				pt := time.NewTimer(250 * time.Millisecond)
				directPreferCh = pt.C
				wt := time.NewTimer(1150 * time.Millisecond)
				directWindowCh = wt.C
			}
			directInFlight++
			candidateWG.Add(1)
			go func(addrs []string) {
				defer candidateWG.Done()
				c, addr, err := dialForwardTCP(attemptCtx, addrs, 1200*time.Millisecond)
				if err == nil && pushCandidate(c, TransportDirect, "局域网/公网直连 ("+addr+")") {
					return
				}
				select {
				case directDoneCh <- struct{}{}:
				default:
				}
			}(freshTCP)
		} else if firstBeacon {
			directWindowExpired = true
		}

		if b.TunnelState != "" {
			peerTunnelState = b.TunnelState
		}
		switch peerTunnelState {
		case TunnelStateNone, TunnelStateFailed:
			// 对端明确无隧道或隧道受阻（如 7844 被封）：0ms 结束隧道等待窗口。
			tunnelWindowExpired = true
		case TunnelStateStarting, "":
			if firstBeacon && b.TunnelURL == "" && tunnelWindowCh == nil {
				tt := time.NewTimer(4500 * time.Millisecond)
				tunnelWindowCh = tt.C
			}
		}

		turl := strings.TrimSpace(b.TunnelURL)
		if turl != "" && !dialedTunnel[turl] {
			dialedTunnel[turl] = true
			tunnelWindowExpired = true
			if !printedTunnel && onProgress != nil {
				printedTunnel = true
				onProgress("正在接入 Cloudflare 加密隧道...")
			}
			tunnelInFlight++
			candidateWG.Add(1)
			go func(targetURL string) {
				defer candidateWG.Done()
				wsConn, err := DialWSTunnel(attemptCtx, targetURL, 7*time.Second)
				if err == nil && pushCandidate(wsConn, TransportTunnel, "Cloudflare 加密隧道 (WSS)") {
					return
				}
				select {
				case tunnelDoneCh <- struct{}{}:
				default:
				}
			}(turl)
		}
	}

	for {
		select {
		case w := <-winCh:
			if w.kind == TransportDirect || !directPreferActive {
				return NewMuxSessionWithKind(w.sec, w.kind, w.desc), nil
			}
			// 直连 250ms 短保护期内暂存首个非直连候选，给同局域网直连优先权。
			if stagedNonDirect == nil || (w.kind == TransportTunnel && stagedNonDirect.kind != TransportTunnel) {
				if stagedNonDirect != nil {
					_ = stagedNonDirect.sec.Close()
				}
				cp := w
				stagedNonDirect = &cp
			} else {
				_ = w.sec.Close()
			}

		case aw := <-arqWinCh:
			if stagedNonDirect != nil {
				win := stagedNonDirect
				stagedNonDirect = nil
				_ = aw.sec.Close()
				_ = aw.arq.Close()
				return NewMuxSessionWithKind(win.sec, win.kind, win.desc), nil
			}
			aw.arq.ownBus = true
			bus.SetParentCancel(cancelBus)
			busTransferred = true
			return NewMuxSessionWithKind(aw.sec, TransportMQTTBus, "公共信令保底通道 (MQTT-TLS · 低速)"), nil

		case b := <-beaconCh:
			handleBeacon(b)
			maybeStartARQ()

		case gotBus := <-busReady:
			busReady = nil
			bus = gotBus
			maybeStartARQ()

		case <-directPreferCh:
			directPreferCh = nil
			directPreferActive = false
			if stagedNonDirect != nil {
				win := stagedNonDirect
				stagedNonDirect = nil
				return NewMuxSessionWithKind(win.sec, win.kind, win.desc), nil
			}

		case <-directDoneCh:
			if directInFlight > 0 {
				directInFlight--
			}
			if directInFlight == 0 {
				directPreferActive = false
				directWindowExpired = true
				if stagedNonDirect != nil {
					win := stagedNonDirect
					stagedNonDirect = nil
					return NewMuxSessionWithKind(win.sec, win.kind, win.desc), nil
				}
			}
			maybeStartARQ()

		case <-directWindowCh:
			directWindowCh = nil
			directWindowExpired = true
			maybeStartARQ()

		case <-tunnelDoneCh:
			if tunnelInFlight > 0 {
				tunnelInFlight--
			}
			maybeStartARQ()

		case <-tunnelWindowCh:
			tunnelWindowCh = nil
			tunnelWindowExpired = true
			maybeStartARQ()

		case <-relayWindowCh:
			relayWindowCh = nil
			relayWindowExpired = true
			maybeStartARQ()

		case <-noBeaconARQTimer.C:
			noBeaconARQReady = true
			maybeStartARQ()

		case <-ctx.Done():
			if stagedNonDirect != nil {
				win := stagedNonDirect
				stagedNonDirect = nil
				return NewMuxSessionWithKind(win.sec, win.kind, win.desc), nil
			}
			if bus == nil && !sawBeacon && !hasRelay {
				return nil, errors.New("网络受限无法建立连接：局域网直连不可达，且公共信令端口（TCP 8883/8886）连接失败。若当前处于仅放行出站 TCP 443 的严苛防火墙环境（同时封禁了直连、Cloudflare 隧道 UDP/TCP 7844 与 MQTT 8883/8886），请使用 26/45 位可达直连码，或通过 --relay 指定部署在 443 端口的自有 HTTPS/WSS 中继服务")
			}
			if !sawBeacon {
				return nil, errors.New("未找到匹配该密钥的在线设备（请确认对方已启动并显示该密钥，或检查网络防火墙限制）")
			}
			if peerTunnelState == TunnelStateFailed {
				return nil, errors.New("已发现对端信标，但直连不可达、对端高速隧道（UDP/TCP 7844）受阻且保底通道未能完成握手；若处于严苛受限防火墙环境，请配置 --relay 443 端口自有中继服务")
			}
			return nil, errors.New("所有直连、高速隧道与加密保底路径均未能完成握手（若处于仅放行 TCP 443 的受限网络，请配置 --relay 中继服务）")
		}
	}
}

func dialForwardTCP(ctx context.Context, addrs []string, timeout time.Duration) (net.Conn, string, error) {
	c, addr, err := RaceDirectTCP(ctx, addrs, timeout)
	if err != nil {
		return nil, "", err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if err := writeFullBytes(c, []byte{'F'}); err != nil {
		_ = c.Close()
		return nil, "", err
	}
	return c, addr, nil
}
