// Untrusted-blind WebSocket ciphertext rendezvous relay daemon.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"remoteassist/internal/ws"
)

const (
	readyMessage            = "RA05READY"
	pendingLifetime         = 5 * time.Minute
	pingInterval            = 25 * time.Second
	idleReadTimeout         = 75 * time.Second
	bridgeWriteTimeout      = 30 * time.Second
	maxRelayRooms           = 4096
	defaultMaxPendingPerIP  = 32
	defaultMaxActivePerIP   = 16
	minTokenBucketBurstByte = 64 * 1024
)

var (
	errTooManyActiveIP   = errors.New("too many active relay rooms from single IP")
	errRoomQuotaExceeded = errors.New("relay room traffic quota exceeded")
)

type relayConfig struct {
	AuthToken       string
	TrustedProxies  []netip.Prefix
	MaxPendingPerIP int
	MaxActivePerIP  int
	MaxRoomMbps     float64
	MaxRoomBytes    int64
}

type relayHub struct {
	authToken       string
	trustedProxies  []netip.Prefix
	maxPendingPerIP int
	maxActivePerIP  int
	maxRoomMbps     float64
	maxRoomBytes    int64
	mu              sync.Mutex
	rooms           map[string]*relayRoom
	pendingIP       map[string]int
	activeIP        map[string]int
	conns           map[*ws.Conn]struct{}
	closed          bool
}

type relayRoom struct {
	a          *pendingSide
	b          *pendingSide
	active     bool
	activeIPs  []string
	startedAt  time.Time
	done       chan struct{}
	finishOnce sync.Once
}

type pendingSide struct {
	conn       *ws.Conn
	clientIP   string
	reader     *streamReader
	paired     chan struct{}
	canceled   chan struct{}
	cancelOnce sync.Once
	ipReleased bool
	peer       *pendingSide
	bridge     bool
}

func (s *pendingSide) cancel() {
	s.cancelOnce.Do(func() { close(s.canceled) })
}

func newRelayHub() *relayHub {
	return newRelayHubWithToken("")
}

func newRelayHubWithToken(token string) *relayHub {
	return newRelayHubWithConfig(relayConfig{
		AuthToken:       token,
		MaxPendingPerIP: defaultMaxPendingPerIP,
		MaxActivePerIP:  defaultMaxActivePerIP,
	})
}

func newRelayHubWithConfig(cfg relayConfig) *relayHub {
	var proxies []netip.Prefix
	if len(cfg.TrustedProxies) > 0 {
		proxies = append([]netip.Prefix(nil), cfg.TrustedProxies...)
	}
	return &relayHub{
		authToken:       strings.TrimSpace(cfg.AuthToken),
		trustedProxies:  proxies,
		maxPendingPerIP: cfg.MaxPendingPerIP,
		maxActivePerIP:  cfg.MaxActivePerIP,
		maxRoomMbps:     cfg.MaxRoomMbps,
		maxRoomBytes:    cfg.MaxRoomBytes,
		rooms:           make(map[string]*relayRoom),
		pendingIP:       make(map[string]int),
		activeIP:        make(map[string]int),
		conns:           make(map[*ws.Conn]struct{}),
	}
}

func validateStartupAuth(token string, allowOpen bool) error {
	if strings.TrimSpace(token) == "" && !allowOpen {
		return errors.New("安全拒绝启动：必须通过 --token 或 ASSIST_RELAY_TOKEN 配置访问令牌（若确认需开放给公网匿名使用，请显式传入 --allow-open）")
	}
	return nil
}

func parseTrustedProxies(spec string) ([]netip.Prefix, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []netip.Prefix
	for _, raw := range strings.Split(spec, ",") {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			pfx, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("无效的可信代理 CIDR %q: %w", item, err)
			}
			addr := pfx.Addr().Unmap()
			bits := pfx.Bits()
			if pfx.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("无效的可信代理 IP %q: %w", item, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func shortRoomTag(id string) string {
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:4])
}

func (h *relayHub) track(conn *ws.Conn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.conns[conn] = struct{}{}
	return true
}

func (h *relayHub) untrack(conn *ws.Conn) {
	h.mu.Lock()
	delete(h.conns, conn)
	h.mu.Unlock()
}

func (h *relayHub) releasePendingIPLocked(side *pendingSide) {
	if side == nil || side.ipReleased || side.clientIP == "" {
		return
	}
	side.ipReleased = true
	if cur := h.pendingIP[side.clientIP]; cur <= 1 {
		delete(h.pendingIP, side.clientIP)
	} else {
		h.pendingIP[side.clientIP] = cur - 1
	}
}

func (h *relayHub) register(id, role, clientIP string, conn *ws.Conn) (*pendingSide, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errors.New("relay is shutting down")
	}

	room := h.rooms[id]
	if room != nil && room.active {
		return nil, errors.New("rendezvous already has an active pair")
	}

	var current *pendingSide
	var other **pendingSide
	if room != nil {
		if role == "a" {
			current = room.a
			other = &room.b
		} else {
			current = room.b
			other = &room.a
		}
	}

	willPairNow := other != nil && *other != nil
	replacingSameIP := current != nil && !current.ipReleased && current.clientIP == clientIP
	if !willPairNow && h.maxPendingPerIP > 0 && clientIP != "" && !replacingSameIP && h.pendingIP[clientIP] >= h.maxPendingPerIP {
		return nil, errors.New("too many pending relay rooms from single IP")
	}

	var pairIPs []string
	if willPairNow {
		if (*other).clientIP != "" {
			pairIPs = append(pairIPs, (*other).clientIP)
		}
		if clientIP != "" && clientIP != (*other).clientIP {
			pairIPs = append(pairIPs, clientIP)
		}
		if h.maxActivePerIP > 0 {
			for _, ip := range pairIPs {
				if h.activeIP[ip] >= h.maxActivePerIP {
					return nil, errTooManyActiveIP
				}
			}
		}
	}

	if room == nil {
		if len(h.rooms) >= maxRelayRooms {
			return nil, errors.New("relay room capacity reached")
		}
		room = &relayRoom{done: make(chan struct{})}
		h.rooms[id] = room
		if role == "a" {
			other = &room.b
		} else {
			other = &room.a
		}
	}

	side := &pendingSide{
		conn:     conn,
		clientIP: clientIP,
		reader:   newStreamReader(conn),
		paired:   make(chan struct{}),
		canceled: make(chan struct{}),
	}

	if current != nil {
		// 同一角色的最新重连替换旧挂起连接
		h.releasePendingIPLocked(current)
		current.cancel()
		current.reader.Close()
	}
	if role == "a" {
		room.a = side
	} else {
		room.b = side
	}
	if *other != nil {
		h.releasePendingIPLocked(*other)
		side.ipReleased = true
		room.active = true
		room.activeIPs = pairIPs
		room.startedAt = time.Now()
		for _, ip := range pairIPs {
			h.activeIP[ip]++
		}
		side.peer = *other
		(*other).peer = side
		if role == "a" {
			side.bridge = true
		} else {
			(*other).bridge = true
		}
		close(side.paired)
		close((*other).paired)
	} else if clientIP != "" {
		h.pendingIP[clientIP]++
	}
	return side, nil
}

func (h *relayHub) removePending(id string, side *pendingSide) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.releasePendingIPLocked(side)
	room := h.rooms[id]
	if room == nil || room.active {
		return
	}
	if room.a == side {
		room.a = nil
	}
	if room.b == side {
		room.b = nil
	}
	if room.a == nil && room.b == nil {
		delete(h.rooms, id)
	}
}

func (h *relayHub) finishPair(id string, room *relayRoom, a, b *pendingSide) {
	h.finishPairWithStats(id, room, a, b, 0, 0, "closed")
}

func (h *relayHub) finishPairWithStats(id string, room *relayRoom, a, b *pendingSide, txAB, txBA int64, reason string) {
	room.finishOnce.Do(func() {
		a.reader.Close()
		b.reader.Close()
		_ = a.conn.Close()
		_ = b.conn.Close()
		h.mu.Lock()
		h.releasePendingIPLocked(a)
		h.releasePendingIPLocked(b)
		for _, ip := range room.activeIPs {
			if cur := h.activeIP[ip]; cur <= 1 {
				delete(h.activeIP, ip)
			} else {
				h.activeIP[ip] = cur - 1
			}
		}
		room.activeIPs = nil
		startedAt := room.startedAt
		if h.rooms[id] == room {
			delete(h.rooms, id)
		}
		remainingRooms := len(h.rooms)
		h.mu.Unlock()
		close(room.done)

		dur := time.Duration(0)
		if !startedAt.IsZero() {
			dur = time.Since(startedAt).Round(time.Millisecond)
		}
		if reason == "" {
			reason = "closed"
		}
		log.Printf("relay pair closed tag=%s dur=%s tx_ab=%d tx_ba=%d total=%d reason=%s rooms=%d",
			shortRoomTag(id), dur, txAB, txBA, txAB+txBA, reason, remainingRooms)
	})
}

func (h *relayHub) closeAll() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	connections := make([]*ws.Conn, 0, len(h.conns))
	for conn := range h.conns {
		connections = append(connections, conn)
	}
	rooms := h.rooms
	h.rooms = make(map[string]*relayRoom)
	clear(h.pendingIP)
	clear(h.activeIP)
	h.mu.Unlock()

	for _, room := range rooms {
		if room.a != nil {
			room.a.cancel()
			if room.a.reader != nil {
				room.a.reader.Close()
			}
		}
		if room.b != nil {
			room.b.cancel()
			if room.b.reader != nil {
				room.b.reader.Close()
			}
		}
		room.finishOnce.Do(func() { close(room.done) })
	}
	for _, conn := range connections {
		_ = conn.Close()
	}
}

func newRelayHandler(hub *relayHub) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/relay/", func(w http.ResponseWriter, r *http.Request) {
		hub.handleRelay(w, r)
	})
	return mux
}

func main() {
	listen := flag.String("listen", ":8080", "监听地址，例如 :8080 或 127.0.0.1:8080")
	tlsCert := flag.String("tls-cert", "", "TLS 证书文件路径")
	tlsKey := flag.String("tls-key", "", "TLS 私钥文件路径")
	tokenFlag := flag.String("token", "", "访问鉴权令牌（默认也可从 ASSIST_RELAY_TOKEN 读取；未传 --allow-open 时必填）")
	allowOpen := flag.Bool("allow-open", false, "显式允许无令牌匿名开放中转（默认关闭以防公网盗刷流量）")
	trustedProxy := flag.String("trusted-proxy", "", "可信反向代理 IP 或 CIDR 列表（逗号分隔，例如 127.0.0.1/32,::1/128），仅对来自这些地址的请求信任 X-Forwarded-For / X-Real-IP")
	maxPending := flag.Int("max-pending-per-ip", defaultMaxPendingPerIP, "单 IP 最大等待配对挂起房间数（<=0 表示不限）")
	maxActive := flag.Int("max-active-per-ip", defaultMaxActivePerIP, "单 IP 最大同时活跃配对房间数（<=0 表示不限）")
	maxRoomMbps := flag.Float64("max-room-mbps", 0, "单房间双向合计转发限速（Mbps，<=0 表示不限速；按量付费服务器防刷建议例如 50）")
	maxRoomGB := flag.Float64("max-room-gb", 0, "单房间累计转发流量熔断上限（GiB，<=0 表示不限；超限自动断开房间）")
	flag.Parse()

	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("--tls-cert 和 --tls-key 必须同时提供")
	}

	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("ASSIST_RELAY_TOKEN"))
	}
	if err := validateStartupAuth(token, *allowOpen); err != nil {
		log.Fatal(err)
	}
	proxies, err := parseTrustedProxies(*trustedProxy)
	if err != nil {
		log.Fatal(err)
	}

	var maxRoomBytes int64
	if *maxRoomGB > 0 {
		maxRoomBytes = int64(*maxRoomGB * 1024 * 1024 * 1024)
	}
	hub := newRelayHubWithConfig(relayConfig{
		AuthToken:       token,
		TrustedProxies:  proxies,
		MaxPendingPerIP: *maxPending,
		MaxActivePerIP:  *maxActive,
		MaxRoomMbps:     *maxRoomMbps,
		MaxRoomBytes:    maxRoomBytes,
	})
	server := &http.Server{
		Addr:              *listen,
		Handler:           newRelayHandler(hub),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if *tlsCert != "" {
		certificate, certErr := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if certErr != nil {
			_ = listener.Close()
			log.Fatal(certErr)
		}
		listener = tls.NewListener(listener, &tls.Config{
			Certificates: []tls.Certificate{certificate},
			MinVersion:   tls.VersionTLS12,
		})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		hub.closeAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	authMode := "token"
	if token == "" {
		authMode = "open(--allow-open)"
	}
	if *tlsCert == "" {
		log.Printf("relay listening on %s (plain HTTP; behind Caddy/Nginx TLS reverse proxy pass --trusted-proxy 127.0.0.1/32,::1/128) auth=%s pending/ip=%d active/ip=%d room_mbps=%.1f room_gb=%.2f",
			*listen, authMode, *maxPending, *maxActive, *maxRoomMbps, *maxRoomGB)
	} else {
		log.Printf("relay listening with TLS on %s auth=%s pending/ip=%d active/ip=%d room_mbps=%.1f room_gb=%.2f",
			*listen, authMode, *maxPending, *maxActive, *maxRoomMbps, *maxRoomGB)
	}
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func (h *relayHub) authorizeRequest(r *http.Request) bool {
	if h.authToken == "" {
		return true
	}
	got := strings.TrimSpace(r.Header.Get("X-Relay-Token"))
	if got == "" {
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			got = strings.TrimSpace(auth[7:])
		}
	}
	gotHash := sha256.Sum256([]byte(got))
	wantHash := sha256.Sum256([]byte(h.authToken))
	return subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) == 1
}

func extractClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func parseNormalizedIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if idx := strings.IndexByte(s, '%'); idx >= 0 {
		s = s[:idx]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func (h *relayHub) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, pfx := range h.trustedProxies {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (h *relayHub) resolveClientIP(r *http.Request) string {
	remoteHost := extractClientIP(r.RemoteAddr)
	remoteAddr, ok := parseNormalizedIP(remoteHost)
	if !ok {
		return remoteHost
	}
	if len(h.trustedProxies) == 0 || !h.isTrustedProxy(remoteAddr) {
		return remoteAddr.String()
	}

	// 从右往左剥离可信反代自身 IP，返回最近一个非可信代理的真实来源 IP，防止伪造左端 X-Forwarded-For 绕过限流。
	var xffParts []string
	for _, hdr := range r.Header.Values("X-Forwarded-For") {
		xffParts = append(xffParts, strings.Split(hdr, ",")...)
	}
	for i := len(xffParts) - 1; i >= 0; i-- {
		if cand, valid := parseNormalizedIP(xffParts[i]); valid && !h.isTrustedProxy(cand) {
			return cand.String()
		}
	}
	if xReal, valid := parseNormalizedIP(r.Header.Get("X-Real-IP")); valid && !h.isTrustedProxy(xReal) {
		return xReal.String()
	}
	return remoteAddr.String()
}

func (h *relayHub) handleRelay(w http.ResponseWriter, r *http.Request) {
	id, role, ok := parseRelayPath(r.URL.Path)
	if !ok {
		http.Error(w, "invalid relay path", http.StatusBadRequest)
		return
	}
	clientIP := h.resolveClientIP(r)
	tag := shortRoomTag(id)
	if !h.authorizeRequest(r) {
		log.Printf("relay reject event=auth_failed tag=%s role=%s ip=%s", tag, role, clientIP)
		http.Error(w, "unauthorized relay token", http.StatusUnauthorized)
		return
	}
	conn, err := ws.UpgradeHTTP(w, r)
	if err != nil {
		return
	}
	conn.SetIdleReadTimeout(idleReadTimeout)
	if !h.track(conn) {
		_ = conn.Close()
		return
	}
	defer h.untrack(conn)

	side, err := h.register(id, role, clientIP, conn)
	if err != nil {
		log.Printf("relay reject event=register_denied tag=%s role=%s ip=%s reason=%q", tag, role, clientIP, err.Error())
		_ = conn.Close()
		return
	}
	room := h.roomFor(id, side)
	if room == nil {
		side.reader.Close()
		_ = conn.Close()
		return
	}

	// 全程（含配对等待期与配对后桥接期）维持服务端 WS Ping，配合 75s 帧级读超时回收半开死连接。
	pingCtx, stopPing := context.WithCancel(context.Background())
	defer stopPing()
	go conn.PingLoop(pingCtx, pingInterval)

	timer := time.NewTimer(pendingLifetime)
	defer timer.Stop()

	abortPendingOrPair := func(reason string) {
		if peer := h.peerOf(side); peer != nil {
			h.finishPairWithStats(id, room, side, peer, 0, 0, reason)
			return
		}
		h.removePending(id, side)
		side.reader.Close()
		_ = conn.Close()
	}

	// Hijack 之后 net/http 不再感知客户端断开取消 r.Context()，必须监听 <-side.reader.done 即刻回收断连挂起房间。
	select {
	case <-side.paired:
	case <-side.reader.done:
		abortPendingOrPair("pending_eof")
		return
	case <-side.canceled:
		abortPendingOrPair("replaced")
		return
	case <-timer.C:
		abortPendingOrPair("pending_timeout")
		return
	case <-r.Context().Done():
		abortPendingOrPair("ctx_done")
		return
	}

	peer := h.peerOf(side)
	if peer == nil {
		h.removePending(id, side)
		side.reader.Close()
		_ = conn.Close()
		return
	}
	if side.bridge {
		log.Printf("relay pair started tag=%s ip_a=%s ip_b=%s", tag, side.clientIP, peer.clientIP)
		side.reader.armed.Store(true)
		peer.reader.armed.Store(true)
		readyErrCh := make(chan error, 2)
		go func() {
			_ = conn.SetWriteDeadline(time.Now().Add(bridgeWriteTimeout))
			_, wErr := conn.Write([]byte(readyMessage))
			_ = conn.SetWriteDeadline(time.Time{})
			readyErrCh <- wErr
		}()
		go func() {
			_ = peer.conn.SetWriteDeadline(time.Now().Add(bridgeWriteTimeout))
			_, wErr := peer.conn.Write([]byte(readyMessage))
			_ = peer.conn.SetWriteDeadline(time.Time{})
			readyErrCh <- wErr
		}()
		err1 := <-readyErrCh
		err2 := <-readyErrCh
		if err1 != nil || err2 != nil {
			h.finishPairWithStats(id, room, side, peer, 0, 0, "ready_write_failed")
			return
		}
		txAB, txBA, reason := bridgePair(conn, side.reader, peer.conn, peer.reader, h.maxRoomMbps, h.maxRoomBytes, room.done)
		h.finishPairWithStats(id, room, side, peer, txAB, txBA, reason)
		return
	}
	<-room.done
}

func (h *relayHub) peerOf(side *pendingSide) *pendingSide {
	h.mu.Lock()
	defer h.mu.Unlock()
	return side.peer
}

func (h *relayHub) roomFor(id string, side *pendingSide) *relayRoom {
	h.mu.Lock()
	defer h.mu.Unlock()
	room := h.rooms[id]
	if room == nil || (room.a != side && room.b != side) {
		return nil
	}
	return room
}

func parseRelayPath(path string) (string, string, bool) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) != 3 || parts[0] != "relay" || len(parts[1]) < 8 || len(parts[1]) > 128 {
		return "", "", false
	}
	for _, ch := range parts[1] {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '-' || ch == '_') {
			return "", "", false
		}
	}
	if parts[2] != "a" && parts[2] != "b" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

type streamReader struct {
	conn      *ws.Conn
	chunks    chan []byte
	done      chan struct{}
	doneOnce  sync.Once
	closeOnce sync.Once
	armed     atomic.Bool
	current   []byte
}

func newStreamReader(conn *ws.Conn) *streamReader {
	r := &streamReader{
		conn:   conn,
		chunks: make(chan []byte, 16),
		done:   make(chan struct{}),
	}
	go r.readPump()
	return r
}

func (r *streamReader) readPump() {
	buffer := make([]byte, 32*1024)
	for {
		n, err := r.conn.Read(buffer)
		if n > 0 {
			if !r.armed.Load() {
				r.Close()
				return
			}
			chunk := append([]byte(nil), buffer[:n]...)
			select {
			case r.chunks <- chunk:
			case <-r.done:
				return
			}
		}
		if err != nil {
			r.doneOnce.Do(func() { close(r.done) })
			return
		}
	}
}

func (r *streamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.current) == 0 {
		select {
		case chunk := <-r.chunks:
			r.current = chunk
		case <-r.done:
			select {
			case chunk := <-r.chunks:
				r.current = chunk
			default:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, r.current)
	r.current = r.current[n:]
	return n, nil
}

func (r *streamReader) Close() {
	r.closeOnce.Do(func() {
		r.doneOnce.Do(func() { close(r.done) })
		_ = r.conn.Close()
	})
}

type trafficGuard struct {
	maxBytes    int64
	totalBytes  atomic.Int64
	bytesPerSec float64
	burstBytes  float64
	rateMu      sync.Mutex
	tokens      float64
	lastRefill  time.Time
	cancelCh    <-chan struct{}
}

func newTrafficGuard(maxRoomMbps float64, maxRoomBytes int64, cancelCh <-chan struct{}) *trafficGuard {
	var bps float64
	if maxRoomMbps > 0 {
		bps = maxRoomMbps * 1000.0 * 1000.0 / 8.0
	}
	burst := bps
	if burst > 0 && burst < minTokenBucketBurstByte {
		burst = minTokenBucketBurstByte
	}
	return &trafficGuard{
		maxBytes:    maxRoomBytes,
		bytesPerSec: bps,
		burstBytes:  burst,
		tokens:      burst,
		lastRefill:  time.Now(),
		cancelCh:    cancelCh,
	}
}

func (g *trafficGuard) reserve(n int) error {
	if n <= 0 || g == nil {
		return nil
	}
	if g.maxBytes > 0 {
		if total := g.totalBytes.Add(int64(n)); total > g.maxBytes {
			return errRoomQuotaExceeded
		}
	}
	if g.bytesPerSec <= 0 {
		return nil
	}

	var wait time.Duration
	g.rateMu.Lock()
	now := time.Now()
	if elapsed := now.Sub(g.lastRefill).Seconds(); elapsed > 0 {
		g.tokens += elapsed * g.bytesPerSec
		if g.tokens > g.burstBytes {
			g.tokens = g.burstBytes
		}
		g.lastRefill = now
	}
	g.tokens -= float64(n)
	if g.tokens < 0 {
		wait = time.Duration((-g.tokens / g.bytesPerSec) * float64(time.Second))
	}
	g.rateMu.Unlock()

	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-g.cancelCh:
			return errors.New("relay room closed")
		}
	}
	return nil
}

type deadlineWSWriter struct {
	conn    *ws.Conn
	timeout time.Duration
	guard   *trafficGuard
}

func (w deadlineWSWriter) Write(p []byte) (int, error) {
	if err := w.guard.reserve(len(p)); err != nil {
		return 0, err
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(w.timeout))
	n, err := w.conn.Write(p)
	_ = w.conn.SetWriteDeadline(time.Time{})
	return n, err
}

func bridgePair(a *ws.Conn, aReader *streamReader, b *ws.Conn, bReader *streamReader, maxRoomMbps float64, maxRoomBytes int64, cancelCh <-chan struct{}) (int64, int64, string) {
	aReader.armed.Store(true)
	bReader.armed.Store(true)
	waitCtx, stopWait := context.WithCancel(context.Background())
	defer stopWait()
	guard := newTrafficGuard(maxRoomMbps, maxRoomBytes, waitCtx.Done())
	type dirResult struct {
		bytes int64
		err   error
	}
	chAB := make(chan dirResult, 1)
	chBA := make(chan dirResult, 1)
	go func() {
		n, err := io.Copy(deadlineWSWriter{conn: b, timeout: bridgeWriteTimeout, guard: guard}, aReader)
		chAB <- dirResult{bytes: n, err: err}
	}()
	go func() {
		n, err := io.Copy(deadlineWSWriter{conn: a, timeout: bridgeWriteTimeout, guard: guard}, bReader)
		chBA <- dirResult{bytes: n, err: err}
	}()

	var firstErr error
	var gotAB, gotBA bool
	var resAB, resBA dirResult
	select {
	case resAB = <-chAB:
		gotAB = true
		firstErr = resAB.err
	case resBA = <-chBA:
		gotBA = true
		firstErr = resBA.err
	case <-cancelCh:
	}

	stopWait()
	aReader.Close()
	bReader.Close()
	_ = a.Close()
	_ = b.Close()

	if !gotAB {
		resAB = <-chAB
	}
	if !gotBA {
		resBA = <-chBA
	}

	reason := "eof"
	switch {
	case errors.Is(firstErr, errRoomQuotaExceeded) || errors.Is(resAB.err, errRoomQuotaExceeded) || errors.Is(resBA.err, errRoomQuotaExceeded):
		reason = "quota_exceeded"
	case firstErr != nil:
		reason = "io_error"
	}
	return resAB.bytes, resBA.bytes, reason
}
