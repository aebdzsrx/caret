package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID                 = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	MaxFramePayload        = 8 << 20  // 单帧最大 8 MiB
	MaxMessagePayload      = 16 << 20 // 分片重组消息上限 16 MiB
	maxWriteChunk          = 256 * 1024
	progressiveAllocChunk  = 64 * 1024 // 大帧渐进读取块大小，防止空头大帧瞬时耗尽内存
	maxControlPayload      = 125
	maxHandshakeHeaderLine = 8 * 1024
	maxHandshakeHeaders    = 64
)

// Conn 封装符合 RFC 6455 规范的双向字节流连接。
// 客户端发出的所有数据帧和控制帧（含 Ping/Pong/Close）均自动执行掩码处理。
type Conn struct {
	raw               net.Conn
	br                *bufio.Reader
	isClient          bool
	readMu            sync.Mutex
	writeMu           sync.Mutex
	readBuf           []byte
	idleReadNano      atomic.Int64
	writeDeadlineNano atomic.Int64
	pongInitOnce      sync.Once
	pongStartOnce     sync.Once
	pongStopOnce      sync.Once
	pongCh            chan []byte
	pongStop          chan struct{}
	closed            atomic.Bool
}

type bufferedPrefixConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedPrefixConn) Read(p []byte) (int, error) {
	if b.br != nil && b.br.Buffered() > 0 {
		n, err := b.br.Read(p)
		if b.br.Buffered() == 0 {
			b.br = nil
		}
		return n, err
	}
	return b.Conn.Read(p)
}

func NewConn(raw net.Conn, br *bufio.Reader, isClient bool) *Conn {
	if br == nil {
		br = bufio.NewReaderSize(raw, 64*1024)
	}
	c := &Conn{
		raw:      raw,
		br:       br,
		isClient: isClient,
	}
	c.ensurePongInit()
	return c
}

func ComputeAcceptKey(wsKey string) string {
	sum := sha1.Sum([]byte(wsKey + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func IsUpgradeRequest(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, token := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
			return true
		}
	}
	return false
}

// UpgradeHTTP 将服务端入站 HTTP 请求升级为 RFC 6455 WebSocket 字节流连接。
func UpgradeHTTP(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errors.New("method not allowed")
	}
	if !IsUpgradeRequest(r) {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return nil, errors.New("websocket upgrade required")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 || strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		http.Error(w, "invalid websocket handshake", http.StatusBadRequest)
		return nil, errors.New("invalid websocket handshake")
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijacking unavailable", http.StatusInternalServerError)
		return nil, errors.New("websocket hijacking unavailable")
	}
	raw, buffered, err := hijacker.Hijack()
	if err != nil {
		return nil, err
	}
	accept := ComputeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := buffered.WriteString(resp); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := buffered.Flush(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return NewConn(raw, buffered.Reader, false), nil
}

// Dial 建立客户端 WebSocket 连接，支持 http/https/ws/wss 及系统 HTTP(S) 代理穿透，若路径为空或 "/" 则默认升级 "/ws"。
func Dial(ctx context.Context, targetURL string, timeout time.Duration) (*Conn, error) {
	return DialWithHeaders(ctx, targetURL, timeout, nil)
}

// DialWithHeaders 建立客户端 WebSocket 连接并附加自定义握手请求头（如可选中继鉴权令牌），自动感知系统代理。
func DialWithHeaders(ctx context.Context, targetURL string, timeout time.Duration, extraHeaders map[string]string) (*Conn, error) {
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("无效的隧道地址")
	}
	useTLS := false
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
		useTLS = false
	case "https", "wss":
		useTLS = true
	default:
		return nil, errors.New("隧道地址仅支持 http/https/ws/wss")
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	targetAddr := net.JoinHostPort(host, port)
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()

	raw, err := dialTCPOrHTTPProxy(dialCtx, u, useTLS, targetAddr, timeout)
	if err != nil {
		return nil, err
	}

	keepConn := false
	var connMu sync.Mutex
	transportConn := raw
	defer func() {
		if !keepConn {
			connMu.Lock()
			tc := transportConn
			connMu.Unlock()
			_ = tc.Close()
		}
	}()
	stopCancel := context.AfterFunc(ctx, func() {
		connMu.Lock()
		tc := transportConn
		connMu.Unlock()
		_ = tc.Close()
	})
	defer stopCancel()

	if useTLS {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			return nil, err
		}
		raw = tlsConn
		connMu.Lock()
		transportConn = tlsConn
		connMu.Unlock()
	}

	var keyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	expectedAccept := ComputeAcceptKey(wsKey)

	reqPath := u.EscapedPath()
	if reqPath == "" || reqPath == "/" {
		reqPath = "/ws"
	}
	if u.RawQuery != "" {
		reqPath += "?" + u.RawQuery
	}
	if strings.ContainsAny(reqPath, "\r\n") || strings.ContainsAny(u.Host, "\r\n") {
		return nil, errors.New("隧道地址包含非法控制字符")
	}

	var hdrBuilder strings.Builder
	fmt.Fprintf(&hdrBuilder,
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n",
		reqPath, u.Host, wsKey,
	)
	for hk, hv := range extraHeaders {
		cleanK := strings.TrimSpace(hk)
		cleanV := strings.TrimSpace(hv)
		if cleanK == "" || strings.ContainsAny(cleanK, "\r\n:") || strings.ContainsAny(cleanV, "\r\n") {
			return nil, errors.New("自定义握手请求头包含非法字符")
		}
		hdrBuilder.WriteString(cleanK)
		hdrBuilder.WriteString(": ")
		hdrBuilder.WriteString(cleanV)
		hdrBuilder.WriteString("\r\n")
	}
	hdrBuilder.WriteString("\r\n")

	_ = raw.SetDeadline(time.Now().Add(timeout))
	if err := writeAll(raw, []byte(hdrBuilder.String())); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(raw, 64*1024)
	statusLine, err := readBoundedLine(br, maxHandshakeHeaderLine)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") || fields[1] != "101" {
		return nil, errors.New("隧道 WebSocket 握手未返回 101 状态")
	}

	gotAccept := ""
	gotUpgrade := false
	for i := 0; i < maxHandshakeHeaders; i++ {
		line, err := readBoundedLine(br, maxHandshakeHeaderLine)
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if i == maxHandshakeHeaders-1 {
			return nil, errors.New("WebSocket 响应头过多")
		}
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "sec-websocket-accept":
			gotAccept = strings.TrimSpace(v)
		case "upgrade":
			if strings.EqualFold(strings.TrimSpace(v), "websocket") {
				gotUpgrade = true
			}
		}
	}
	if !gotUpgrade || subtle.ConstantTimeCompare([]byte(gotAccept), []byte(expectedAccept)) != 1 {
		return nil, errors.New("WebSocket 握手校验值不匹配")
	}

	_ = raw.SetDeadline(time.Time{})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !stopCancel() && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	keepConn = true
	return NewConn(raw, br, true), nil
}

var proxyFromRequest = http.ProxyFromEnvironment

func dialTCPOrHTTPProxy(ctx context.Context, target *url.URL, useTLS bool, targetAddr string, timeout time.Duration) (net.Conn, error) {
	proxyProbeURL := *target
	if useTLS {
		proxyProbeURL.Scheme = "https"
	} else {
		proxyProbeURL.Scheme = "http"
	}
	proxyURL, err := proxyFromRequest(&http.Request{URL: &proxyProbeURL})
	d := net.Dialer{Timeout: timeout}
	if err != nil || proxyURL == nil {
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	pScheme := strings.ToLower(proxyURL.Scheme)
	if pScheme != "http" && pScheme != "https" {
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	pHost := proxyURL.Hostname()
	pPort := proxyURL.Port()
	if pPort == "" {
		if pScheme == "https" {
			pPort = "443"
		} else {
			pPort = "80"
		}
	}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(pHost, pPort))
	if err != nil {
		return nil, err
	}
	if pScheme == "https" {
		tlsProxy := tls.Client(raw, &tls.Config{
			ServerName: pHost,
			MinVersion: tls.VersionTLS12,
		})
		if hErr := tlsProxy.HandshakeContext(ctx); hErr != nil {
			_ = raw.Close()
			return nil, hErr
		}
		raw = tlsProxy
	}
	if strings.ContainsAny(targetAddr, "\r\n") {
		_ = raw.Close()
		return nil, errors.New("代理目标地址非法")
	}
	var connectReq strings.Builder
	fmt.Fprintf(&connectReq, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		creds := proxyURL.User.String()
		encoded := base64.StdEncoding.EncodeToString([]byte(creds))
		fmt.Fprintf(&connectReq, "Proxy-Authorization: Basic %s\r\n", encoded)
	}
	connectReq.WriteString("\r\n")

	_ = raw.SetDeadline(time.Now().Add(timeout))
	if wErr := writeAll(raw, []byte(connectReq.String())); wErr != nil {
		_ = raw.Close()
		return nil, wErr
	}
	pbr := bufio.NewReaderSize(raw, 4096)
	statusLine, rErr := readBoundedLine(pbr, maxHandshakeHeaderLine)
	if rErr != nil {
		_ = raw.Close()
		return nil, rErr
	}
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") || fields[1] != "200" {
		_ = raw.Close()
		return nil, fmt.Errorf("HTTP 代理 CONNECT 被拒绝：%s", statusLine)
	}
	for i := 0; i < maxHandshakeHeaders; i++ {
		line, hErr := readBoundedLine(pbr, maxHandshakeHeaderLine)
		if hErr != nil {
			_ = raw.Close()
			return nil, hErr
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
		if i == maxHandshakeHeaders-1 {
			_ = raw.Close()
			return nil, errors.New("HTTP 代理响应头过多")
		}
	}
	_ = raw.SetDeadline(time.Time{})
	if pbr.Buffered() > 0 {
		return &bufferedPrefixConn{Conn: raw, br: pbr}, nil
	}
	return raw, nil
}

func readBoundedLine(br *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, frag...)
		if len(buf) > limit {
			return "", errors.New("HTTP 响应头单行超长")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for len(c.readBuf) == 0 {
		if c.closed.Load() {
			return 0, io.EOF
		}
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			return 0, err
		}
		switch opcode {
		case 0x8: // Close
			_ = c.writeControl(0x8, nil)
			_ = c.Close()
			return 0, io.EOF
		case 0x9: // Ping -> Pong (echo payload, masked if client)
			c.enqueuePong(payload)
		case 0xA: // Pong
			continue
		case 0x1, 0x2: // Text / Binary
			c.readBuf = append(c.readBuf, payload...)
			// 用独立的 done 变量跟踪分片结束：控制帧（Ping/Pong）永远带 FIN=1，
			// 若复用同一个 fin 变量，夹在分片中间的心跳会把消息提前截断成半截。
			done := fin
			for !done {
				var frameFin bool
				var fOpcode byte
				var fPayload []byte
				var rErr error
				frameFin, fOpcode, fPayload, rErr = c.readFrame()
				if rErr != nil {
					return 0, rErr
				}
				switch fOpcode {
				case 0x8:
					_ = c.writeControl(0x8, nil)
					_ = c.Close()
					return 0, io.EOF
				case 0x9:
					c.enqueuePong(fPayload)
				case 0xA:
					// 忽略交错 Pong
				case 0x0:
					if len(c.readBuf)+len(fPayload) > MaxMessagePayload {
						_ = c.Close()
						return 0, errors.New("WebSocket 分片消息总长度超限")
					}
					c.readBuf = append(c.readBuf, fPayload...)
					done = frameFin
				default:
					_ = c.Close()
					return 0, errors.New("非法的 WebSocket 续传分片帧")
				}
			}
		default:
			_ = c.Close()
			return 0, errors.New("不支持的 WebSocket 帧类型")
		}
	}

	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	if len(c.readBuf) == 0 {
		c.readBuf = nil
	}
	return n, nil
}

func (c *Conn) readFrame() (bool, byte, []byte, error) {
	if idleNs := c.idleReadNano.Load(); idleNs > 0 {
		_ = c.raw.SetReadDeadline(time.Now().Add(time.Duration(idleNs)))
	}
	var header [2]byte
	if _, err := io.ReadFull(c.br, header[:]); err != nil {
		return false, 0, nil, err
	}
	fin := header[0]&0x80 != 0
	if header[0]&0x70 != 0 {
		return false, 0, nil, errors.New("不支持的 WebSocket 保留位")
	}
	opcode := header[0] & 0x0f
	masked := header[1]&0x80 != 0
	if !c.isClient && !masked {
		return false, 0, nil, errors.New("客户端 WebSocket 帧未按规范携带掩码")
	}

	uLen := uint64(header[1] & 0x7f)
	switch uLen {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		uLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		uLen = binary.BigEndian.Uint64(ext[:])
		if uLen>>63 != 0 {
			return false, 0, nil, errors.New("非法的 WebSocket 64 位帧长度")
		}
	}

	isControl := opcode&0x08 != 0
	if uLen > MaxFramePayload || (isControl && (!fin || uLen > maxControlPayload)) {
		return false, 0, nil, errors.New("WebSocket 帧长度超出协议限制")
	}

	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload, err := readBoundedPayload(c.br, int(uLen))
	if err != nil {
		return false, 0, nil, err
	}
	if masked {
		xorMaskBytes(payload, payload, mask)
	}
	return fin, opcode, payload, nil
}

// readBoundedPayload 对大帧采用 64 KiB 渐进读取扩容，避免恶意空头大帧（仅发 14B 帧头声明 8MiB）瞬时耗尽服务端内存。
func readBoundedPayload(r io.Reader, total int) ([]byte, error) {
	if total == 0 {
		return nil, nil
	}
	if total <= progressiveAllocChunk {
		buf := make([]byte, total)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	var out []byte
	var chunk [progressiveAllocChunk]byte
	remaining := total
	for remaining > 0 {
		step := progressiveAllocChunk
		if remaining < step {
			step = remaining
		}
		if _, err := io.ReadFull(r, chunk[:step]); err != nil {
			return nil, err
		}
		out = append(out, chunk[:step]...)
		remaining -= step
	}
	return out, nil
}

// SetIdleReadTimeout 设置帧级入站空闲超时（含自动响应的控制帧 Ping/Pong 均会刷新，用于中继识别死连接）。
func (c *Conn) SetIdleReadTimeout(d time.Duration) {
	if d <= 0 {
		c.idleReadNano.Store(0)
		_ = c.raw.SetReadDeadline(time.Time{})
		return
	}
	c.idleReadNano.Store(int64(d))
}

// xorMaskBytes 使用 8 字节字长对齐批处理执行 RFC 6455 掩码异或（大小端通用且零 unsafe）。
func xorMaskBytes(dst, src []byte, mask [4]byte) {
	n := len(src)
	if n >= 8 {
		var m8 [8]byte
		copy(m8[0:4], mask[:])
		copy(m8[4:8], mask[:])
		word := binary.LittleEndian.Uint64(m8[:])
		limit := n &^ 7
		for i := 0; i < limit; i += 8 {
			v := binary.LittleEndian.Uint64(src[i:i+8]) ^ word
			binary.LittleEndian.PutUint64(dst[i:i+8], v)
		}
		for i := limit; i < n; i++ {
			dst[i] = src[i] ^ mask[i&3]
		}
		return
	}
	for i := 0; i < n; i++ {
		dst[i] = src[i] ^ mask[i&3]
	}
}

// SetWriteDeadline 设置底层连接的写入截止时间，使上层加密帧写期限与熔断机制对 WebSocket 隧道/中继生效。
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeDeadlineNano.Store(0)
	} else {
		c.writeDeadlineNano.Store(t.UnixNano())
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	return c.raw.SetWriteDeadline(t)
}

func (c *Conn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		size := len(p)
		if size > maxWriteChunk {
			size = maxWriteChunk
		}
		if err := c.writeFrame(0x2, p[:size], 0); err != nil {
			return total, err
		}
		total += size
		p = p[size:]
	}
	return total, nil
}

func (c *Conn) writeControl(opcode byte, payload []byte) error {
	if len(payload) > maxControlPayload {
		payload = payload[:maxControlPayload]
	}
	return c.writeFrame(opcode, payload, 5*time.Second)
}

func (c *Conn) writeFrame(opcode byte, payload []byte, deadline time.Duration) error {
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	var header [14]byte
	header[0] = 0x80 | opcode
	pos := 2
	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		header[1] = maskBit | byte(n)
	case n <= 65535:
		header[1] = maskBit | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		pos = 4
	default:
		header[1] = maskBit | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		pos = 10
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	if deadline > 0 {
		targetDL := time.Now().Add(deadline)
		if extNs := c.writeDeadlineNano.Load(); extNs != 0 {
			if extDL := time.Unix(0, extNs); extDL.Before(targetDL) {
				targetDL = extDL
			}
		}
		_ = c.raw.SetWriteDeadline(targetDL)
		defer func() {
			if extNs := c.writeDeadlineNano.Load(); extNs != 0 {
				_ = c.raw.SetWriteDeadline(time.Unix(0, extNs))
			} else {
				_ = c.raw.SetWriteDeadline(time.Time{})
			}
		}()
	} else if extNs := c.writeDeadlineNano.Load(); extNs != 0 {
		_ = c.raw.SetWriteDeadline(time.Unix(0, extNs))
	}

	if !c.isClient {
		if err := writeAll(c.raw, header[:pos]); err != nil {
			_ = c.Close()
			return err
		}
		if err := writeAll(c.raw, payload); err != nil {
			_ = c.Close()
			return err
		}
		return nil
	}

	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(header[pos:pos+4], mask[:])
	pos += 4

	wire := make([]byte, pos+n)
	copy(wire[:pos], header[:pos])
	xorMaskBytes(wire[pos:], payload, mask)
	if err := writeAll(c.raw, wire); err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

func (c *Conn) PingLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var counter byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.closed.Load() {
				return
			}
			counter++
			if err := c.writeControl(0x9, []byte{counter}); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *Conn) ensurePongInit() {
	c.pongInitOnce.Do(func() {
		if c.pongCh == nil {
			c.pongCh = make(chan []byte, 1)
		}
		if c.pongStop == nil {
			c.pongStop = make(chan struct{})
		}
	})
}

func (c *Conn) enqueuePong(payload []byte) {
	if c.closed.Load() {
		return
	}
	c.ensurePongInit()
	var cp []byte
	if len(payload) > 0 {
		if len(payload) > maxControlPayload {
			payload = payload[:maxControlPayload]
		}
		cp = append([]byte(nil), payload...)
	}
	select {
	case c.pongCh <- cp:
	default:
		select {
		case <-c.pongCh:
		default:
		}
		select {
		case c.pongCh <- cp:
		default:
		}
	}
	if c.closed.Load() {
		return
	}
	c.pongStartOnce.Do(func() {
		go c.pongLoop()
	})
}

func (c *Conn) pongLoop() {
	for {
		select {
		case <-c.pongStop:
			return
		case payload := <-c.pongCh:
			if c.closed.Load() {
				return
			}
			if err := c.writeControl(0xA, payload); err != nil {
				_ = c.Close()
				return
			}
		}
	}
}

func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.ensurePongInit()
	c.pongStopOnce.Do(func() {
		close(c.pongStop)
	})
	return c.raw.Close()
}

func writeAll(w io.Writer, p []byte) error {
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
