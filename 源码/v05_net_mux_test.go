package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"remoteassist/internal/ws"
)

type mockMQTTBroker struct {
	tlsCfg      *tls.Config
	mu          sync.Mutex
	ln          net.Listener
	addr        string
	conns       map[net.Conn]*mockMQTTClientConn
	retained    map[string][]byte
	subDelay    time.Duration
	pauseReads  atomic.Bool
	resumeReadC chan struct{}
	closed      bool
}

type mockMQTTClientConn struct {
	conn net.Conn
	mu   sync.Mutex
	subs map[string]bool
}

func generateLoopbackTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20260500),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}, pool
}

func newMockMQTTBroker(tlsCfg *tls.Config) *mockMQTTBroker {
	return &mockMQTTBroker{
		tlsCfg:      tlsCfg,
		conns:       make(map[net.Conn]*mockMQTTClientConn),
		retained:    make(map[string][]byte),
		resumeReadC: make(chan struct{}),
	}
}

func (b *mockMQTTBroker) StartAt(addr string) error {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	b.mu.Lock()
	b.ln = ln
	b.addr = ln.Addr().String()
	b.closed = false
	b.mu.Unlock()
	go b.acceptLoop(ln)
	return nil
}

func (b *mockMQTTBroker) Stop() {
	b.mu.Lock()
	b.closed = true
	ln := b.ln
	b.ln = nil
	conns := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		conns = append(conns, c)
	}
	clear(b.conns)
	b.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (b *mockMQTTBroker) KickAllClients() {
	b.mu.Lock()
	conns := make([]net.Conn, 0, len(b.conns))
	for c := range b.conns {
		conns = append(conns, c)
	}
	clear(b.conns)
	b.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (b *mockMQTTBroker) SetPauseReads(pause bool) {
	b.mu.Lock()
	if pause && !b.pauseReads.Load() {
		b.resumeReadC = make(chan struct{})
		b.pauseReads.Store(true)
	} else if !pause && b.pauseReads.Load() {
		b.pauseReads.Store(false)
		close(b.resumeReadC)
	}
	b.mu.Unlock()
}

func (b *mockMQTTBroker) acceptLoop(ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		if tcp, ok := raw.(*net.TCPConn); ok {
			_ = tcp.SetReadBuffer(4096)
		}
		tlsConn := tls.Server(raw, b.tlsCfg)
		go b.serveClient(tlsConn)
	}
}

func (b *mockMQTTBroker) serveClient(conn *tls.Conn) {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		_ = conn.Close()
		return
	}
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return
	}
	br := bufio.NewReaderSize(conn, 16*1024)
	ptype, _, err := readMQTTPacket(br)
	if err != nil || (ptype>>4) != 1 {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	// Send CONNACK (0x20, 0x02, 0x00, 0x00)
	if _, err := conn.Write([]byte{0x20, 0x02, 0x00, 0x00}); err != nil {
		_ = conn.Close()
		return
	}

	mc := &mockMQTTClientConn{conn: conn, subs: make(map[string]bool)}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = conn.Close()
		return
	}
	b.conns[conn] = mc
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.conns, conn)
		b.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		if b.pauseReads.Load() {
			b.mu.Lock()
			waitCh := b.resumeReadC
			b.mu.Unlock()
			<-waitCh
		}
		pt, payload, rErr := readMQTTPacket(br)
		if rErr != nil {
			return
		}
		switch pt >> 4 {
		case 8: // SUBSCRIBE
			b.mu.Lock()
			delay := b.subDelay
			b.mu.Unlock()
			if delay > 0 {
				time.Sleep(delay)
			}
			if len(payload) < 4 {
				continue
			}
			pktID := payload[:2]
			tlen := int(binary.BigEndian.Uint16(payload[2:4]))
			if len(payload) < 4+tlen {
				continue
			}
			topic := string(payload[4 : 4+tlen])
			mc.mu.Lock()
			mc.subs[topic] = true
			mc.mu.Unlock()

			subAck := encodeMQTTPacket(0x90, []byte{pktID[0], pktID[1], 0x00})
			mc.mu.Lock()
			_, _ = conn.Write(subAck)
			mc.mu.Unlock()

			b.mu.Lock()
			ret := b.retained[topic]
			b.mu.Unlock()
			if ret != nil {
				b.deliver(mc, topic, ret)
			}
		case 10: // UNSUBSCRIBE
			if len(payload) >= 4 {
				tlen := int(binary.BigEndian.Uint16(payload[2:4]))
				if len(payload) >= 4+tlen {
					topic := string(payload[4 : 4+tlen])
					mc.mu.Lock()
					delete(mc.subs, topic)
					mc.mu.Unlock()
				}
			}
		case 3: // PUBLISH
			if len(payload) < 2 {
				continue
			}
			tlen := int(binary.BigEndian.Uint16(payload[:2]))
			if len(payload) < 2+tlen {
				continue
			}
			topic := string(payload[2 : 2+tlen])
			data := append([]byte(nil), payload[2+tlen:]...)
			retain := (pt & 0x01) != 0

			b.mu.Lock()
			if retain {
				b.retained[topic] = data
			}
			targets := make([]*mockMQTTClientConn, 0, len(b.conns))
			for _, peer := range b.conns {
				targets = append(targets, peer)
			}
			b.mu.Unlock()

			for _, peer := range targets {
				peer.mu.Lock()
				subscribed := peer.subs[topic]
				peer.mu.Unlock()
				if subscribed {
					b.deliver(peer, topic, data)
				}
			}
		case 12: // PINGREQ
			mc.mu.Lock()
			_, _ = conn.Write([]byte{0xD0, 0x00})
			mc.mu.Unlock()
		}
	}
}

func (b *mockMQTTBroker) deliver(mc *mockMQTTClientConn, topic string, data []byte) {
	var body bytes.Buffer
	writeMQTTString(&body, topic)
	body.Write(data)
	pkt := encodeMQTTPacket(0x30, body.Bytes())
	mc.mu.Lock()
	_ = mc.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = mc.conn.Write(pkt)
	_ = mc.conn.SetWriteDeadline(time.Time{})
	mc.mu.Unlock()
}

// ① 测试：启动断网自愈 + 队列满不误杀 + 并发订阅不串行阻塞 + 单节点重连补推 Retain 信标
func TestSignalBusOfflineHealQueueFullConcurrentSubAndRetainReattach(t *testing.T) {
	tlsCfg, pool := generateLoopbackTLS(t)

	// 预先分配两个空闲本地回环端口，但先关闭监听器模拟启动时断网
	resLn1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr1 := resLn1.Addr().String()
	_ = resLn1.Close()

	resLn2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr2 := resLn2.Addr().String()
	_ = resLn2.Close()

	origBrokers := publicMQTTBrokers
	origRoots := mqttTLSRootCAs
	origBackoff := mqttInitialBackoff
	publicMQTTBrokers = []string{addr1, addr2}
	mqttTLSRootCAs = pool
	mqttInitialBackoff = 40 * time.Millisecond
	t.Cleanup(func() {
		publicMQTTBrokers = origBrokers
		mqttTLSRootCAs = origRoots
		mqttInitialBackoff = origBackoff
	})

	b1 := newMockMQTTBroker(tlsCfg)
	b2 := newMockMQTTBroker(tlsCfg)
	t.Cleanup(func() {
		b1.Stop()
		b2.Stop()
	})

	// 1. 首次全败离线启动 -> 90ms 后两个 TLS Broker 上线自动恢复
	go func() {
		time.Sleep(90 * time.Millisecond)
		_ = b1.StartAt(addr1)
		_ = b2.StartAt(addr2)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	bus, err := ConnectSignalBus(ctx)
	if err != nil {
		t.Fatalf("expected offline-start SignalBus to self-heal once broker comes up, got: %v", err)
	}
	defer bus.Close()

	// 等待两个节点都接入
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		bus.mu.RLock()
		n := len(bus.clients)
		bus.mu.RUnlock()
		if n == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	bus.mu.RLock()
	if len(bus.clients) != 2 {
		bus.mu.RUnlock()
		t.Fatalf("expected 2 connected mock brokers, got %d", len(bus.clients))
	}
	mc1 := bus.clients[0]
	bus.mu.RUnlock()

	// 2. 并发订阅测试：为两个节点各设 180ms 订阅延迟，若串行订阅总耗时 >= 360ms；并发订阅应在 ~200ms 完成
	b1.mu.Lock()
	b1.subDelay = 180 * time.Millisecond
	b1.mu.Unlock()
	b2.mu.Lock()
	b2.subDelay = 180 * time.Millisecond
	b2.mu.Unlock()

	recvCh := make(chan string, 16)
	subStart := time.Now()
	unsub := bus.Subscribe("ra05/test/topic", func(p []byte) {
		select {
		case recvCh <- string(p):
		default:
		}
	})
	defer unsub()
	subElapsed := time.Since(subStart)
	// SignalBus.Subscribe 只是等待 enqueueWait 写进 socket（极快），再测 addClient 对多主题的并发订阅
	if subElapsed > 320*time.Millisecond {
		t.Fatalf("concurrent Subscribe took too long (%v), suspected serial blocking", subElapsed)
	}
	b1.mu.Lock()
	b1.subDelay = 0
	b1.mu.Unlock()
	b2.mu.Lock()
	b2.subDelay = 0
	b2.mu.Unlock()
	time.Sleep(220 * time.Millisecond) // 等待慢服务端处理完此前的订阅帧

	// 3. 队列满 errMQTTQueueFull 绝不调用 Close() 误杀健康连接
	// 先暂停两个服务端读取，直接填满客户端 outCh 64 槽位以确定性制造 errMQTTQueueFull
	bus.mu.RLock()
	snapClients := append([]*mqttClient(nil), bus.clients...)
	bus.mu.RUnlock()

	b1.SetPauseReads(true)
	b2.SetPauseReads(true)
	bigPayload := bytes.Repeat([]byte("Q"), 8*1024)
	sawQueueFull := false
	for i := 0; i < 400; i++ {
		pErr := bus.Publish("ra05/test/flood", bigPayload, false)
		if errors.Is(pErr, errMQTTQueueFull) {
			sawQueueFull = true
			break
		}
	}
	b1.SetPauseReads(false)
	b2.SetPauseReads(false)

	if !sawQueueFull {
		t.Fatal("expected errMQTTQueueFull when broker queues are saturated")
	}
	for _, c := range snapClients {
		if c.closed.Load() {
			t.Fatal("mqttClient was wrongly Closed() on errMQTTQueueFull!")
		}
	}
	_ = mc1

	// 恢复消费后等待队列腾出空间，原连接无需重连即可立即正常收发
	drainDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(drainDeadline) {
		if len(snapClients[0].outCh) == 0 && len(snapClients[1].outCh) == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := bus.Publish("ra05/test/topic", []byte("alive-after-full"), false); err != nil {
		t.Fatalf("Publish after queue drain failed: %v", err)
	}
	select {
	case msg := <-recvCh:
		if msg != "alive-after-full" {
			t.Fatalf("unexpected payload: %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive message on healthy connection after queue full recovery")
	}

	// 4. 单节点断线重连完成后立即触发 SetOnBrokerAttach 补发 Retain 信标
	var attachCalls atomic.Int32
	bus.SetOnBrokerAttach(func() {
		attachCalls.Add(1)
		_ = bus.Publish("ra05/test/beacon", []byte("retained-beacon-v2"), true)
	})

	// 清空 b2 上的旧 Retain 并踢掉 b2 客户端模拟单节点闪断
	b2.mu.Lock()
	delete(b2.retained, "ra05/test/beacon")
	b2.mu.Unlock()
	b2.KickAllClients()

	reattachDeadline := time.Now().Add(2 * time.Second)
	reainedOK := false
	for time.Now().Before(reattachDeadline) {
		b2.mu.Lock()
		val := string(b2.retained["ra05/test/beacon"])
		b2.mu.Unlock()
		if val == "retained-beacon-v2" && attachCalls.Load() >= 1 {
			reainedOK = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !reainedOK {
		t.Fatalf("broker2 did not receive republished Retain beacon on reconnect (attachCalls=%d)", attachCalls.Load())
	}
}

type stuckNoDeadlineConn struct {
	readBlock  chan struct{}
	writeBlock chan struct{}
	closed     atomic.Bool
	closeOnce  sync.Once
}

func newStuckNoDeadlineConn() *stuckNoDeadlineConn {
	return &stuckNoDeadlineConn{
		readBlock:  make(chan struct{}),
		writeBlock: make(chan struct{}),
	}
}

func (s *stuckNoDeadlineConn) Read(_ []byte) (int, error) {
	<-s.readBlock
	return 0, io.EOF
}

func (s *stuckNoDeadlineConn) Write(_ []byte) (int, error) {
	<-s.writeBlock
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	return 0, io.ErrClosedPipe
}

func (s *stuckNoDeadlineConn) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.readBlock)
		close(s.writeBlock)
	})
	return nil
}

type gatedLoopConn struct {
	io.ReadWriteCloser
	gateMu sync.Mutex
	gateCh chan struct{}
}

func (g *gatedLoopConn) Write(p []byte) (int, error) {
	g.gateMu.Lock()
	ch := g.gateCh
	g.gateMu.Unlock()
	if ch != nil {
		<-ch
	}
	return g.ReadWriteCloser.Write(p)
}

func newTestAEADPair(t *testing.T) (cipher.AEAD, cipher.AEAD) {
	t.Helper()
	var k1, k2 [32]byte
	_, _ = rand.Read(k1[:])
	_, _ = rand.Read(k2[:])
	b1, err := aes.NewCipher(k1[:])
	if err != nil {
		t.Fatal(err)
	}
	b2, err := aes.NewCipher(k2[:])
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := cipher.NewGCM(b1)
	a2, _ := cipher.NewGCM(b2)
	return a1, a2
}

// ⑦ 测试：看门狗禁自喂狗 + WebSocket 写黑洞熔断 + DRR 双队列防饿死与入队前超时覆盖
func TestMuxWatchdogNoSelfFeedBlackholeDRRAndQueueTimeout(t *testing.T) {
	// 子场景 1：对端正常消费出站字节（让 Ping 写出秒成功），但绝不回发 Pong -> 验证 keepAliveLoop 绝不自喂狗，watchdog 准时超时断开
	t.Run("WatchdogNotFedByOutboundPing", func(t *testing.T) {
		cSide, sSide := net.Pipe()
		defer cSide.Close()
		defer sSide.Close()

		a1, a2 := newTestAEADPair(t)
		secClient := &SecureFrameConn{raw: cSide, sendAEAD: a1, recvAEAD: a2, timing: muxTiming{ping: 35 * time.Millisecond, idle: 160 * time.Millisecond, tick: 20 * time.Millisecond, write: 500 * time.Millisecond}}
		secClient.ensureInit()
		secPeer := NewSecureFrameConn(sSide, a2, a1)
		defer secPeer.Close()

		var pingsSeen atomic.Int32
		go func() {
			for {
				ft, _, _, err := secPeer.ReadFrame()
				if err != nil {
					return
				}
				if ft == framePing {
					pingsSeen.Add(1)
					// 故意不回复 framePong，模拟 Cloudflare/Relay 半开单向黑洞
				}
			}
		}()

		sess := NewMuxSession(secClient, "half-open-test")
		sess.Start(nil, nil, nil)

		select {
		case <-sess.Done():
			if pingsSeen.Load() < 2 {
				t.Fatalf("expected at least 2 outbound Pings before idle timeout, got %d", pingsSeen.Load())
			}
			if !strings.Contains(sess.CloseErr().Error(), "心跳检测超时") {
				t.Fatalf("unexpected close error: %v", sess.CloseErr())
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("watchdog failed to close half-open session (self-fed by outbound Ping! pingsSeen=%d)", pingsSeen.Load())
		}
	})

	// 子场景 2a：WebSocket 隧道底层 TCP 写缓冲塞满黑洞 -> ws.Conn.SetWriteDeadline 生效并在 frameWriteTimeout 熔断
	t.Run("WebSocketWriteDeadlineBreaksBlackhole", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		holdConns := make(chan net.Conn, 4)
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					return
				}
				raw, buf, hErr := hj.Hijack()
				if hErr != nil {
					return
				}
				if tcp, ok := raw.(*net.TCPConn); ok {
					_ = tcp.SetReadBuffer(4096)
				}
				accept := ws.ComputeAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
				_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
				_ = buf.Flush()
				// 握手完成后绝不调用 Read，制造真实 TCP 接收窗口打满的 WebSocket 写黑洞
				holdConns <- raw
			}),
		}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
		defer func() {
			close(holdConns)
			for c := range holdConns {
				_ = c.Close()
			}
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		wsClient, err := ws.Dial(ctx, "ws://"+ln.Addr().String()+"/ws", 2*time.Second)
		if err != nil {
			t.Fatalf("ws.Dial failed: %v", err)
		}
		defer wsClient.Close()

		a1, a2 := newTestAEADPair(t)
		sec := &SecureFrameConn{raw: wsClient, sendAEAD: a1, recvAEAD: a2, timing: muxTiming{ping: 5 * time.Second, idle: 20 * time.Second, write: 120 * time.Millisecond, tick: 25 * time.Millisecond}}
		sec.ensureInit()
		sess := NewMuxSessionWithKind(sec, TransportTunnel, "ws-blackhole")
		sess.Start(nil, nil, nil)
		defer sess.ForceClose(nil)

		bigChunk := bytes.Repeat([]byte("X"), 512*1024)
		writeErrCh := make(chan error, 1)
		go func() {
			for range 32 {
				if wErr := sec.WriteFrame(frameChunkPush, 1, bigChunk); wErr != nil {
					writeErrCh <- wErr
					return
				}
			}
			writeErrCh <- nil
		}()

		select {
		case wErr := <-writeErrCh:
			if wErr == nil {
				t.Fatal("expected write deadline error on blackholed WebSocket")
			}
			if !sec.closed.Load() {
				t.Fatal("SecureFrameConn must immediately close on write timeout to prevent GCM nonce desync")
			}
		case <-time.After(2500 * time.Millisecond):
			t.Fatal("WebSocket write blackhole deadlocked! SetWriteDeadline did not take effect")
		}
	})

	// 子场景 2b：底层连接不支持 SetWriteDeadline 且卡死在 Write 中 -> watchdogLoop 通过 writeStartNano 强制熔断
	t.Run("WatchdogBreaksStuckActiveWrite", func(t *testing.T) {
		stuck := newStuckNoDeadlineConn()
		a1, a2 := newTestAEADPair(t)
		sec := &SecureFrameConn{raw: stuck, sendAEAD: a1, recvAEAD: a2, timing: muxTiming{ping: 5 * time.Second, idle: 20 * time.Second, write: 80 * time.Millisecond, tick: 20 * time.Millisecond}}
		sec.ensureInit()
		sess := NewMuxSession(sec, "stuck-writer")
		sess.Start(nil, nil, nil)

		errCh := make(chan error, 1)
		go func() {
			errCh <- sec.WriteFrame(framePing, 1, nil)
		}()

		select {
		case <-sess.Done():
			if !strings.Contains(sess.CloseErr().Error(), "写入超时") {
				t.Fatalf("expected write stall watchdog error, got: %v", sess.CloseErr())
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("watchdogLoop skipped activeWr > 0 indefinitely instead of breaking stuck write!")
		}
		<-errCh
	})

	// 子场景 3：DRR 两级队列防饿死（连续 8 帧高优后必穿插批量帧）+ CallContext 排队期超时覆盖且不递增 sendSeq
	t.Run("DRRAntiStarvationAndQueueTimeoutNotSent", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		gate := make(chan struct{})
		gated := &gatedLoopConn{ReadWriteCloser: cRaw, gateCh: gate}

		a1, a2 := newTestAEADPair(t)
		secC := &SecureFrameConn{raw: gated, sendAEAD: a1, recvAEAD: a2, timing: muxTiming{ping: 10 * time.Second, idle: 30 * time.Second, write: 5 * time.Second, tick: 2 * time.Second}}
		secC.ensureInit()
		secS := NewSecureFrameConn(sRaw, a2, a1)
		defer secC.Close()
		defer secS.Close()

		muxC := NewMuxSession(secC, "drr-test")
		defer muxC.ForceClose(nil)

		// 第 1 帧进入底层 Write 被 gate 挂起，占据 sendLoop
		firstDone := make(chan error, 1)
		go func() {
			firstDone <- secC.WriteFrame(framePing, 100, nil)
		}()
		time.Sleep(20 * time.Millisecond)

		// 在队列被占住期间，发起一个短超时 CallContext（45ms），验证超时覆盖排队阶段且标记 IsNotSentError
		callStart := time.Now()
		callErr := muxC.CallContext(context.Background(), "fs.write", map[string]any{"path": "never.txt"}, nil, 45*time.Millisecond, nil)
		if callErr == nil || !IsNotSentError(callErr) {
			t.Fatalf("expected queued timeout CallContext to return IsNotSentError=true, got: %v", callErr)
		}
		if time.Since(callStart) > 500*time.Millisecond {
			t.Fatalf("CallContext did not honor timeout while queued: %v", time.Since(callStart))
		}

		// 同时向 bulkQueue 排入 2 个批量帧，向 ctrlQueue 排入 10 个高优帧
		var sendWG sync.WaitGroup
		for i := 0; i < 2; i++ {
			sendWG.Add(1)
			idx := uint64(200 + i)
			go func() {
				defer sendWG.Done()
				_ = secC.WriteFrame(frameChunkPush, idx, []byte("bulk-payload"))
			}()
		}
		time.Sleep(15 * time.Millisecond)
		for i := 0; i < 10; i++ {
			sendWG.Add(1)
			idx := uint64(300 + i)
			go func() {
				defer sendWG.Done()
				_ = secC.WriteFrame(framePing, idx, nil)
			}()
		}
		time.Sleep(20 * time.Millisecond)

		// 服务端并发读取解密所有收到的帧：验证无 GCM 序号错乱、无已取消的 fs.write 帧泄露、且批量帧在第 10 帧前被穿插发出
		type recvItem struct {
			ft    byte
			reqID uint64
			body  []byte
		}
		gotFrames := make([]recvItem, 0, 14)
		readDone := make(chan error, 1)
		go func() {
			for range 13 { // 1 initial ping + 10 ctrl pings + 2 bulk frames = 13 frames (expired CallContext skipped!)
				ft, id, pl, rErr := secS.ReadFrame()
				if rErr != nil {
					readDone <- rErr
					return
				}
				gotFrames = append(gotFrames, recvItem{ft: ft, reqID: id, body: append([]byte(nil), pl...)})
			}
			readDone <- nil
		}()

		// 放开底层写闸门
		close(gate)

		if err := <-firstDone; err != nil {
			t.Fatalf("first frame write failed: %v", err)
		}
		sendWG.Wait()
		if err := <-readDone; err != nil {
			t.Fatalf("server ReadFrame failed (GCM nonce desync?): %v", err)
		}

		firstBulkPos := -1
		for idx, item := range gotFrames {
			if item.ft == frameRPCReq {
				var pkt RPCPacket
				_ = json.Unmarshal(item.body, &pkt)
				t.Fatalf("expired CallContext (%s) MUST NOT be written to wire!", pkt.Method)
			}
			if item.ft == frameChunkPush && firstBulkPos < 0 {
				firstBulkPos = idx
			}
		}
		// 第 0 帧是占闸门的 Ping(100)，随后最多连续发 8 帧高优 ctrl（索引 1..8），索引 <= 9 必穿插第 1 个 bulk 帧（若无 DRR 则在索引 11）
		if firstBulkPos < 0 || firstBulkPos > 9 {
			t.Fatalf("DRR anti-starvation failed: expected first bulk frame at index <= 9, got %d", firstBulkPos)
		}
	})
}

// ⑧ 测试：出站被大包阻塞时 readLoop 回 Pong/NACK 零阻塞 + streamPump 返回前完整排空尾部输出无并发竞态 + ARQ 方向绑定与有序 FIN
func TestMuxReadLoopAsyncPongStreamPumpTailDrainAndARQDirectionalSecurity(t *testing.T) {
	t.Run("ReadLoopNeverBlockedByStalledOutboundWrite", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		gate := make(chan struct{})
		gated := &gatedLoopConn{ReadWriteCloser: cRaw, gateCh: gate}

		a1, a2 := newTestAEADPair(t)
		secC := NewSecureFrameConn(gated, a1, a2)
		secS := NewSecureFrameConn(sRaw, a2, a1)
		defer secC.Close()
		defer secS.Close()

		sessC := NewMuxSession(secC, "async-pong-test")
		sessC.Start(nil, nil, nil)
		defer sessC.ForceClose(nil)

		// 让客户端 sendLoop 卡在第一帧底层写出中
		firstWrite := make(chan error, 1)
		go func() {
			firstWrite <- secC.WriteFrame(frameChunkPush, 1, []byte("stalled-bulk"))
		}()
		time.Sleep(25 * time.Millisecond)

		// 服务端在客户端出站完全卡住的情况下连续推入 Ping 与未注册 RPC 请求：
		// 若 readLoop 同步调 WriteFrame 等待写出，第 1 个 Ping 就会把 readLoop 卡死，后续帧无法从 net.Pipe 读出！
		inboundDone := make(chan error, 1)
		go func() {
			for i := 0; i < 6; i++ {
				if err := secS.WriteFrame(framePing, uint64(10+i), nil); err != nil {
					inboundDone <- err
					return
				}
			}
			rawReq, _ := json.Marshal(RPCPacket{Method: "noop"})
			if err := secS.WriteFrame(frameRPCReq, 99, rawReq); err != nil {
				inboundDone <- err
				return
			}
			inboundDone <- nil
		}()

		select {
		case err := <-inboundDone:
			if err != nil {
				t.Fatalf("peer write failed: %v", err)
			}
		case <-time.After(800 * time.Millisecond):
			t.Fatal("MuxSession.readLoop deadlocked on synchronous outbound WriteFrame while sendLoop was stalled!")
		}

		// 放开出站闸门并排空服务端收到的帧
		go func() {
			for {
				if _, _, _, rErr := secS.ReadFrame(); rErr != nil {
					return
				}
			}
		}()
		close(gate)
		if err := <-firstWrite; err != nil {
			t.Fatalf("stalled frame failed after gate release: %v", err)
		}
	})

	t.Run("StreamPumpDrainsAllTailChunksBeforeCallReturns", func(t *testing.T) {
		cRaw, sRaw := net.Pipe()
		defer cRaw.Close()
		defer sRaw.Close()

		a1, a2 := newTestAEADPair(t)
		clientSess := NewMuxSession(NewSecureFrameConn(cRaw, a1, a2), "pump-client")
		serverSess := NewMuxSession(NewSecureFrameConn(sRaw, a2, a1), "pump-server")
		clientSess.Start(nil, nil, nil)
		defer clientSess.ForceClose(nil)
		defer serverSess.ForceClose(nil)

		serverSess.Start(func(method string, _ json.RawMessage, reqID uint64) (any, error) {
			for i := 0; i < 12; i++ {
				_ = serverSess.SendStreamData(reqID, []byte("chunk;"))
			}
			return map[string]bool{"ok": true}, nil
		}, nil, nil)

		var returned atomic.Bool
		var postReturnRace atomic.Bool
		var gotChunks atomic.Int32
		err := clientSess.Call("cmd.exec", nil, nil, 3*time.Second, func(b []byte) {
			time.Sleep(3 * time.Millisecond)
			if returned.Load() {
				postReturnRace.Store(true)
			}
			gotChunks.Add(1)
		})
		returned.Store(true)
		time.Sleep(15 * time.Millisecond)
		if err != nil {
			t.Fatalf("Call failed: %v", err)
		}
		if postReturnRace.Load() {
			t.Fatal("onStream executed concurrently AFTER Call returned!")
		}
		if gotChunks.Load() != 12 {
			t.Fatalf("streamPump dropped tail chunks: got %d, want 12", gotChunks.Load())
		}
	})

	t.Run("ARQDirectionalAADBlocksReflectionAndOrdersFIN", func(t *testing.T) {
		key, err := NewInviteKey()
		if err != nil {
			t.Fatal(err)
		}
		ct, err := key.SealBeaconWithAAD("arq", []byte("a2b-frame"), []byte("ra05/s/rv/1/a2b"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := key.OpenBeaconWithAAD("arq", ct, []byte("ra05/s/rv/1/b2a")); err == nil {
			t.Fatal("expected cross-direction reflection to fail AEAD verification")
		}
		if _, err := key.OpenBeaconWithAAD("arq", ct, []byte("ra05/s/rv/2/a2b")); err == nil {
			t.Fatal("expected cross-stream replay to fail AEAD verification")
		}

		// 验证乱序 FIN（FIN 先于最后一段 DATA 到达）不会截断流末尾数据
		tlsCfg, pool := generateLoopbackTLS(t)
		broker := newMockMQTTBroker(tlsCfg)
		if err := broker.StartAt("127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		defer broker.Stop()

		origBrokers := publicMQTTBrokers
		origRoots := mqttTLSRootCAs
		publicMQTTBrokers = []string{broker.addr}
		mqttTLSRootCAs = pool
		defer func() {
			publicMQTTBrokers = origBrokers
			mqttTLSRootCAs = origRoots
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		busA, err := ConnectSignalBus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer busA.Close()
		busB, err := ConnectSignalBus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer busB.Close()

		arqA := newARQStreamConn(busA, key, 0x9988, true)
		arqB := newARQStreamConn(busB, key, 0x9988, false)
		defer arqA.Close()
		defer arqB.Close()

		// 模拟 FIN(finalSeq=2) 先于 DATA(seq=1) 到达接收端 arqB
		arqA.nextTxSeq = 2
		_ = arqA.packAndSend(arqFlagFIN, 2, 0, nil)
		time.Sleep(40 * time.Millisecond)
		_ = arqA.packAndSend(arqFlagDATA, 1, 0, []byte("tail-preserved"))

		got, err := io.ReadAll(arqB)
		if err != nil {
			t.Fatalf("ReadAll on ordered-FIN ARQ failed: %v", err)
		}
		if string(got) != "tail-preserved" {
			t.Fatalf("ordered FIN truncated out-of-order DATA: got %q, want %q", got, "tail-preserved")
		}
	})
}
