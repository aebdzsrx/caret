package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialUpgradeAndMaskedPingPong(t *testing.T) {
	pingDone := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sc, err := UpgradeHTTP(w, r)
		if err != nil {
			pingDone <- err
			return
		}
		defer sc.Close()

		// 服务端主动发送带载荷的 Ping，验证客户端回发的 Pong 经过合法掩码且不会被服务端拒绝。
		if err := sc.writeControl(0x9, []byte("hb-01")); err != nil {
			pingDone <- err
			return
		}
		buf := make([]byte, 32)
		n, rErr := io.ReadFull(sc, buf[:11])
		if rErr != nil {
			pingDone <- rErr
			return
		}
		if _, wErr := sc.Write(buf[:n]); wErr != nil {
			pingDone <- wErr
			return
		}
		pingDone <- nil
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cc, err := Dial(ctx, srv.URL+"/ws", 3*time.Second)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cc.Close()

	// 先启动并发读取以处理服务端发来的 Ping 并回发掩码 Pong
	echoCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		got := make([]byte, 11)
		if _, err := io.ReadFull(cc, got); err != nil {
			errCh <- err
			return
		}
		echoCh <- got
	}()

	time.Sleep(30 * time.Millisecond)
	msg := []byte("hello-ws-04")
	if _, err := cc.Write(msg); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	select {
	case err := <-errCh:
		t.Fatalf("client Read failed (masked Pong regression?): %v", err)
	case got := <-echoCh:
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo mismatch: got %q want %q", got, msg)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for echo")
	}

	if srvErr := <-pingDone; srvErr != nil {
		t.Fatalf("server reported error: %v", srvErr)
	}
}

func TestNegativeExtended64BitLengthRejectedWithoutPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		// 构造 FIN=1, Binary(0x2), 无掩码但 64 位长度最高位为 1 (0x8000000000000001) 的畸形服务端帧
		var badFrame [10]byte
		badFrame[0] = 0x82
		badFrame[1] = 127
		binary.BigEndian.PutUint64(badFrame[2:10], 0x8000000000000001)
		_, _ = c2.Write(badFrame[:])
	}()

	wsClient := NewConn(c1, nil, true)
	buf := make([]byte, 16)
	if _, err := wsClient.Read(buf); err == nil {
		t.Fatal("expected error on negative/MSB-set 64-bit frame length, got nil")
	}
}

func TestLargeClaimedHeaderTruncatedEOF(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()

	go func() {
		// 声明 8MiB 大帧但只发 16 字节即断开，验证渐进读取安全返回 EOF
		var hdr [10]byte
		hdr[0] = 0x82
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(MaxFramePayload))
		_, _ = c2.Write(hdr[:])
		_, _ = c2.Write([]byte("partial-16-bytes"))
		_ = c2.Close()
	}()

	wsClient := NewConn(c1, nil, true)
	buf := make([]byte, 32)
	if _, err := wsClient.Read(buf); err == nil {
		t.Fatal("expected EOF error on truncated 8MiB frame, got nil")
	}
}

func TestDialThroughHTTPConnectProxyAndCustomHeaders(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Relay-Token") != "tok-2026" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sc, err := UpgradeHTTP(w, r)
		if err != nil {
			return
		}
		defer sc.Close()
		var p [9]byte
		if _, err := io.ReadFull(sc, p[:]); err != nil {
			return
		}
		_, _ = sc.Write(append([]byte("via-proxy:"), p[:]...))
	}))
	defer target.Close()

	var proxyHits atomic.Int32
	expectedProxyAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("corp:pass123"))
	targetPort := strings.Split(strings.TrimPrefix(target.URL, "http://"), ":")[1]

	// 启动本地 HTTP CONNECT 代理，将非回环域名 corp-relay.internal:<port> 隧道转发至本机测试目标，完整覆盖 ProxyFromEnvironment
	remapLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer remapLn.Close()
	go func() {
		for {
			cli, aErr := remapLn.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				reqLine, rErr := br.ReadString('\n')
				if rErr != nil || !strings.HasPrefix(reqLine, "CONNECT ") {
					return
				}
				authOK := false
				for {
					line, hErr := br.ReadString('\n')
					if hErr != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if trimmed == "" {
						break
					}
					if strings.HasPrefix(strings.ToLower(trimmed), "proxy-authorization:") &&
						strings.TrimSpace(trimmed[len("proxy-authorization:"):]) == expectedProxyAuth {
						authOK = true
					}
				}
				if !authOK {
					_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
					return
				}
				up, dErr := net.DialTimeout("tcp", "127.0.0.1:"+targetPort, 2*time.Second)
				if dErr != nil {
					return
				}
				defer up.Close()
				proxyHits.Add(1)
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
				<-done
			}(cli)
		}
	}()
	proxyParsed, err := url.Parse("http://corp:pass123@" + remapLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	origProxyFn := proxyFromRequest
	proxyFromRequest = func(_ *http.Request) (*url.URL, error) {
		return proxyParsed, nil
	}
	defer func() { proxyFromRequest = origProxyFn }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cc, err := DialWithHeaders(ctx, "ws://corp-relay.internal:"+targetPort+"/ws", 3*time.Second, map[string]string{
		"X-Relay-Token": "tok-2026",
	})
	if err != nil {
		t.Fatalf("DialWithHeaders via HTTP CONNECT proxy failed: %v", err)
	}
	defer cc.Close()

	if proxyHits.Load() != 1 {
		t.Fatalf("expected HTTP CONNECT proxy to be used once, got %d", proxyHits.Load())
	}
	if _, err := cc.Write([]byte("proxied!!")); err != nil {
		t.Fatalf("write over proxied ws failed: %v", err)
	}
	var got [19]byte
	if _, err := io.ReadFull(cc, got[:]); err != nil {
		t.Fatalf("read over proxied ws failed: %v", err)
	}
	if string(got[:]) != "via-proxy:proxied!!" {
		t.Fatalf("unexpected proxied reply: %q", got)
	}
}

type blockingWriteConn struct {
	net.Conn
	startOnce    sync.Once
	unblockOnce  sync.Once
	writeStarted chan struct{}
	unblockWrite chan struct{}
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	b.startOnce.Do(func() { close(b.writeStarted) })
	<-b.unblockWrite
	return b.Conn.Write(p)
}

func (b *blockingWriteConn) unblock() {
	b.unblockOnce.Do(func() { close(b.unblockWrite) })
}

func (b *blockingWriteConn) Close() error {
	b.unblock()
	return b.Conn.Close()
}

func TestReadPingDoesNotBlockOnSlowWrite(t *testing.T) {
	c1, c2 := net.Pipe()
	bwc := &blockingWriteConn{
		Conn:         c1,
		writeStarted: make(chan struct{}),
		unblockWrite: make(chan struct{}),
	}
	wsClient := NewConn(bwc, nil, true)
	wsServer := NewConn(c2, nil, false)
	defer wsClient.Close()
	defer wsServer.Close()

	writeDone := make(chan error, 1)
	go func() {
		_, err := wsClient.Write([]byte("slow-outbound"))
		writeDone <- err
	}()

	// 确保 Write 已持有 writeMu 并阻塞在底层写入中
	select {
	case <-bwc.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for Write to enter blocking state")
	}

	serverSendErr := make(chan error, 1)
	go func() {
		if err := wsServer.writeControl(0x9, []byte("ping-hb")); err != nil {
			serverSendErr <- err
			return
		}
		if _, err := wsServer.Write([]byte("fast-data")); err != nil {
			serverSendErr <- err
			return
		}
		serverSendErr <- nil
	}()

	readDone := make(chan error, 1)
	got := make([]byte, 9)
	go func() {
		_, err := io.ReadFull(wsClient, got)
		readDone <- err
	}()

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("Read failed on ping while write was blocked: %v", err)
		}
		if string(got) != "fast-data" {
			t.Fatalf("unexpected read payload: got %q want %q", got, "fast-data")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Read blocked on slow Write while handling Ping!")
	}

	if err := <-serverSendErr; err != nil {
		t.Fatalf("server send failed: %v", err)
	}

	// 放行阻塞写入并验证慢写数据与后台异步 Pong 均完整送达对端
	type rxFrame struct {
		opcode  byte
		payload []byte
	}
	rxCh := make(chan rxFrame, 2)
	rxErrCh := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			_, op, pl, err := wsServer.readFrame()
			if err != nil {
				rxErrCh <- err
				return
			}
			rxCh <- rxFrame{opcode: op, payload: pl}
		}
		rxErrCh <- nil
	}()

	bwc.unblock()
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("unblocked Write failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for unblocked Write to finish")
	}

	select {
	case err := <-rxErrCh:
		if err != nil {
			t.Fatalf("server readFrame failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for server to receive slow-outbound and async Pong")
	}

	var sawData, sawPong bool
	for i := 0; i < 2; i++ {
		f := <-rxCh
		switch f.opcode {
		case 0x2:
			if string(f.payload) != "slow-outbound" {
				t.Fatalf("unexpected outbound data: %q", f.payload)
			}
			sawData = true
		case 0xA:
			if string(f.payload) != "ping-hb" {
				t.Fatalf("unexpected pong payload: %q", f.payload)
			}
			sawPong = true
		}
	}
	if !sawData || !sawPong {
		t.Fatalf("expected both outbound data and async Pong, got sawData=%v sawPong=%v", sawData, sawPong)
	}
}

func BenchmarkWSXorMask(b *testing.B) {
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	src := make([]byte, 256*1024+5)
	dst := make([]byte, len(src))
	for i := range src {
		src[i] = byte(i)
	}
	b.SetBytes(int64(len(src)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		xorMaskBytes(dst, src, mask)
	}
}
