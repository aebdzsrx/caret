package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"remoteassist/internal/ws"
)

func TestRelayPairingAndBidirectionalBridge(t *testing.T) {
	hub := newRelayHub()
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: %v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	roomID := "room_0123456789abcdef"
	bDone := make(chan error, 1)
	go func() {
		cb, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/b", 3*time.Second)
		if err != nil {
			bDone <- err
			return
		}
		defer cb.Close()
		var ready [len(readyMessage)]byte
		if _, err := io.ReadFull(cb, ready[:]); err != nil {
			bDone <- err
			return
		}
		var payload [12]byte
		if _, err := io.ReadFull(cb, payload[:]); err != nil {
			bDone <- err
			return
		}
		if _, err := cb.Write(append([]byte("ack:"), payload[:]...)); err != nil {
			bDone <- err
			return
		}
		bDone <- nil
	}()

	ca, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/a", 3*time.Second)
	if err != nil {
		t.Fatalf("dial role a failed: %v", err)
	}
	defer ca.Close()

	var ready [len(readyMessage)]byte
	if _, err := io.ReadFull(ca, ready[:]); err != nil || string(ready[:]) != readyMessage {
		t.Fatalf("unexpected ready marker: %q err=%v", ready, err)
	}
	if _, err := ca.Write([]byte("ping-payload")); err != nil {
		t.Fatalf("write from a failed: %v", err)
	}
	var reply [16]byte
	if _, err := io.ReadFull(ca, reply[:]); err != nil {
		t.Fatalf("read reply on a failed: %v", err)
	}
	if !bytes.Equal(reply[:], []byte("ack:ping-payload")) {
		t.Fatalf("unexpected bridged reply: %q", reply)
	}
	if err := <-bDone; err != nil {
		t.Fatalf("role b failed: %v", err)
	}
}

func TestRelayPendingDisconnectCleansZombieRoomImmediately(t *testing.T) {
	hub := newRelayHub()
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	roomID := "room_zombie_regression_01"

	// 第一个 A 连入后未等到 B 就立即断开（模拟多路竞速落选关闭），服务端必须立即清理挂起槽而非僵死 5 分钟
	ca1, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial first role a failed: %v", err)
	}
	_ = ca1.Close()

	deadline := time.Now().Add(time.Second)
	cleaned := false
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		_, exists := hub.rooms[roomID]
		pendingCnt := len(hub.pendingIP)
		hub.mu.Unlock()
		if !exists && pendingCnt == 0 {
			cleaned = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !cleaned {
		t.Fatal("disconnected pending side stayed as zombie room after client close!")
	}

	// 随后 B 与新的 A2 正常配对，绝不能跟已死的 ca1 幽灵配对读到 EOF
	bErrCh := make(chan error, 1)
	go func() {
		cb, dErr := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/b", 2*time.Second)
		if dErr != nil {
			bErrCh <- dErr
			return
		}
		defer cb.Close()
		var ready [len(readyMessage)]byte
		if _, rErr := io.ReadFull(cb, ready[:]); rErr != nil {
			bErrCh <- rErr
			return
		}
		_, wErr := cb.Write([]byte("fresh-pair"))
		bErrCh <- wErr
	}()

	ca2, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial second role a failed: %v", err)
	}
	defer ca2.Close()

	var ready [len(readyMessage)]byte
	if _, err := io.ReadFull(ca2, ready[:]); err != nil || string(ready[:]) != readyMessage {
		t.Fatalf("expected %q on fresh pair, got %q err=%v", readyMessage, ready, err)
	}
	var msg [10]byte
	if _, err := io.ReadFull(ca2, msg[:]); err != nil || string(msg[:]) != "fresh-pair" {
		t.Fatalf("unexpected payload after zombie cleanup: %q err=%v", msg, err)
	}
	if bErr := <-bErrCh; bErr != nil {
		t.Fatalf("role b failed: %v", bErr)
	}
}

func TestRelayOptionalTokenAuth(t *testing.T) {
	hub := newRelayHubWithToken("relay-secret-99")
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 未携带或携带错误令牌必须被 401 拒绝，不能升级 WebSocket
	if cBad, err := ws.Dial(ctx, srv.URL+"/relay/room_token_check_01/a", 2*time.Second); err == nil {
		_ = cBad.Close()
		t.Fatal("expected unauthenticated relay dial to fail when token is configured")
	}

	cGood, err := ws.DialWithHeaders(ctx, srv.URL+"/relay/room_token_check_01/a", 2*time.Second, map[string]string{
		"X-Relay-Token": "relay-secret-99",
	})
	if err != nil {
		t.Fatalf("expected valid X-Relay-Token dial to succeed, got: %v", err)
	}
	_ = cGood.Close()
}

func TestRelayStartupAuthValidation(t *testing.T) {
	if err := validateStartupAuth("", false); err == nil {
		t.Fatal("expected empty token without --allow-open to fail startup")
	}
	if err := validateStartupAuth("   ", false); err == nil {
		t.Fatal("expected whitespace token without --allow-open to fail startup")
	}
	if err := validateStartupAuth("", true); err != nil {
		t.Fatalf("expected empty token with --allow-open to succeed, got: %v", err)
	}
	if err := validateStartupAuth("secret-token", false); err != nil {
		t.Fatalf("expected configured token to succeed, got: %v", err)
	}
}

func TestRelayTrustedProxyRealIP(t *testing.T) {
	proxies, err := parseTrustedProxies("127.0.0.1/32, ::1, 10.0.0.0/8")
	if err != nil {
		t.Fatalf("parseTrustedProxies failed: %v", err)
	}
	hub := newRelayHubWithConfig(relayConfig{TrustedProxies: proxies})

	// 1. 非可信来源伪造 X-Forwarded-For 必须被完全忽略
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/relay/room_xff_01/a", nil)
	reqUntrusted.RemoteAddr = "203.0.113.9:54321"
	reqUntrusted.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := hub.resolveClientIP(reqUntrusted); got != "203.0.113.9" {
		t.Fatalf("untrusted remoteAddr got %q, want 203.0.113.9", got)
	}

	// 2. 来自可信反代时从右往左剥离可信代理（如内网跳板 10.2.3.4），拒绝左端伪造 IP 9.9.9.9
	reqTrusted := httptest.NewRequest(http.MethodGet, "/relay/room_xff_02/a", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:41234"
	reqTrusted.Header.Set("X-Forwarded-For", "9.9.9.9, 198.51.100.77, 10.2.3.4")
	if got := hub.resolveClientIP(reqTrusted); got != "198.51.100.77" {
		t.Fatalf("trusted proxy XFF got %q, want 198.51.100.77", got)
	}

	// 3. IPv4-mapped IPv6 来源 + X-Real-IP 回退
	reqMapped := httptest.NewRequest(http.MethodGet, "/relay/room_xff_03/a", nil)
	reqMapped.RemoteAddr = "[::ffff:127.0.0.1]:9999"
	reqMapped.Header.Set("X-Real-IP", "198.51.100.88")
	if got := hub.resolveClientIP(reqMapped); got != "198.51.100.88" {
		t.Fatalf("mapped loopback proxy X-Real-IP got %q, want 198.51.100.88", got)
	}
}

func TestRelayActivePerIPLimitAndCleanup(t *testing.T) {
	hub := newRelayHubWithConfig(relayConfig{
		MaxPendingPerIP: 32,
		MaxActivePerIP:  1,
	})
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	// 先建立第 1 个活跃配对房间
	r1bReady := make(chan error, 1)
	r1b, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_1/b", 2*time.Second)
	if err != nil {
		t.Fatalf("dial r1b failed: %v", err)
	}
	go func() {
		var ready [len(readyMessage)]byte
		_, rErr := io.ReadFull(r1b, ready[:])
		r1bReady <- rErr
	}()
	r1a, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_1/a", 2*time.Second)
	if err != nil {
		_ = r1b.Close()
		t.Fatalf("dial r1a failed: %v", err)
	}
	var ready1 [len(readyMessage)]byte
	if _, err := io.ReadFull(r1a, ready1[:]); err != nil || string(ready1[:]) != readyMessage {
		t.Fatalf("r1a ready failed: %v", err)
	}
	if err := <-r1bReady; err != nil {
		t.Fatalf("r1b ready failed: %v", err)
	}

	// 第 2 个房间：A 挂起允许，但 B 尝试配对必须触发单 IP 活跃上限拒绝
	r2a, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_2/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial r2a failed: %v", err)
	}
	defer r2a.Close()
	r2b, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_2/b", 2*time.Second)
	if err == nil {
		var ready2 [len(readyMessage)]byte
		if _, rErr := io.ReadFull(r2b, ready2[:]); rErr == nil {
			_ = r2b.Close()
			t.Fatal("expected 2nd active pair from same IP to be denied when MaxActivePerIP=1")
		}
		_ = r2b.Close()
	}
	_ = r2a.Close()

	// 关闭第 1 个活跃房间，等待 activeIP 与房间计数释放
	_ = r1a.Close()
	_ = r1b.Close()
	deadline := time.Now().Add(2 * time.Second)
	released := false
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		activeCnt := len(hub.activeIP)
		roomCnt := len(hub.rooms)
		hub.mu.Unlock()
		if activeCnt == 0 && roomCnt == 0 {
			released = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !released {
		t.Fatal("expected activeIP and rooms to clean up after pair closed")
	}

	// 释放后同 IP 应可立即配对第 3 个房间
	r3b, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_3/b", 2*time.Second)
	if err != nil {
		t.Fatalf("dial r3b failed: %v", err)
	}
	defer r3b.Close()
	r3a, err := ws.Dial(ctx, srv.URL+"/relay/room_act_lim_3/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial r3a failed: %v", err)
	}
	defer r3a.Close()
	var ready3 [len(readyMessage)]byte
	if _, err := io.ReadFull(r3a, ready3[:]); err != nil || string(ready3[:]) != readyMessage {
		t.Fatalf("r3a expected ready after cleanup, got %q err=%v", ready3, err)
	}
}

func TestRelayRoomTrafficQuotaCutoff(t *testing.T) {
	hub := newRelayHubWithConfig(relayConfig{
		MaxPendingPerIP: 32,
		MaxActivePerIP:  16,
		MaxRoomBytes:    1024,
	})
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	bErrCh := make(chan error, 1)
	go func() {
		cb, dErr := ws.Dial(ctx, srv.URL+"/relay/room_quota_cutoff/b", 2*time.Second)
		if dErr != nil {
			bErrCh <- dErr
			return
		}
		defer cb.Close()
		var ready [len(readyMessage)]byte
		if _, rErr := io.ReadFull(cb, ready[:]); rErr != nil {
			bErrCh <- rErr
			return
		}
		_, copyErr := io.Copy(io.Discard, cb)
		bErrCh <- copyErr
	}()

	ca, err := ws.Dial(ctx, srv.URL+"/relay/room_quota_cutoff/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial role a failed: %v", err)
	}
	defer ca.Close()

	var ready [len(readyMessage)]byte
	if _, err := io.ReadFull(ca, ready[:]); err != nil || string(ready[:]) != readyMessage {
		t.Fatalf("role a ready failed: %v", err)
	}

	// 发送超过 1024 字节配额的数据，中继必须在达到上限后主动切断桥接
	chunk := bytes.Repeat([]byte("Q"), 512)
	disconnected := false
	for i := 0; i < 20; i++ {
		if _, wErr := ca.Write(chunk); wErr != nil {
			disconnected = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// 如果因 TCP 缓冲写入未立即感知断开，读取端必须很快收到 EOF
	if !disconnected {
		var tmp [1]byte
		if _, rErr := ca.Read(tmp[:]); rErr != nil {
			disconnected = true
		}
	}
	if !disconnected {
		t.Fatal("expected relay room to be cut off after exceeding MaxRoomBytes=1024")
	}

	select {
	case <-bErrCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer b to observe quota cutoff")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		roomsLeft := len(hub.rooms)
		hub.mu.Unlock()
		if roomsLeft == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected room to be cleaned up after traffic quota cutoff")
}

func TestRelayAuthorizeRequestSHA256(t *testing.T) {
	hub := newRelayHubWithToken("relay-secret-token-2026")

	cases := []struct {
		name   string
		header map[string]string
		want   bool
	}{
		{
			name:   "exact X-Relay-Token",
			header: map[string]string{"X-Relay-Token": "  relay-secret-token-2026  "},
			want:   true,
		},
		{
			name:   "exact Authorization Bearer",
			header: map[string]string{"Authorization": "bearer relay-secret-token-2026"},
			want:   true,
		},
		{
			name:   "wrong same length",
			header: map[string]string{"X-Relay-Token": "relay-secret-token-9999"},
			want:   false,
		},
		{
			name:   "wrong shorter length",
			header: map[string]string{"X-Relay-Token": "short"},
			want:   false,
		},
		{
			name:   "wrong longer length",
			header: map[string]string{"Authorization": "Bearer relay-secret-token-2026-extra"},
			want:   false,
		},
		{
			name:   "non-bearer scheme",
			header: map[string]string{"Authorization": "Basic cmVsYXk="},
			want:   false,
		},
		{
			name:   "missing token",
			header: nil,
			want:   false,
		},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/relay/room_sha256_auth_01/a", nil)
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		if got := hub.authorizeRequest(req); got != tc.want {
			t.Errorf("%s: authorizeRequest() = %v, want %v", tc.name, got, tc.want)
		}
	}

	// 验证 HTTP 端到端对不同长度/非法令牌统一返回 401 且拒绝升级
	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for _, bad := range []string{"", "x", "relay-secret-token-2026-longer"} {
		hdrs := map[string]string{}
		if bad != "" {
			hdrs["X-Relay-Token"] = bad
		}
		if c, err := ws.DialWithHeaders(ctx, srv.URL+"/relay/room_sha256_auth_02/a", 2*time.Second, hdrs); err == nil {
			_ = c.Close()
			t.Fatalf("expected dial with bad token %q to fail", bad)
		}
	}
	good, err := ws.DialWithHeaders(ctx, srv.URL+"/relay/room_sha256_auth_02/a", 2*time.Second, map[string]string{
		"Authorization": "Bearer relay-secret-token-2026",
	})
	if err != nil {
		t.Fatalf("expected Bearer token dial to succeed: %v", err)
	}
	_ = good.Close()
}

func TestRelayPendingPreSendRejectedAndCleanedUp(t *testing.T) {
	hub := newRelayHub()
	defer hub.closeAll()

	srv := httptest.NewServer(newRelayHandler(hub))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	roomID := "room_presend_dos_01"
	caBad, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial role a failed: %v", err)
	}
	defer caBad.Close()

	// 在未收到 RA05READY 配对前提前向中继狂发数据：必须立即拒绝并关闭连接、释放房间与 pendingIP
	flood := bytes.Repeat([]byte("A"), 16*1024)
	for i := 0; i < 32; i++ {
		if _, wErr := caBad.Write(flood); wErr != nil {
			break
		}
	}
	var sink [1]byte
	caBad.SetIdleReadTimeout(2 * time.Second)
	if _, rErr := caBad.Read(sink[:]); rErr == nil {
		t.Fatal("expected server to close connection on pre-pair data before RA05READY")
	}

	deadline := time.Now().Add(2 * time.Second)
	cleaned := false
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		_, exists := hub.rooms[roomID]
		pendingCnt := len(hub.pendingIP)
		hub.mu.Unlock()
		if !exists && pendingCnt == 0 {
			cleaned = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !cleaned {
		t.Fatal("pending room/IP was not cleaned up after pre-pair illegal data")
	}

	// 随后正常配对同一房间必须丝滑可用
	bErrCh := make(chan error, 1)
	go func() {
		cb, dErr := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/b", 2*time.Second)
		if dErr != nil {
			bErrCh <- dErr
			return
		}
		defer cb.Close()
		var ready [len(readyMessage)]byte
		if _, rErr := io.ReadFull(cb, ready[:]); rErr != nil {
			bErrCh <- rErr
			return
		}
		_, wErr := cb.Write([]byte("clean-ok"))
		bErrCh <- wErr
	}()

	caGood, err := ws.Dial(ctx, srv.URL+"/relay/"+roomID+"/a", 2*time.Second)
	if err != nil {
		t.Fatalf("dial fresh role a failed: %v", err)
	}
	defer caGood.Close()
	var ready [len(readyMessage)]byte
	if _, err := io.ReadFull(caGood, ready[:]); err != nil || string(ready[:]) != readyMessage {
		t.Fatalf("unexpected ready marker: %q err=%v", ready, err)
	}
	var got [8]byte
	if _, err := io.ReadFull(caGood, got[:]); err != nil || string(got[:]) != "clean-ok" {
		t.Fatalf("unexpected payload after pre-send cleanup: %q err=%v", got, err)
	}
	if err := <-bErrCh; err != nil {
		t.Fatalf("role b failed: %v", err)
	}
}
