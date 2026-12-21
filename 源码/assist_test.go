package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestInviteKeyAndX25519HandshakeStealth(t *testing.T) {
	k, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k.Raw) != 10 {
		t.Fatalf("expected 80-bit (10-byte) secret, got %d bytes", len(k.Raw))
	}
	short := k.ShortCode()
	if len(short) != 19 { // XXXX-XXXX-XXXX-XXXX
		t.Fatalf("unexpected short code: %s (len=%d)", short, len(short))
	}
	parsed, err := ParseInviteKey(strings.ToLower(strings.ReplaceAll(short, "-", " ")))
	if err != nil || !bytes.Equal(parsed.Raw, k.Raw) {
		t.Fatalf("parse short failed: %v", err)
	}

	// IPv4 离线直连码测试
	off4 := k.OfflineDirectCode(net.ParseIP("192.168.31.88"), 54321)
	pOff4, err := ParseInviteKey(off4)
	if err != nil {
		t.Fatalf("parse ipv4 offline failed: %v", err)
	}
	if !bytes.Equal(pOff4.Raw, k.Raw) || pOff4.DirectIP.String() != "192.168.31.88" || pOff4.DirectPt != 54321 {
		t.Fatalf("ipv4 decoded mismatch: ip=%v port=%d", pOff4.DirectIP, pOff4.DirectPt)
	}

	// IPv6 离线直连码测试
	off6 := k.OfflineDirectCode(net.ParseIP("2001:db8::8888"), 44321)
	pOff6, err := ParseInviteKey(off6)
	if err != nil {
		t.Fatalf("parse ipv6 offline failed: %v", err)
	}
	if !bytes.Equal(pOff6.Raw, k.Raw) || pOff6.DirectIP.String() != "2001:db8::8888" || pOff6.DirectPt != 44321 {
		t.Fatalf("ipv6 decoded mismatch: ip=%v port=%d", pOff6.DirectIP, pOff6.DirectPt)
	}

	// 验证未持正确密钥的探测者连入 B 端时，B 端零字节回包静默断开（不泄露离线穷举预言机）
	attackerConn, responderConn := net.Pipe()
	defer attackerConn.Close()
	defer responderConn.Close()

	respErrCh := make(chan error, 1)
	go func() {
		_, hErr := EstablishSecureFrameConn(responderConn, k, false)
		respErrCh <- hErr
	}()

	var fakeHello [helloWireLen]byte
	_, _ = rand.Read(fakeHello[:])
	_, _ = attackerConn.Write(fakeHello[:])

	leakBuf := make([]byte, 16)
	n, rErr := attackerConn.Read(leakBuf)
	if n != 0 || rErr == nil {
		t.Fatalf("expected 0-byte stealth close for unauthorized probe, got n=%d err=%v", n, rErr)
	}
	if err := <-respErrCh; err == nil {
		t.Fatal("expected responder handshake failure for fake hello")
	}
}

func TestFSBoxUTF8BoundaryConcurrencyAndIsolation(t *testing.T) {
	dir := t.TempDir()
	box, err := OpenFSBox(false, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()

	if box.ExecAllowed() {
		t.Fatal("single-folder FSBox must forbid command execution")
	}
	if _, err := RunScopedCommand(context.Background(), box, ExecRequest{Command: "echo forbidden"}, nil); err == nil {
		t.Fatal("expected RunScopedCommand to fail in single-folder mode")
	}

	// 1. 路径逃逸拦截测试
	if _, err := box.Read("../secret.txt", 0, 100, true); err == nil {
		t.Fatal("expected traversal error")
	}

	// 2. 0 字节空文件读写测试
	if _, err := box.Write("sub/empty.txt", []byte{}, 0, true); err != nil {
		t.Fatalf("write empty file failed: %v", err)
	}
	emptyRep, err := box.Read("sub/empty.txt", 0, 1024, true)
	if err != nil || emptyRep.Text == nil || *emptyRep.Text != "" || !emptyRep.Done {
		t.Fatalf("unexpected empty read reply: %+v err=%v", emptyRep, err)
	}

	// 3. 同目录高并发原子写入测试（验证唯一临时文件名无竞争串写）
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := fmt.Sprintf("concurrent/f-%02d.txt", idx)
			want := fmt.Sprintf("payload-for-file-%02d", idx)
			if _, wErr := box.Write(name, []byte(want), 0, true); wErr != nil {
				t.Errorf("concurrent write %d failed: %v", idx, wErr)
				return
			}
			rep, rErr := box.Read(name, 0, 1024, true)
			if rErr != nil || rep.Text == nil || *rep.Text != want {
				t.Errorf("concurrent read %d mismatch: err=%v text=%v", idx, rErr, rep.Text)
			}
		}(i)
	}
	wg.Wait()

	// 4. >192KB 中文多字节跨块读取
	bigChinese := "A" + strings.Repeat("终端远程协助中文跨块不断字测试！", 6000)
	if _, err := box.Write("logs/chinese.log", []byte(bigChinese), 0, true); err != nil {
		t.Fatal(err)
	}

	var rebuilt strings.Builder
	var off int64
	for {
		rep, rErr := box.Read("logs/chinese.log", off, 196608, true)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if rep.IsBinary || rep.Text == nil || !utf8.ValidString(*rep.Text) {
			t.Fatalf("chunk at offset %d falsely marked binary or invalid UTF-8!", off)
		}
		rebuilt.WriteString(*rep.Text)
		off = rep.NextOff
		if rep.Done {
			break
		}
	}
	if rebuilt.String() != bigChinese {
		t.Fatalf("rebuilt chinese text length=%d want=%d", rebuilt.Len(), len(bigChinese))
	}

	// 5. Edit / Move / Delete 全套 *os.Root 内核级 CRUD 测试
	cnt, err := box.Edit("logs/chinese.log", "A终端", "B终端", false)
	if err != nil || cnt != 1 {
		t.Fatalf("edit failed: cnt=%d err=%v", cnt, err)
	}
	if err := box.Move("logs/chinese.log", "logs/renamed.log"); err != nil {
		t.Fatalf("move failed: %v", err)
	}
	if err := box.Delete("logs/renamed.log", false); err != nil {
		t.Fatalf("delete failed: %v", err)
	}

	// 6. 全盘模式枚举与受控命令执行测试
	fullBox, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer fullBox.Close()
	if !fullBox.ExecAllowed() {
		t.Fatal("full-access FSBox should allow command execution")
	}
	if runtime.GOOS == "windows" {
		drives, err := fullBox.List("/", 0, 50)
		if err != nil || len(drives.Items) == 0 {
			t.Fatalf("windows full drive list failed: %v items=%d", err, len(drives.Items))
		}
	}
	execRep, err := RunScopedCommand(context.Background(), fullBox, ExecRequest{Command: "echo full_exec_ok"}, nil)
	if err != nil || execRep.ExitCode != 0 || !strings.Contains(execRep.Stdout, "full_exec_ok") {
		t.Fatalf("full-access exec failed: err=%v rep=%+v", err, execRep)
	}
}

func TestReceiveOnlyEndpointBlocksExecAndFileBrowse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	recvDir := t.TempDir()
	box, err := OpenFSBox(false, recvDir)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewEndpointController(ctx, nil, nil, nil)
	ctrl.PreApproveReceiveOnly(box)
	defer ctrl.Close()

	key, _ := NewInviteKey()
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	go func() {
		sec, hErr := EstablishSecureFrameConnContext(ctx, sConn, key, false)
		if hErr != nil {
			return
		}
		s := NewMuxSession(sec, "测试专线")
		ctrl.BindSession(s, nil)
	}()

	secClient, err := EstablishSecureFrameConnContext(ctx, cConn, key, true)
	if err != nil {
		t.Fatal(err)
	}
	client := NewMuxSession(secClient, "测试专线")
	router := NewChunkAckRouter()
	client.Start(nil, nil, router.Dispatch)
	defer client.CloseGracefully("done")

	// 1. 尝试以操控模式请求接入必须被拒绝，空 ClientID 同样必须拒绝
	var noIDGrant AccessGrant
	if err := client.Call("session.request_access", AccessRequest{Mode: "transfer"}, &noIDGrant, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if noIDGrant.Approved {
		t.Fatal("receive-only endpoint must reject empty ClientID")
	}

	var badGrant AccessGrant
	if err := client.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "recv-bad-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &badGrant, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if badGrant.Approved {
		t.Fatal("receive-only endpoint must reject assist mode request")
	}

	// 2. 以传输模式携带合法 ClientID 请求接入必须通过
	var okGrant AccessGrant
	if err := client.Call("session.request_access", AccessRequest{
		Mode: "transfer", ClientID: "recv-ok-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &okGrant, 3*time.Second, nil); err != nil || !okGrant.Approved {
		t.Fatalf("transfer mode should be approved: err=%v grant=%+v", err, okGrant)
	}

	// 3. 越权调用 cmd.exec / fs.list / fs.delete 必须全部被硬性拦截
	for _, forbiddenMethod := range []string{"cmd.exec", "fs.list", "fs.read", "fs.delete", "sys.info"} {
		if err := client.Call(forbiddenMethod, map[string]any{"command": "whoami", "path": "."}, nil, 3*time.Second, nil); err == nil {
			t.Fatalf("receive-only mode failed to block %s!", forbiddenMethod)
		}
	}
}

func TestEndToEndAISingleFolderRestrictionAndWeakNetworkResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dirB := t.TempDir()
	dirA := t.TempDir()
	audit, err := OpenAuditLogger(filepath.Join(dirB, "audit"), "Test", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	key, _ := NewInviteKey()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ctrl := NewEndpointController(ctx, audit, func(cCtx context.Context, mode, transport string) (*FSBox, bool, error) {
		box, bErr := OpenFSBox(false, dirB)
		return box, bErr == nil, bErr
	}, nil)
	defer ctrl.Close()

	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				var d [1]byte
				if _, err := io.ReadFull(conn, d[:]); err != nil {
					_ = conn.Close()
					return
				}
				sec, hErr := EstablishSecureFrameConn(conn, key, false)
				if hErr != nil {
					_ = conn.Close()
					return
				}
				s := NewMuxSession(sec, "测试链路")
				ctrl.BindSession(s, nil)
			}(c)
		}
	}()

	var e2eSeq atomic.Uint64
	dialOne := func() (*MuxSession, *ChunkAckRouter) {
		offCode := key.OfflineDirectCode(net.ParseIP("127.0.0.1"), port)
		pk, pErr := ParseInviteKey(offCode)
		if pErr != nil {
			t.Fatalf("parse offline code failed: %v", pErr)
		}
		s, cErr := ConnectByKey(ctx, pk, nil)
		if cErr != nil {
			t.Fatalf("connect failed: %v", cErr)
		}
		r := NewChunkAckRouter()
		s.SetPullDataHandler(dispatchPullDataFrame)
		s.Start(nil, nil, r.Dispatch)
		var grant AccessGrant
		if err := s.Call("session.request_access", AccessRequest{
			Mode:         "assist",
			ClientID:     "e2e-cid",
			AttemptSeq:   e2eSeq.Add(1),
			Capabilities: LocalCapabilities(),
		}, &grant, 5*time.Second, nil); err != nil || !grant.Approved {
			t.Fatalf("grant failed: %v %+v", err, grant)
		}
		s.SetPeerCapabilities(grant.Capabilities)
		return s, r
	}

	sess1, router1 := dialOne()
	ref := NewSessionRef(sess1, router1, func(_ context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		s2, r2 := dialOne()
		return s2, r2, nil
	})
	defer func() {
		if cur := ref.Session(); cur != nil {
			cur.CloseGracefully("done")
		}
	}()

	ai, err := StartAIServerWithRef(ctx, ref, audit)
	if err != nil {
		t.Fatal(err)
	}
	defer ai.Close()

	// 带 Origin 头必须被 403 拦截
	badReq, _ := http.NewRequest(http.MethodGet, "http://"+ai.Addr+"/v1/help", nil)
	badReq.Header.Set("Authorization", "Bearer "+ai.Token)
	badReq.Header.Set("Origin", "https://evil.example")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin header, got %v", badResp)
	}
	_ = badResp.Body.Close()

	// 单文件夹受限模式下调用 /v1/exec 必须被 403 硬性拦截
	execPayload, _ := json.Marshal(ExecRequest{Command: "echo should_be_blocked"})
	execReq, _ := http.NewRequest(http.MethodPost, "http://"+ai.Addr+"/v1/exec", bytes.NewReader(execPayload))
	execReq.Header.Set("Authorization", "Bearer "+ai.Token)
	execResp, err := http.DefaultClient.Do(execReq)
	if err != nil || execResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for /v1/exec in single-folder mode, got %v", execResp)
	}
	_ = execResp.Body.Close()

	// 模拟弱网中途强制断线 + 位图断点续传 + SessionRef 无缝热切换测试
	srcFile := filepath.Join(dirA, "weaknet_big.bin")
	fileBytes := make([]byte, 2*1024*1024+12345)
	_, _ = rand.Read(fileBytes)
	if err := os.WriteFile(srcFile, fileBytes, 0644); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(fileBytes)

	var injectedDrop atomic.Bool
	commit, err := SendFileResilient(
		ctx,
		ref.AcquireForTransfer,
		srcFile,
		"transferred_big.bin",
		func(p TransferProgress) {
			if p.DoneChunks >= 2 && !injectedDrop.Swap(true) {
				_ = sess1.conn.Close()
			}
		},
		nil,
	)
	if err != nil {
		t.Fatalf("resilient transfer failed after drop: %v", err)
	}
	if commit.VerifiedSHA != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("SHA256 mismatch: got %s want %x", commit.VerifiedSHA, wantSum)
	}

	// 验证重连后 AI 接口已自动无缝切换到新会话，无需重启仍可正常列目录！
	listReq, _ := http.NewRequest(http.MethodPost, "http://"+ai.Addr+"/v1/files/list", strings.NewReader(`{"path":"."}`))
	listReq.Header.Set("Authorization", "Bearer "+ai.Token)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil || listResp.StatusCode != http.StatusOK {
		t.Fatalf("AI list after session reconnect failed: err=%v resp=%v", err, listResp)
	}
	_ = listResp.Body.Close()

	// 显式构造半截 .part + .meta.json 测试进程重启级位图断点续传
	dst2 := filepath.Join(dirB, "explicit_resume.bin")
	fOpen, _ := os.Open(srcFile)
	tid2, fp2, _ := ComputeQuickFingerprint(fOpen, "weaknet_big.bin", int64(len(fileBytes)))
	_ = fOpen.Close()

	blkSz := 256 * 1024
	totChunks := uint32((len(fileBytes) + blkSz - 1) / blkSz)
	bm := make([]byte, (totChunks+7)/8)
	partPath := dst2 + ".assist.part"
	_ = os.WriteFile(partPath, fileBytes[:4*blkSz], 0600)
	for i := uint32(0); i < 4; i++ {
		setBit(bm, i)
	}
	metaRaw, _ := json.Marshal(persistedTransferMeta{
		TransferID:  hex.EncodeToString(tid2[:]),
		FileName:    "explicit_resume.bin",
		FileSize:    int64(len(fileBytes)),
		BlockSize:   blkSz,
		TotalChunks: totChunks,
		Fingerprint: fp2,
		Bitmap:      bm,
	})
	_ = os.WriteFile(dst2+".assist.meta.json", metaRaw, 0600)

	var sawResumed uint32
	commit2, err := SendFileResilient(
		ctx,
		ref.AcquireForTransfer,
		srcFile,
		"explicit_resume.bin",
		func(p TransferProgress) {
			if p.ResumedChunks > sawResumed {
				sawResumed = p.ResumedChunks
			}
		},
		nil,
	)
	if err != nil {
		t.Fatalf("explicit bitmap resume failed: %v", err)
	}
	if sawResumed != 4 {
		t.Fatalf("expected ResumedChunks=4, got %d", sawResumed)
	}
	if commit2.VerifiedSHA != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("resumed SHA256 mismatch")
	}

	downloaded, err := DownloadRemoteFile(ctx, ref.Session(), "explicit_resume.bin", filepath.Join(dirA, "pulled.bin"), nil)
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	pulledBytes, err := os.ReadFile(downloaded)
	if err != nil || !bytes.Equal(pulledBytes, fileBytes) {
		t.Fatalf("downloaded file content mismatch")
	}
}
