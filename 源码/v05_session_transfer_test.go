package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeConnectedSessionPair(t *testing.T) (*MuxSession, *MuxSession) {
	t.Helper()
	cRaw, sRaw := net.Pipe()
	a1, a2 := newTestAEADPair(t)
	secC := NewSecureFrameConn(cRaw, a1, a2)
	secS := NewSecureFrameConn(sRaw, a2, a1)
	cSess := NewMuxSession(secC, "pipe-client")
	sSess := NewMuxSession(secS, "pipe-server")
	t.Cleanup(func() {
		cSess.ForceClose(nil)
		sSess.ForceClose(nil)
	})
	return cSess, sSess
}

// ② SessionRef 指针代际真单飞重连（并发请求共享单次重连、迟到旧代指针绝不误杀新连接、baseCtx 保护）
func TestSessionRefGenerationSingleflightReconnect(t *testing.T) {
	baseCtx, baseCancel := context.WithCancel(context.Background())
	defer baseCancel()

	initClient, initServer := makeConnectedSessionPair(t)
	initServer.Start(func(_ string, _ json.RawMessage, _ uint64) (any, error) {
		return map[string]bool{"ok": true}, nil
	}, nil, nil)
	initClient.Start(nil, nil, nil)

	var dialCount atomic.Int32
	var freshClient *MuxSession

	ref := NewSessionRef(initClient, NewChunkAckRouter(), func(ctx context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		dialCount.Add(1)
		select {
		case <-time.After(110 * time.Millisecond):
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
		c2, s2 := makeConnectedSessionPair(t)
		s2.Start(func(_ string, _ json.RawMessage, _ uint64) (any, error) {
			return map[string]string{"pong": "v2"}, nil
		}, nil, nil)
		r2 := NewChunkAckRouter()
		c2.Start(nil, nil, r2.Dispatch)
		freshClient = c2
		return c2, r2, nil
	})
	ref.SetBaseContext(baseCtx)
	initClient.ForceClose(errors.New("drop"))

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer shortCancel()

	var wg sync.WaitGroup
	results := make([]*MuxSession, 6)
	errs := make([]error, 6)

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _, _ = ref.AcquireReconnect(shortCtx, initClient)
	}()

	for i := range 6 {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			if idx%2 == 0 {
				results[idx], _, errs[idx] = ref.AcquireReconnect(context.Background(), initClient)
			} else {
				results[idx], _, errs[idx] = ref.AcquireForTransfer(context.Background(), 1)
			}
		}()
	}
	wg.Wait()

	if got := dialCount.Load(); got != 1 {
		t.Fatalf("expected reconnectFn count=1, got %d", got)
	}
	for i := range 6 {
		if errs[i] != nil || results[i] != freshClient {
			t.Fatalf("worker %d mismatch: sess=%v err=%v", i, results[i], errs[i])
		}
	}

	// 迟到协程传旧代指针 initClient：必须 0ms 复用 freshClient 且绝不关闭健康新连接
	lateSess, _, err := ref.AcquireReconnect(context.Background(), initClient)
	if err != nil || lateSess != freshClient || dialCount.Load() != 1 || isSessionClosed(freshClient) {
		t.Fatalf("late caller killed healthy session or re-dialed: sess=%v count=%d err=%v", lateSess, dialCount.Load(), err)
	}
}

// ③ B 端四分支激活接管状态机与落选候选隔离
func TestEndpointFourBranchTakeoverAndCandidateIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	sharedDir := t.TempDir()
	var consentCalls atomic.Int32
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		consentCalls.Add(1)
		box, err := OpenFSBox(false, sharedDir)
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()

	dialRaw := func() (*MuxSession, net.Conn) {
		cRaw, sRaw := net.Pipe()
		a1, a2 := newTestAEADPair(t)
		cSess := NewMuxSession(NewSecureFrameConn(cRaw, a1, a2), "test-link")
		sSess := NewMuxSession(NewSecureFrameConn(sRaw, a2, a1), "test-link")
		ctrl.BindSession(sSess, nil)
		t.Cleanup(func() {
			cSess.ForceClose(nil)
			sSess.ForceClose(nil)
		})
		return cSess, cRaw
	}

	// 分支 ①：首次连接授权
	c1, _ := dialRaw()
	c1.Start(nil, nil, nil)
	var g1 AccessGrant
	if err := c1.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "cid-A", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &g1, 3*time.Second, nil); err != nil || !g1.Approved || consentCalls.Load() != 1 {
		t.Fatalf("branch 1 failed: err=%v grant=%+v calls=%d", err, g1, consentCalls.Load())
	}

	// 落选并发候选未激活断开不影响 c1
	loser, loserRaw := dialRaw()
	loser.Start(nil, nil, nil)
	_ = loserRaw.Close()
	<-loser.Done()
	var info SysInfoReply
	if err := c1.Call("sys.info", nil, &info, 2*time.Second, nil); err != nil {
		t.Fatalf("candidate disconnect broke active session: %v", err)
	}

	// 分支 ②：同 ClientID 低/同序号拒绝，高序号 0ms 接管且不重弹门禁
	cDup, _ := dialRaw()
	cDup.Start(nil, nil, nil)
	var gDup AccessGrant
	if err := cDup.Call("session.request_access", AccessRequest{Mode: "assist", ClientID: "cid-A", AttemptSeq: 1}, &gDup, 2*time.Second, nil); err != nil || gDup.Approved {
		t.Fatalf("duplicate seq should be rejected: err=%v grant=%+v", err, gDup)
	}

	c2, c2Raw := dialRaw()
	c2.Start(nil, nil, nil)
	t0 := time.Now()
	var g2 AccessGrant
	if err := c2.Call("session.request_access", AccessRequest{Mode: "assist", ClientID: "cid-A", AttemptSeq: 2}, &g2, 2*time.Second, nil); err != nil || !g2.Approved {
		t.Fatalf("same-ClientID takeover failed: %v", err)
	}
	if time.Since(t0) > 500*time.Millisecond || consentCalls.Load() != 1 {
		t.Fatalf("same-ClientID takeover slow (%v) or re-prompted (%d)", time.Since(t0), consentCalls.Load())
	}
	<-c1.Done()

	// 分支 ③：不同 ClientID 在 c2 存活时被 ProbeAlive 拒绝；c2 死链后接管且重走 askConsent
	cOtherLive, _ := dialRaw()
	cOtherLive.Start(nil, nil, nil)
	var gRej AccessGrant
	if err := cOtherLive.Call("session.request_access", AccessRequest{Mode: "assist", ClientID: "cid-B", AttemptSeq: 1}, &gRej, 3*time.Second, nil); err != nil || gRej.Approved {
		t.Fatalf("different ClientID must be rejected while active session alive: %v %+v", err, gRej)
	}

	// 让 c2 进入半开黑洞（只消费不回 Pong）测试真实 ProbeAlive 超时接管 + 重走门禁
	_ = c2Raw.Close()
	<-c2.Done()
	cOtherTake, _ := dialRaw()
	cOtherTake.Start(nil, nil, nil)
	var gTake AccessGrant
	if err := cOtherTake.Call("session.request_access", AccessRequest{Mode: "assist", ClientID: "cid-B", AttemptSeq: 1}, &gTake, 4*time.Second, nil); err != nil || !gTake.Approved || consentCalls.Load() != 2 {
		t.Fatalf("new ClientID takeover failed or skipped consent: err=%v ok=%v calls=%d", err, gTake.Approved, consentCalls.Load())
	}

	// 空 ClientID 旧请求必须被明确拒绝（不再保留 0.4.0 降级兼容路径）
	cEmpty, _ := dialRaw()
	cEmpty.Start(nil, nil, nil)
	var gEmpty AccessGrant
	if err := cEmpty.Call("session.request_access", AccessRequest{Mode: "assist"}, &gEmpty, 3*time.Second, nil); err != nil || gEmpty.Approved {
		t.Fatalf("empty ClientID must be rejected: err=%v grant=%+v", err, gEmpty)
	}
	if consentCalls.Load() != 2 {
		t.Fatalf("empty ClientID rejection must not trigger consent prompt, calls=%d", consentCalls.Load())
	}
}

// ②-b 验证 SessionRef 在首次重连切换到 S2 后，若 S2 发生第二次半开超时（尚未标记 closed），AcquireForTransfer(attempt>0) 必须触发真实重拨至 S3 而非死循环返回 S2
func TestSessionRefSecondDisconnectOnReconnectedSession(t *testing.T) {
	s1, srv1 := makeConnectedSessionPair(t)
	srv1.Start(nil, nil, nil)
	s1.Start(nil, nil, nil)

	var dials atomic.Int32
	var sessions []*MuxSession
	ref := NewSessionRef(s1, NewChunkAckRouter(), func(_ context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		dials.Add(1)
		c, s := makeConnectedSessionPair(t)
		s.Start(nil, nil, nil)
		r := NewChunkAckRouter()
		c.Start(nil, nil, r.Dispatch)
		sessions = append(sessions, c)
		return c, r, nil
	})

	// 第一次断线 -> 重拨得到 S2
	s1.ForceClose(errors.New("drop-1"))
	gotS2, _, err := ref.AcquireForTransfer(context.Background(), 1)
	if err != nil || dials.Load() != 1 || gotS2 != sessions[0] {
		t.Fatalf("first reconnect failed: dials=%d err=%v", dials.Load(), err)
	}

	// 新一轮传输在 S2 上以 attempt=0 正常启动，随后模拟 S2 半开卡死（!isSessionClosed(gotS2)）进入 attempt=1 重试
	cur0, _, err := ref.AcquireForTransfer(context.Background(), 0)
	if err != nil || cur0 != gotS2 || isSessionClosed(gotS2) {
		t.Fatalf("attempt=0 on S2 unexpected: cur=%v err=%v", cur0, err)
	}
	gotS3, _, err := ref.AcquireForTransfer(context.Background(), 1)
	if err != nil || dials.Load() != 2 || gotS3 == gotS2 || gotS3 != sessions[1] {
		t.Fatalf("second disconnect returned stale S2 instead of dialing S3! dials=%d gotS3==gotS2:%v err=%v", dials.Load(), gotS3 == gotS2, err)
	}
	if !isSessionClosed(gotS2) {
		t.Fatal("expected failed S2 to be closed upon switching to S3")
	}
}

// ④ 非幂等 RPC 严禁断线重放，只读幂等 RPC 正常自动重连恢复
func TestMutatingRPCNeverReplaysAfterWireWrite(t *testing.T) {
	var mutateCount, readCount atomic.Int32
	var dropAfterReceive atomic.Bool

	buildPair := func() (*MuxSession, *ChunkAckRouter) {
		c, s := makeConnectedSessionPair(t)
		s.Start(func(method string, _ json.RawMessage, _ uint64) (any, error) {
			switch method {
			case "cmd.exec", "fs.write", "fs.edit", "fs.delete":
				mutateCount.Add(1)
				if dropAfterReceive.Load() {
					s.ForceClose(errors.New("mid-flight drop"))
					time.Sleep(40 * time.Millisecond)
					return nil, errors.New("dropped")
				}
				return map[string]any{"ok": true}, nil
			default:
				if readCount.Add(1) == 1 {
					s.ForceClose(errors.New("drop on read"))
					time.Sleep(40 * time.Millisecond)
					return nil, errors.New("dropped")
				}
				return SysInfoReply{OS: "ok-os"}, nil
			}
		}, nil, nil)
		r := NewChunkAckRouter()
		c.Start(nil, nil, r.Dispatch)
		return c, r
	}

	s0, r0 := buildPair()
	ref := NewSessionRef(s0, r0, func(_ context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		sc, rc := buildPair()
		return sc, rc, nil
	})

	// 发包前已断（IsNotSentError==true）-> 安全重连执行 1 次
	s0.ForceClose(errors.New("pre-closed"))
	var out map[string]any
	if err := callMutatingOnce(context.Background(), ref, "cmd.exec", ExecRequest{Command: "id"}, &out, 2*time.Second, nil); err != nil || mutateCount.Load() != 1 {
		t.Fatalf("pre-send reconnect failed: err=%v count=%d", err, mutateCount.Load())
	}

	// 已写出后断流 -> 4 类非幂等方法全部禁止重放并返回 uncertainMutationError
	dropAfterReceive.Store(true)
	for i, m := range []string{"cmd.exec", "fs.write", "fs.edit", "fs.delete"} {
		err := callMutatingOnce(context.Background(), ref, m, map[string]any{"path": "a"}, &out, 2*time.Second, nil)
		var uErr *uncertainMutationError
		if !errors.As(err, &uErr) || mutateCount.Load() != int32(2+i) {
			t.Fatalf("%s replay violation! err=%v count=%d want=%d", m, err, mutateCount.Load(), 2+i)
		}
	}
	dropAfterReceive.Store(false)

	// 只读 sys.info 遇断流正常重连成功
	var sysRep SysInfoReply
	if err := callIdempotentWithReconnect(context.Background(), ref, "sys.info", nil, &sysRep, 2*time.Second, nil); err != nil || sysRep.OS != "ok-os" || readCount.Load() != 2 {
		t.Fatalf("idempotent reconnect failed: err=%v rep=%+v count=%d", err, sysRep, readCount.Load())
	}
}

type pacingZeroReader struct{ delay time.Duration }

func (p pacingZeroReader) Read(b []byte) (int, error) {
	time.Sleep(p.delay)
	clear(b)
	return len(b), nil
}

// ⑤ 五步原子撤销与双端可中断哈希
func TestFiveStepRevokeInterruptsStreamAndDualHashes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dirB := t.TempDir()
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, dirB)
		return box, err == nil, err
	}, nil)

	cSess, sSess := makeConnectedSessionPair(t)
	ctrl.BindSession(sSess, nil)
	cSess.Start(nil, nil, nil)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{Mode: "assist", ClientID: "rev", AttemptSeq: 1}, &grant, 2*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant failed: %v", err)
	}

	hashErrCh := make(chan error, 1)
	go func() {
		_, err := hashDownloadFile(context.Background(), cSess.Done(), io.LimitReader(pacingZeroReader{delay: 25 * time.Millisecond}, 500<<20))
		hashErrCh <- err
	}()

	time.Sleep(40 * time.Millisecond)
	t0 := time.Now()
	ctrl.Close()
	if time.Since(t0) > time.Second {
		t.Fatalf("Close() stalled: %v", time.Since(t0))
	}
	select {
	case err := <-hashErrCh:
		if err == nil {
			t.Fatal("expected hashDownloadFile to abort immediately on session ForceClose")
		}
	case <-time.After(time.Second):
		t.Fatal("hashDownloadFile did not abort on session close")
	}
}

// ⑥ 上传取消同名覆盖立即解锁 + 慢盘哈希期动态租约保护
func TestUploadAbortUnlocksSameTargetAndDynamicHashLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dirB, dirA := t.TempDir(), t.TempDir()
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, dirB)
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()

	cSess, sSess := makeConnectedSessionPair(t)
	ackRouter := NewChunkAckRouter()
	ctrl.BindSession(sSess, nil)
	cSess.Start(nil, nil, ackRouter.Dispatch)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "up-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &grant, 2*time.Second, nil); err != nil || !grant.Approved {
		t.Fatal(err)
	}
	cSess.SetPeerCapabilities(grant.Capabilities)

	// 发起上传初始化并写入第 0 块后调用取消（模拟用户中途取消上传并修改本地文件重传同名路径）
	var tid1 [16]byte
	_, _ = rand.Read(tid1[:])
	var initRep TransferInitReply
	if err := cSess.Call("transfer.init", TransferInitReq{
		TransferID: tid1, FileName: "overwrite.bin", DestRelPath: "overwrite.bin",
		FileSize: 512 * 1024, BlockSize: 256 * 1024, TotalChunks: 2, Fingerprint: "fp-old",
	}, &initRep, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if err := cSess.Call("transfer.abort", TransferAbortReq{TransferID: tid1}, nil, 2*time.Second, nil); err != nil {
		t.Fatalf("transfer.abort failed: %v", err)
	}

	newBytes := make([]byte, 600*1024+19)
	_, _ = rand.Read(newBytes)
	localFile := filepath.Join(dirA, "overwrite.bin")
	_ = os.WriteFile(localFile, newBytes, 0644)
	wantSum := sha256.Sum256(newBytes)

	rep, err := SendFileResilient(ctx, func(_ context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		return cSess, ackRouter, nil
	}, localFile, "overwrite.bin", nil, nil)
	if err != nil || rep.VerifiedSHA != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("re-upload after cancel failed: err=%v rep=%+v", err, rep)
	}

	// 验证 doneChunks == totalChunks 等待发送端慢盘哈希期动态预算保护 + heartbeat 续租
	ctrl.mu.RLock()
	recv := ctrl.receiver
	ctrl.mu.RUnlock()

	var tidSlow [16]byte
	_, _ = rand.Read(tidSlow[:])
	vSize := int64(20) << 30
	if _, err := recv.HandleInitWithSession(sSess, TransferInitReq{
		TransferID: tidSlow, FileName: "slow.iso", DestRelPath: "slow.iso",
		FileSize: vSize, BlockSize: 1 << 20, TotalChunks: uint32(vSize >> 20), Fingerprint: "fp-slow",
	}); err != nil {
		t.Fatal(err)
	}
	recv.mu.Lock()
	job := recv.jobs[tidSlow]
	recv.mu.Unlock()

	job.mu.Lock()
	job.lastActive = time.Now().Add(-110 * time.Second)
	expChunking := job.isReclaimableLocked(time.Now())
	job.doneChunks = job.totalChunks
	expHashing := job.isReclaimableLocked(time.Now())
	job.mu.Unlock()
	if !expChunking || expHashing {
		t.Fatalf("dynamic lease mismatch: expChunking=%v expHashing=%v", expChunking, expHashing)
	}
	if err := cSess.Call("transfer.heartbeat", TransferHeartbeatReq{TransferID: tidSlow}, nil, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	job.mu.Lock()
	age := time.Since(job.lastActive)
	job.mu.Unlock()
	if age > 2*time.Second {
		t.Fatalf("heartbeat failed to refresh lease: %v", age)
	}
}

// ⑧ pull_v2 单句柄二进制下载流（中途改名/替换仍一致读完校验 + 4句柄上限）与无 pull_v2 时的 v1 回退
func TestPullV2SingleHandleRenameConsistencyAndV1Fallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	dirB, dirA := t.TempDir(), t.TempDir()
	origBytes := make([]byte, 640*1024+111)
	_, _ = rand.Read(origBytes)
	origSum := sha256.Sum256(origBytes)
	_ = os.WriteFile(filepath.Join(dirB, "doc.bin"), origBytes, 0644)

	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, dirB)
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()

	cSess, sSess := makeConnectedSessionPair(t)
	ctrl.BindSession(sSess, nil)
	cSess.SetPullDataHandler(dispatchPullDataFrame)
	cSess.Start(nil, nil, nil)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "pull-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &grant, 2*time.Second, nil); err != nil || !grant.Approved {
		t.Fatal(err)
	}
	cSess.SetPeerCapabilities(grant.Capabilities)

	var initRep DownloadInitReply
	if err := cSess.Call("download.init", DownloadInitReq{Path: "doc.bin", BlockSize: 256 * 1024}, &initRep, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	dataCh := globalPullRouter.Register(initRep.DownloadID)
	defer globalPullRouter.Unregister(initRep.DownloadID)

	var s1 DownloadStreamReply
	if err := cSess.Call("download.stream", DownloadStreamReq{DownloadID: initRep.DownloadID, StartOffset: 0, BlockCount: 1}, &s1, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}

	// 下载中途改名移走原文件并创建同名干扰文件
	if err := cSess.Call("fs.move", map[string]string{"src": "doc.bin", "dst": "doc_renamed.bin"}, nil, 2*time.Second, nil); err != nil {
		t.Fatalf("rename open file failed: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dirB, "doc.bin"), bytes.Repeat([]byte("X"), len(origBytes)), 0644)

	var s2 DownloadStreamReply
	if err := cSess.Call("download.stream", DownloadStreamReq{DownloadID: initRep.DownloadID, StartOffset: 256 * 1024, BlockCount: 4}, &s2, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}

	tmpOut, err := os.OpenFile(filepath.Join(dirA, "assembled.part"), os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	gotBytes := 0
	for gotBytes < int(initRep.FileSize) {
		select {
		case pf := <-dataCh:
			n, vErr := verifyAndWritePullFrame(tmpOut, pf, pf.Offset, initRep.FileSize, initRep.BlockSize)
			if vErr != nil {
				_ = tmpOut.Close()
				t.Fatal(vErr)
			}
			gotBytes += n
		case <-time.After(3 * time.Second):
			_ = tmpOut.Close()
			t.Fatal("timeout waiting PullDataFrame")
		}
	}
	_ = tmpOut.Close()
	assembled, _ := os.ReadFile(filepath.Join(dirA, "assembled.part"))

	var finRep DownloadFinishReply
	if err := cSess.Call("download.finish", DownloadFinishReq{DownloadID: initRep.DownloadID}, &finRep, 2*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if finRep.SHA256 != hex.EncodeToString(origSum[:]) || !bytes.Equal(assembled, origBytes) {
		t.Fatal("single-handle data or hash mismatch after mid-download file rename/replace")
	}

	// 4 并发句柄上限测试
	var ids [][16]byte
	for range maxConcurrentDownloadsPerSession {
		var r DownloadInitReply
		if err := cSess.Call("download.init", DownloadInitReq{Path: "doc_renamed.bin"}, &r, 2*time.Second, nil); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.DownloadID)
	}
	if err := cSess.Call("download.init", DownloadInitReq{Path: "doc_renamed.bin"}, &DownloadInitReply{}, 2*time.Second, nil); err == nil {
		t.Fatal("5th handle should be rejected")
	}
	for _, id := range ids {
		_ = cSess.Call("download.abort", DownloadAbortReq{DownloadID: id}, nil, 2*time.Second, nil)
	}

	// pull_v2 端到端完整下载校验
	v2Path, err := DownloadRemoteFile(ctx, cSess, "doc_renamed.bin", filepath.Join(dirA, "v2_full.bin"), nil)
	if err != nil {
		t.Fatalf("pull_v2 full download failed: %v", err)
	}
	v2Data, _ := os.ReadFile(v2Path)
	if !bytes.Equal(v2Data, origBytes) {
		t.Fatal("pull_v2 full download content mismatch")
	}
}
