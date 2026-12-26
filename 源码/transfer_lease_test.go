package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func leaseFixture(t *testing.T) (fileLease, leaseStore, []byte) {
	t.Helper()
	work := t.TempDir()
	path := filepath.Join(work, "重启 续传.zip")
	data := bytes.Repeat([]byte("restart test data"), 55000)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	file, err := describeLeaseFile(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	job := fileLease{
		leaseGrant: leaseGrant{
			ID:      newRandomClientID(),
			Key:     k.Raw,
			Created: time.Now().UTC(),
		},
		File: file,
		Send: true,
		Path: path,
		Work: work,
	}
	s := leaseStore{work, filepath.Join(work, "private", "task.json"), filepath.Join(work, "login"), func(p, id, work string) error { return os.WriteFile(p, []byte(id), 0600) }}
	return job, s, data
}
func TestLeaseLifecycle(t *testing.T) {
	job, s, _ := leaseFixture(t)
	unlock, err := s.lock()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.save(job); err != nil {
		t.Fatal(err)
	}
	if release, e := s.lock(); e == nil {
		release()
		t.Fatal("duplicate lock")
	}
	if e := s.save(job); e == nil {
		t.Fatal("duplicate save")
	}
	unlock()
	got, err := s.read()
	if err != nil || !s.current(job.ID) || got.File != job.File || !got.expires().Equal(job.expires()) {
		t.Fatal(err)
	}
	if got.valid(job.Work, got.expires()) || !got.valid(job.Work, got.expires().Add(-time.Second)) {
		t.Fatal("deadline")
	}
	if err = s.cancel("other"); err == nil {
		t.Fatal("other job canceled")
	}
	if err = s.cancel(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(s.startup); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	s.install = func(p, id, work string) error { return errors.New("unavailable") }
	if err = s.save(job); err == nil || s.current(job.ID) {
		t.Fatal("failed installation not reverted")
	}
}
func TestLeaseExpiredLogin(t *testing.T) {
	job, s, data := leaseFixture(t)
	if err := os.MkdirAll(filepath.Dir(s.file), 0700); err != nil {
		t.Fatal(err)
	}
	job.Created = time.Now().Add(-4 * time.Hour)
	b, _ := json.Marshal(job)
	for path, content := range map[string][]byte{s.file: b, s.startup: nil, job.Path + ".assist.part": data} {
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.resume(t.Context(), RuntimePaths{WorkDir: job.Work}, nil, job.ID); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{s.file, s.startup} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("not removed", path)
		}
	}
	if got, err := os.ReadFile(job.Path + ".assist.part"); err != nil || !bytes.Equal(got, data) {
		t.Fatal("part removed")
	}
}
func leasePair(t *testing.T, ctx context.Context, job fileLease) (*MuxSession, *ChunkAckRouter, *EndpointController) {
	t.Helper()
	box, err := openDedicatedReceiveBox(job.Work, job.Path)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewEndpointController(ctx, nil, nil, nil)
	ctrl.PreApproveReceiveOnly(box)
	ctrl.receiver.leaseOnly = true
	ctrl.lease = &leaseReceiver{task: job, ctx: ctx, done: make(chan struct{})}
	a, b := makeConnectedSessionPair(t)
	router := NewChunkAckRouter()
	ctrl.BindSession(b, nil)
	a.Start(nil, nil, router.Dispatch)
	t.Cleanup(ctrl.Close)
	var g AccessGrant
	for _, id := range []string{"other", job.ID} {
		err = a.CallContext(ctx, "session.request_access", AccessRequest{Mode: "transfer", ClientID: id, AttemptSeq: 1}, &g, time.Second, nil)
		if err != nil || g.Approved != (id == job.ID) {
			t.Fatal("grant", err, g.Approved)
		}
	}
	a.SetPeerCapabilities(g.Capabilities)
	return a, router, ctrl
}
func TestLeaseReopenBitmapAndReceipt(t *testing.T) {
	job, _, data := leaseFixture(t)
	path := job.Path
	job.Send = false
	job.Path = t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	a, _, ctrl := leasePair(t, ctx, job)
	f := job.File
	const block = 256 << 10
	chunks, _ := expectedChunkTotal(f.Size, block)
	req := TransferInitReq{FileName: f.Name, FileSize: f.Size, TransferID: f.TID, Fingerprint: f.Fingerprint, CommitSHA: f.SHA, BlockSize: block, TotalChunks: chunks}
	var init TransferInitReply
	for _, method := range []string{"sys.info", "transfer.finished", "transfer.offer"} {
		if err := a.CallContext(ctx, method, job.ID, nil, time.Second, nil); err == nil {
			t.Fatal(method)
		}
	}
	bad := req
	bad.DestRelPath = "other"
	if err := a.CallContext(ctx, "transfer.init", bad, &init, time.Second, nil); err == nil {
		t.Fatal("other path")
	}
	bad = req
	bad.FileName = "other"
	if err := a.CallContext(ctx, "transfer.init", bad, &init, time.Second, nil); err == nil {
		t.Fatal("other file")
	}
	if err := a.CallContext(ctx, "transfer.init", req, &init, time.Second, nil); err != nil {
		t.Fatal(err)
	}
	chunk := data[:block]
	if ack := ctrl.receiver.HandleChunk(ChunkFrame{TransferID: f.TID, RawLen: block, SHA256: sha256.Sum256(chunk), Data: chunk}); !ack.OK {
		t.Fatal(ack.Error)
	}
	ctrl.Close()
	for i := 0; i < 2; i++ {
		a, router, c := leasePair(t, ctx, job)
		if err := a.CallContext(ctx, "transfer.init", req, &init, time.Second, nil); err != nil {
			t.Fatal(err)
		}
		if i == 0 && (init.DoneChunks != 1 || !hasBit(init.DoneBitmap, 0)) {
			t.Fatal("not resumed")
		}
		if i == 1 && init.Committed == nil {
			t.Fatal("lost receipt")
		}
		ref := NewSessionRef(a, router, nil)
		reply, err := sendFile(ctx, ref.AcquireForTransfer, path, "", "", f.SHA, nil, nil)
		if err != nil || reply.VerifiedSHA != f.SHA {
			t.Fatal("send", err)
		}
		if i == 1 {
			var ok bool
			if err := a.CallContext(ctx, "transfer.finished", job.ID, &ok, time.Second, nil); err != nil || !ok {
				t.Fatal("finish", err)
			}
		}
		c.Close()
	}
	out := filepath.Join(job.Path, f.Name)
	if got, err := os.ReadFile(out); err != nil || !bytes.Equal(got, data) {
		t.Fatal("bad contents", err)
	}
	for _, suffix := range []string{".assist.part", ".assist.meta.json", ".assist.bak"} {
		if _, e := os.Stat(out + suffix); !os.IsNotExist(e) {
			t.Fatal(suffix)
		}
	}
}

// 子进程写完第 16 块直接退出，故意不执行 CloseAll，模拟非正常退出。
func TestLeaseInterruptedProcess(t *testing.T) {
	const block = 16 << 10
	dir := os.Getenv("ASSIST_TEST_LEASE_CHILD_DIR")
	child := dir != ""
	if !child {
		dir = t.TempDir()
	}
	data := bytes.Repeat([]byte("fragment"), block/8)
	digest := sha256.Sum256(data)
	req := TransferInitReq{TransferID: [16]byte{3}, FileName: "中断.bin", FileSize: 20 * block, BlockSize: block, TotalChunks: 20, Fingerprint: "same"}
	if !child {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestLeaseInterruptedProcess$")
		cmd.Env = append(os.Environ(), "ASSIST_TEST_LEASE_CHILD_DIR="+dir)
		if b, e := cmd.CombinedOutput(); e == nil || cmd.ProcessState.ExitCode() != 17 {
			t.Fatalf("%v %s", e, b)
		}
	}
	box, err := OpenFSBox(false, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	r := NewTransferReceiver(box, nil, nil)
	r.leaseOnly = true
	defer r.CloseAll()
	reply, err := r.HandleInitWithSession(nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if child {
		for i := uint32(0); i < 16; i++ {
			ack := r.HandleChunk(ChunkFrame{TransferID: req.TransferID, Index: i, Offset: int64(i) * block, RawLen: block, SHA256: digest, Data: data})
			if !ack.OK {
				t.Fatal(ack.Error)
			}
		}
		os.Exit(17)
	}
	if reply.DoneChunks != 16 {
		t.Fatalf("restored %d chunks", reply.DoneChunks)
	}
	r.CloseAll()
	if err := os.Truncate(filepath.Join(dir, req.FileName+".assist.part"), 14*block+1); err != nil {
		t.Fatal(err)
	}
	second := NewTransferReceiver(box, nil, nil)
	defer second.CloseAll()
	reply, err = second.HandleInitWithSession(nil, req)
	if err != nil || reply.DoneChunks != 14 {
		t.Fatalf("truncated: %d chunks, %v", reply.DoneChunks, err)
	}
}

func TestLeaseCancellationAndChangedSource(t *testing.T) {
	for _, change := range []bool{false, true} {
		job, s, _ := leaseFixture(t)
		release, err := s.lock()
		if err != nil {
			t.Fatal(err)
		}
		if err = s.save(job); err != nil {
			t.Fatal(err)
		}
		if change {
			if err = os.WriteFile(job.Path, []byte("changed"), 0600); err != nil {
				t.Fatal(err)
			}
		} else if err = s.cancel(job.ID); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		err = s.run(ctx, RuntimePaths{WorkDir: job.Work}, nil, job, false)
		cancel()
		release()
		if err == nil || !change && !errors.Is(err, errLeaseCanceled) {
			t.Fatal("expected stop", err)
		}
		if _, err := os.Stat(s.file); !os.IsNotExist(err) {
			t.Fatal("task not cleared")
		}
		if _, err := os.Stat(s.startup); !os.IsNotExist(err) {
			t.Fatal("login not cleared")
		}
	}
}

func TestLeaseActivationAndDelivery(t *testing.T) {
	job, s, data := leaseFixture(t)
	source := job.Path
	job.Send = false
	job.Path = t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	a, b := makeConnectedSessionPair(t)
	defer a.ForceClose(nil)
	defer b.ForceClose(nil)
	stopped := make(chan struct{})
	setup := leaseSetup{pending: &job, peer: b, store: s, stop: func() { close(stopped) }}
	raw, _ := json.Marshal(job.ID)
	if _, err := setup.handle(ctx, a, "transfer.activate", raw); err == nil || s.current(job.ID) {
		t.Fatal("wrong pairing connection")
	}
	if _, err := setup.handle(ctx, b, "transfer.activate", raw); err != nil {
		t.Fatal(err)
	}
	task, unlock := setup.take()
	if task == nil || unlock == nil {
		t.Fatal("no task")
	}
	defer unlock()
	if !s.current(task.ID) {
		t.Fatal("authorization not persisted")
	}
	b.ForceClose(nil)
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	sess, router, ctrl := leasePair(t, ctx, job)
	if err := sendDedicated(ctx, nil, NewSessionRef(sess, router, nil), source, &job); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctrl.lease.done:
	case <-ctx.Done():
		t.Fatal("missing finish acknowledgement")
	}
	got, err := os.ReadFile(filepath.Join(job.Path, job.File.Name))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("delivery", err)
	}
	if err = s.clear(); err != nil {
		t.Fatal(err)
	}
}

func TestTransferMenuFlow(t *testing.T) {
	if dir := os.Getenv("ASSIST_TEST_MENU_WORK"); dir != "" {
		if err := RunRoleLargeTransfer(t.Context(), RuntimePaths{WorkDir: dir}, nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	job, _, _ := leaseFixture(t)
	config := t.TempDir()
	t.Setenv("APPDATA", config)
	t.Setenv("XDG_CONFIG_HOME", config)
	store, err := localLeaseStore(job.Work)
	if err != nil {
		t.Fatal(err)
	}
	run := func(input string) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTransferMenuFlow$")
		cmd.Env = append(os.Environ(), "ASSIST_TEST_MENU_WORK="+job.Work)
		cmd.Stdin = bytes.NewBufferString(input)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("%v: %s", e, out)
		}
		return out
	}
	for _, role := range []string{"1", "2"} {
		for _, mode := range []string{"1", "2"} {
			out := run(role + "\n" + mode + "\n0\n")
			label := "请输入或拖入"
			if role == "2" {
				label = "请输入文件接收保存目录"
			}
			index := bytes.Index(out, []byte("请选择传输模式"))
			if index < 0 || bytes.Index(out, []byte(label)) <= index || bytes.Contains(out, []byte("托管任务")) || bytes.Contains(out, []byte("管理三小时托管")) {
				t.Fatalf("%s", out)
			}
		}
	}
	if out := run("1\n0\n0\n"); bytes.Count(out, []byte("我要发送大文件")) != 2 {
		t.Fatalf("back: %s", out)
	}
	store.install = func(_, _, _ string) error { return nil }
	if err = store.save(job); err != nil {
		t.Fatal(err)
	}
	if out := run("0\n"); !bytes.Contains(out, []byte("继续上次传输")) || bytes.Contains(out, []byte("我要发送大文件")) || !store.current(job.ID) {
		t.Fatalf("manage: %s", out)
	}
	if out := run("3\n2\n1\n0\n"); !bytes.Contains(out, []byte("请输入文件接收保存目录")) || !store.current(job.ID) {
		t.Fatalf("new: %s", out)
	}
	if out := run("2\n"); store.current(job.ID) {
		t.Fatalf("cancel: %s", out)
	}
}

func TestTransferModeAgreement(t *testing.T) {
	for _, hosted := range []bool{false, true} {
		ctx := t.Context()
		box, err := OpenFSBox(false, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ctrl := NewEndpointController(ctx, nil, nil, nil)
		ctrl.PreApproveReceiveOnly(box)
		if hosted {
			ctrl.leaseSetup = &leaseSetup{}
		}
		a, b := makeConnectedSessionPair(t)
		ctrl.BindSession(b, nil)
		a.Start(nil, nil, nil)
		var g AccessGrant
		if err = a.CallContext(ctx, "session.request_access", AccessRequest{Mode: "transfer", ClientID: newRandomClientID(), AttemptSeq: 1}, &g, 2*time.Second, nil); err != nil || !g.Approved {
			t.Fatal(err)
		}
		a.SetPeerCapabilities(g.Capabilities)
		if a.PeerHasCap(leaseCap) != hosted || a.PeerHasCap(leaseRequiredCap) != hosted {
			t.Fatal("wrong mode", g.Capabilities)
		}
		if hosted {
			err = a.CallContext(ctx, "transfer.init", TransferInitReq{}, nil, 2*time.Second, nil)
			if err == nil || !bytes.Contains([]byte(err.Error()), []byte("选择相同")) {
				t.Fatal(err)
			}
		} else if err = a.CallContext(ctx, "transfer.offer", leaseFile{}, nil, 2*time.Second, nil); err == nil {
			t.Fatal("ordinary receiver accepted offer")
		}
		ctrl.Close()
	}
}

func TestLeaseProgress(t *testing.T) {
	j := activeReceiveJob{fileSize: 22, blockSize: 10, totalChunks: 3, bitmap: []byte{4}, doneChunks: 1}
	if n := j.receivedBytes(); n != 2 {
		t.Fatalf("tail=%d", n)
	}
	setBit(j.bitmap, 0)
	j.doneChunks++
	if n := j.receivedBytes(); n != 12 {
		t.Fatalf("partial=%d", n)
	}
	setBit(j.bitmap, 1)
	j.doneChunks++
	if n := j.receivedBytes(); n != 22 {
		t.Fatalf("total=%d", n)
	}
	data := bytes.Repeat([]byte{31}, 8<<20)
	var lines []string
	r := withHashProgress(bytes.NewReader(data), int64(len(data)), "校验", func(s string) { lines = append(lines, s) })
	r.(*hashProgressReader).at = time.Now().Add(-4 * time.Second)
	got, err := hashDownloadFile(t.Context(), nil, r)
	want, _ := hashDownloadFile(t.Context(), nil, bytes.NewReader(data))
	if err != nil || got != want || len(lines) < 3 || !bytes.Contains([]byte(lines[len(lines)-1]), []byte("100.00%")) {
		t.Fatal(lines, err)
	}
}

func TestDirLeaseValidationAndRelayURL(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "assist-local")
	recvDir := filepath.Join(base, "received")
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(recvDir, 0700); err != nil {
		t.Fatal(err)
	}
	k, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	sumA := sha256.Sum256([]byte("payload-a"))
	sumEmpty := sha256.Sum256(nil)
	validEntries := []leaseSyncEntry{
		{RelPath: "bin/app.exe", Size: 9, SHA: hex.EncodeToString(sumA[:]), Mode: 0755, Policy: SyncPolicyOverwriteBackup},
		{RelPath: "empty.txt", Size: 0, SHA: hex.EncodeToString(sumEmpty[:]), Mode: 0644, Policy: SyncPolicyCreateOnly},
	}

	now := time.Now().UTC()
	dirJob := fileLease{
		leaseGrant: leaseGrant{
			ID:      newRandomClientID(),
			Key:     k.Raw,
			Created: now,
		},
		Send:     false,
		Path:     recvDir,
		Work:     work,
		RelayURL: "https://relay.example.com",
		IsDir:    true,
		SyncID:   "sync-dirlease0001",
		WrapRoot: true,
		Files:    validEntries,
	}
	if !dirJob.valid(work, now) {
		t.Fatal("expected valid dir lease to pass validation")
	}

	badCases := []struct {
		name   string
		mutate func(*fileLease)
	}{
		{
			name:   "empty_files",
			mutate: func(l *fileLease) { l.Files = nil },
		},
		{
			name: "path_traversal",
			mutate: func(l *fileLease) {
				l.Files = []leaseSyncEntry{{RelPath: "../evil.txt", Size: 9, SHA: hex.EncodeToString(sumA[:]), Policy: SyncPolicyCreateOnly}}
			},
		},
		{
			name: "windows_backslash",
			mutate: func(l *fileLease) {
				l.Files = []leaseSyncEntry{{RelPath: `sub\a.txt`, Size: 9, SHA: hex.EncodeToString(sumA[:]), Policy: SyncPolicyCreateOnly}}
			},
		},
		{
			name: "negative_size",
			mutate: func(l *fileLease) {
				l.Files = []leaseSyncEntry{{RelPath: "a.txt", Size: -1, SHA: hex.EncodeToString(sumA[:]), Policy: SyncPolicyCreateOnly}}
			},
		},
		{
			name: "invalid_sha",
			mutate: func(l *fileLease) {
				l.Files = []leaseSyncEntry{{RelPath: "a.txt", Size: 9, SHA: "not-a-sha", Policy: SyncPolicyCreateOnly}}
			},
		},
		{
			name: "invalid_policy",
			mutate: func(l *fileLease) {
				l.Files = []leaseSyncEntry{{RelPath: "a.txt", Size: 9, SHA: hex.EncodeToString(sumA[:]), Policy: SyncPolicyOverwrite}}
			},
		},
		{
			name:   "relative_path",
			mutate: func(l *fileLease) { l.Path = "relative-dir" },
		},
		{
			name:   "expired",
			mutate: func(l *fileLease) { l.Created = now.Add(-4 * time.Hour) },
		},
	}
	for _, tc := range badCases {
		cp := dirJob
		cp.Files = append([]leaseSyncEntry(nil), dirJob.Files...)
		tc.mutate(&cp)
		if cp.valid(work, now) {
			t.Fatalf("case %s unexpectedly validated", tc.name)
		}
	}

	// 验证 RelayURL 持久化及 resume() 时在 cfg.RelayURL 为空时自动回填，非空时不覆盖
	cfgDir := t.TempDir()
	t.Setenv("APPDATA", cfgDir)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)

	var hitRelay1 atomic.Bool
	var gotPath1 atomic.Value
	var cancel1 context.CancelFunc
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath1.Store(r.URL.Path)
		hitRelay1.Store(true)
		if cancel1 != nil {
			cancel1()
		}
		http.Error(w, "test done", http.StatusServiceUnavailable)
	}))
	defer srv1.Close()

	var hitRelay2 atomic.Bool
	var cancel2 context.CancelFunc
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitRelay2.Store(true)
		if cancel2 != nil {
			cancel2()
		}
		http.Error(w, "test override done", http.StatusServiceUnavailable)
	}))
	defer srv2.Close()

	dirJob.RelayURL = srv1.URL
	store, err := localLeaseStore(work)
	if err != nil {
		t.Fatal(err)
	}
	store.install = func(_, _, _ string) error { return nil }
	unlock, err := store.lock()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.save(dirJob); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()

	gotLease, err := store.read()
	if err != nil || !gotLease.IsDir || gotLease.RelayURL != srv1.URL || gotLease.SyncID != dirJob.SyncID || !gotLease.WrapRoot || len(gotLease.Files) != 2 {
		t.Fatalf("persisted dir lease mismatch: %+v err=%v", gotLease, err)
	}

	ctx1, c1 := context.WithTimeout(t.Context(), 5*time.Second)
	defer c1()
	cancel1 = c1
	err = store.resume(ctx1, RuntimePaths{WorkDir: work}, nil, dirJob.ID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled after relay hit, got %v", err)
	}
	if !hitRelay1.Load() {
		t.Fatal("expected resume() to restore RelayURL from persisted lease")
	}
	p1, _ := gotPath1.Load().(string)
	if !strings.HasPrefix(p1, "/relay/") || !strings.HasSuffix(p1, "/b") {
		t.Fatalf("unexpected relay request path: %q", p1)
	}

	// 验证显式传入 cfg.RelayURL 时不会被旧 lease.RelayURL 覆盖
	hitRelay1.Store(false)
	ctx2, c2 := context.WithTimeout(t.Context(), 5*time.Second)
	defer c2()
	cancel2 = c2
	err = store.resume(ctx2, RuntimePaths{WorkDir: work, RelayURL: srv2.URL}, nil, dirJob.ID)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context canceled on explicit relay, got %v", err)
	}
	if !hitRelay2.Load() || hitRelay1.Load() {
		t.Fatalf("explicit cfg.RelayURL overridden or unused: hit2=%v hit1=%v", hitRelay2.Load(), hitRelay1.Load())
	}

	if err := store.cancel(dirJob.ID); err != nil {
		t.Fatal(err)
	}
}
