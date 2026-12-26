package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func writeTestSyncFile(t *testing.T, root, rel string, content []byte) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, content, 0600); err != nil {
		t.Fatal(err)
	}
	return full
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type testSyncHarness struct {
	t         *testing.T
	ctx       context.Context
	baseDir   string
	workDir   string
	recvDir   string
	box       *FSBox
	ctrl      *EndpointController
	ref       *SessionRef
	clientID  string
	seq       atomic.Uint64
	mu        sync.Mutex
	curClient *MuxSession
	curServer *MuxSession
	dialCount atomic.Int32
}

func newTestSyncHarness(t *testing.T, confirmFn SyncConfirmFunc) *testSyncHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)

	base := t.TempDir()
	workDir := filepath.Join(base, "assist-local")
	recvDir := filepath.Join(base, "received")
	if err := os.MkdirAll(workDir, 0700); err != nil {
		t.Fatal(err)
	}
	box, err := openDedicatedReceiveBox(workDir, recvDir)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := NewEndpointController(ctx, nil, nil, nil)
	ctrl.PreApproveReceiveOnly(box)
	if confirmFn != nil {
		ctrl.SetSyncConfirmHandler(confirmFn)
	}
	t.Cleanup(ctrl.Close)

	h := &testSyncHarness{
		t:        t,
		ctx:      ctx,
		baseDir:  base,
		workDir:  workDir,
		recvDir:  recvDir,
		box:      box,
		ctrl:     ctrl,
		clientID: newRandomClientID(),
	}

	connect := func(cCtx context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		h.dialCount.Add(1)
		a, b := makeConnectedSessionPair(t)
		router := NewChunkAckRouter()
		ctrl.BindSession(b, nil)
		a.Start(nil, nil, router.Dispatch)
		var g AccessGrant
		err := a.CallContext(cCtx, "session.request_access", AccessRequest{
			Mode:         "transfer",
			ClientID:     h.clientID,
			AttemptSeq:   h.seq.Add(1),
			Capabilities: LocalCapabilities(),
		}, &g, 3*time.Second, nil)
		if err != nil {
			a.ForceClose(err)
			return nil, nil, err
		}
		if !g.Approved {
			a.ForceClose(nil)
			return nil, nil, errors.New(g.Reason)
		}
		a.SetPeerCapabilities(g.Capabilities)
		h.mu.Lock()
		h.curClient = a
		h.curServer = b
		h.mu.Unlock()
		return a, router, nil
	}

	a, router, err := connect(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	ref := NewSessionRef(a, router, connect)
	ref.SetBaseContext(ctx)
	h.ref = ref
	return h
}

func (h *testSyncHarness) dropCurrentSession() {
	h.mu.Lock()
	a := h.curClient
	b := h.curServer
	h.mu.Unlock()
	if a != nil {
		a.ForceClose(errors.New("simulated network drop"))
	}
	if b != nil {
		b.ForceClose(errors.New("simulated network drop"))
	}
}

func TestSyncSimilarFileNames(t *testing.T) {
	siblings := []syncCandidateFile{
		{Name: "app.conf", Size: 100},
		{Name: "app-v1.1.exe", Size: 2048},
		{Name: "pkg_20261215.zip", Size: 4096},
		{Name: "tool.exe", Size: 512},
		{Name: "config.yml", Size: 64},
		{Name: "applicaton.exe", Size: 300},
		{Name: "b.go", Size: 10},
		{Name: "api.txt", Size: 12},
		{Name: "sun.sh", Size: 15},
		{Name: "completely_unrelated_module.bin", Size: 999},
		{Name: "config.yaml.assist.bak", Size: 64},
		{Name: "tool.exe.assist.part", Size: 512},
	}

	cases := []struct {
		target     string
		wantName   string
		wantReason string
	}{
		{target: "App.conf", wantName: "app.conf", wantReason: "case_variant"},
		{target: "app-v1.2.exe", wantName: "app-v1.1.exe", wantReason: "version_variant"},
		{target: "pkg_20261216.zip", wantName: "pkg_20261215.zip", wantReason: "version_variant"},
		{target: "tool (1).exe", wantName: "tool.exe", wantReason: "version_variant"},
		{target: "config.yaml", wantName: "config.yml", wantReason: "same_stem_ext"},
		{target: "application.exe", wantName: "applicaton.exe", wantReason: "fuzzy_name"},
	}

	for _, tc := range cases {
		matches := findSimilarSyncMatches(tc.target, siblings)
		if len(matches) == 0 {
			t.Fatalf("%s: expected similar match %q (%s), got none", tc.target, tc.wantName, tc.wantReason)
		}
		if matches[0].Name != tc.wantName || matches[0].Reason != tc.wantReason {
			t.Fatalf("%s: top match = %+v, want %s (%s)", tc.target, matches[0], tc.wantName, tc.wantReason)
		}
		for _, m := range matches {
			if isReservedAssistTempName(m.Name) {
				t.Fatalf("%s: reserved temp file %q leaked into similar matches", tc.target, m.Name)
			}
		}
	}

	// 副本尾缀 (_copy / _old / _bak) 与带短横日期变体
	copySibs := []syncCandidateFile{
		{Name: "readme.txt", Size: 20},
		{Name: "backup-2026-12-15.sql", Size: 40},
		{Name: "start.bat", Size: 50},
	}
	for _, tc := range []struct {
		target, want, reason string
	}{
		{"readme_copy.txt", "readme.txt", "version_variant"},
		{"readme_old.txt", "readme.txt", "version_variant"},
		{"readme_bak.txt", "readme.txt", "version_variant"},
		{"backup-2026-12-16.sql", "backup-2026-12-15.sql", "version_variant"},
		{"start.sh", "start.bat", "same_stem_ext"},
	} {
		ms := findSimilarSyncMatches(tc.target, copySibs)
		if len(ms) == 0 || ms[0].Name != tc.want || ms[0].Reason != tc.reason {
			t.Fatalf("%s: got %+v, want %s (%s)", tc.target, ms, tc.want, tc.reason)
		}
	}

	// 短文件名不误报，无关长名不误报
	for _, shortTarget := range []string{"a.go", "apx.txt", "run.sh", "brand_new_independent.dat"} {
		if ms := findSimilarSyncMatches(shortTarget, siblings); len(ms) != 0 {
			t.Fatalf("short/unrelated %q unexpectedly matched %+v", shortTarget, ms)
		}
	}

	// 最多返回 3 条且按优先级排序
	many := []syncCandidateFile{
		{Name: "service.yml", Size: 1},
		{Name: "service-v1.0.yaml", Size: 1},
		{Name: "Service.yaml", Size: 1},
		{Name: "service_bak.yaml", Size: 1},
		{Name: "servcie.yaml", Size: 1},
	}
	capped := findSimilarSyncMatches("service.yaml", many)
	if len(capped) != 3 {
		t.Fatalf("expected cap of 3 matches, got %d (%+v)", len(capped), capped)
	}
	if capped[0].Reason != "case_variant" || capped[1].Reason != "version_variant" {
		t.Fatalf("unexpected ranking order: %+v", capped)
	}
}

func TestSyncEndToEndNewSkipOverwriteAndRollback(t *testing.T) {
	// 1. 全新全放（零重名免确认直接放行，覆盖小文件批传 + 大文件分块）
	h1 := newTestSyncHarness(t, nil) // nil confirmFn 验证 0 覆盖时不弹窗直接批准
	src1 := filepath.Join(t.TempDir(), "pkg1")
	smallA := []byte("hello sync small A\n")
	smallB := []byte(`{"port":8080}`)
	bigPayload := bytes.Repeat([]byte("BIG-NEW-FILE-"), 48*1024) // > 256 KiB
	writeTestSyncFile(t, src1, "notes/hello.txt", smallA)
	writeTestSyncFile(t, src1, "conf/app.json", smallB)
	bigPath := writeTestSyncFile(t, src1, "bin/engine.bin", bigPayload)

	scan1, err := scanSyncSource(h1.ctx, src1, false)
	if err != nil {
		t.Fatal(err)
	}
	pre1, err := runSyncPreflight(h1.ctx, h1.ref, scan1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pre1.NewItems) != 3 || len(pre1.DiffItems) != 0 || len(pre1.SkippedItems) != 0 {
		t.Fatalf("unexpected preflight 1: new=%d diff=%d skip=%d", len(pre1.NewItems), len(pre1.DiffItems), len(pre1.SkippedItems))
	}
	for _, it := range pre1.NewItems {
		it.Policy = SyncPolicyCreateOnly
	}
	syncID1, appReq1 := buildSyncIDAndApproveReq(pre1)
	if len(appReq1.OverwriteFiles) != 0 {
		t.Fatalf("expected 0 overwrites, got %d", len(appReq1.OverwriteFiles))
	}
	var appRep1 SyncApproveReply
	if err := callSyncRPCWithReconnect(h1.ctx, h1.ref, "transfer.sync_approve", appReq1, &appRep1, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if !appRep1.Approved {
		t.Fatalf("expected auto approval on zero overwrites: %+v", appRep1)
	}
	task1 := &persistedSyncTask{
		SyncID:   syncID1,
		Approved: true,
		Items: []persistedSyncItem{
			{RelPath: "notes/hello.txt", LocalPath: filepath.Join(src1, "notes", "hello.txt"), Size: int64(len(smallA)), Policy: SyncPolicyCreateOnly},
			{RelPath: "conf/app.json", LocalPath: filepath.Join(src1, "conf", "app.json"), Size: int64(len(smallB)), Policy: SyncPolicyCreateOnly},
			{RelPath: "bin/engine.bin", LocalPath: bigPath, Size: int64(len(bigPayload)), Policy: SyncPolicyCreateOnly},
		},
	}
	stats1, err := executeSyncTaskItems(h1.ctx, nil, h1.ref, task1, "", 0, time.Time{}, false, nil)
	if err != nil || stats1.AddedCount != 3 || stats1.FailedCount != 0 {
		t.Fatalf("exec1 failed: %+v err=%v", stats1, err)
	}
	var fin1 SyncFinishReply
	if err := callSyncRPCWithReconnect(h1.ctx, h1.ref, "transfer.sync_finish", SyncFinishReq{SyncID: syncID1, AddedCount: 3, TotalBytes: stats1.TransferredBytes}, &fin1, 10*time.Second, nil); err != nil || !fin1.OK {
		t.Fatalf("finish1 failed: %+v err=%v", fin1, err)
	}
	for rel, want := range map[string][]byte{"notes/hello.txt": smallA, "conf/app.json": smallB, "bin/engine.bin": bigPayload} {
		got, err := os.ReadFile(filepath.Join(h1.recvDir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("saved %s mismatch: err=%v len=%d", rel, err, len(got))
		}
	}

	// 2. 同名同内容（即使 mtime 改变）自动跳过不传字节
	oldTime := time.Now().Add(-2 * time.Hour)
	for _, rel := range []string{"notes/hello.txt", "conf/app.json", "bin/engine.bin"} {
		_ = os.Chtimes(filepath.Join(src1, filepath.FromSlash(rel)), oldTime, oldTime)
	}
	scanSame, err := scanSyncSource(h1.ctx, src1, false)
	if err != nil {
		t.Fatal(err)
	}
	preSame, err := runSyncPreflight(h1.ctx, h1.ref, scanSame, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(preSame.SkippedItems) != 3 || len(preSame.NewItems) != 0 || len(preSame.DiffItems) != 0 || preSame.SavedBytes != scanSame.TotalBytes {
		t.Fatalf("expected all 3 identical skipped despite mtime diff: new=%d diff=%d skip=%d saved=%d total=%d",
			len(preSame.NewItems), len(preSame.DiffItems), len(preSame.SkippedItems), preSame.SavedBytes, scanSame.TotalBytes)
	}

	// 3. 重名差异 overwrite_backup -> 统一回滚仓留底 -> restoreRollbackSessionWithForce 100% 还原
	var confirmCalls atomic.Int32
	h2 := newTestSyncHarness(t, func(_ context.Context, _ *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
		confirmCalls.Add(1)
		return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
	})
	oldConf := []byte(`{"env":"prod","ver":1}`)
	oldBig := bytes.Repeat([]byte("OLD-ENGINE-DATA-"), 40*1024)
	sameData := []byte("keep identical file")
	writeTestSyncFile(t, h2.recvDir, "conf/app.json", oldConf)
	writeTestSyncFile(t, h2.recvDir, "bin/engine.bin", oldBig)
	writeTestSyncFile(t, h2.recvDir, "keep/same.txt", sameData)

	src2 := filepath.Join(t.TempDir(), "pkg2")
	newConf := []byte(`{"env":"prod","ver":2,"feature":true}`)
	newBig := bytes.Repeat([]byte("NEW-ENGINE-DATA!"), 40*1024) // 同大小不同内容，测 5 点采样淘汰
	addedSmall := []byte("brand new small file")
	addedBig := bytes.Repeat([]byte("ADDED-LARGE-"), 30*1024)
	writeTestSyncFile(t, src2, "conf/app.json", newConf)
	writeTestSyncFile(t, src2, "bin/engine.bin", newBig)
	writeTestSyncFile(t, src2, "keep/same.txt", sameData)
	writeTestSyncFile(t, src2, "added/extra.txt", addedSmall)
	writeTestSyncFile(t, src2, "added/extra_big.bin", addedBig)

	scan2, err := scanSyncSource(h2.ctx, src2, false)
	if err != nil {
		t.Fatal(err)
	}
	pre2, err := runSyncPreflight(h2.ctx, h2.ref, scan2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pre2.SkippedItems) != 1 || len(pre2.NewItems) != 2 || len(pre2.DiffItems) != 2 {
		t.Fatalf("unexpected preflight 2: new=%d diff=%d skip=%d", len(pre2.NewItems), len(pre2.DiffItems), len(pre2.SkippedItems))
	}
	for _, it := range pre2.NewItems {
		it.Policy = SyncPolicyCreateOnly
	}
	for _, it := range pre2.DiffItems {
		it.Policy = SyncPolicyOverwriteBackup
	}

	syncID2, appReq2 := buildSyncIDAndApproveReq(pre2)
	var appRep2 SyncApproveReply
	if err := callSyncRPCWithReconnect(h2.ctx, h2.ref, "transfer.sync_approve", appReq2, &appRep2, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if !appRep2.Approved || appRep2.RollbackID == "" || confirmCalls.Load() != 1 {
		t.Fatalf("approve2 failed: %+v calls=%d", appRep2, confirmCalls.Load())
	}

	task2 := &persistedSyncTask{
		SyncID:   syncID2,
		Approved: true,
		Items:    make([]persistedSyncItem, 0, len(pre2.Items)),
	}
	for _, it := range pre2.Items {
		if it.Plan.Status == SyncStatusIdentical {
			continue
		}
		task2.Items = append(task2.Items, persistedSyncItem{
			RelPath:   it.Source.RelPath,
			LocalPath: it.Source.LocalPath,
			Size:      it.Source.Size,
			ModTime:   it.Source.ModTime,
			Mode:      it.Source.Mode,
			SHA:       it.Source.LocalSHA,
			Policy:    it.Policy,
		})
	}
	stats2, err := executeSyncTaskItems(h2.ctx, nil, h2.ref, task2, "", len(pre2.SkippedItems), time.Time{}, false, nil)
	if err != nil || stats2.AddedCount != 2 || stats2.UpdatedCount != 2 || stats2.FailedCount != 0 {
		t.Fatalf("exec2 failed: %+v err=%v", stats2, err)
	}
	var fin2 SyncFinishReply
	if err := callSyncRPCWithReconnect(h2.ctx, h2.ref, "transfer.sync_finish", SyncFinishReq{
		SyncID:       syncID2,
		AddedCount:   stats2.AddedCount,
		UpdatedCount: stats2.UpdatedCount,
		SkippedCount: stats2.SkippedCount,
		TotalBytes:   stats2.TransferredBytes,
	}, &fin2, 10*time.Second, nil); err != nil || !fin2.OK {
		t.Fatalf("finish2 failed: %+v err=%v", fin2, err)
	}

	// 确认接收目录无散落 .assist.bak 且新文件内容全部就位
	if _, err := os.Stat(filepath.Join(h2.recvDir, "conf", "app.json.assist.bak")); !os.IsNotExist(err) {
		t.Fatal("unexpected .assist.bak left behind when rollback仓 active")
	}
	if _, err := os.Stat(filepath.Join(h2.recvDir, "bin", "engine.bin.assist.bak")); !os.IsNotExist(err) {
		t.Fatal("unexpected big .assist.bak left behind when rollback仓 active")
	}
	for rel, want := range map[string][]byte{
		"conf/app.json":       newConf,
		"bin/engine.bin":      newBig,
		"keep/same.txt":       sameData,
		"added/extra.txt":     addedSmall,
		"added/extra_big.bin": addedBig,
	} {
		got, err := os.ReadFile(filepath.Join(h2.recvDir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("post-sync %s mismatch: err=%v", rel, err)
		}
	}

	// 检查统一回滚仓 session.json 元数据与来源标签
	sessions, err := listRollbackSessions(h2.workDir)
	if err != nil || len(sessions) == 0 {
		t.Fatalf("listRollbackSessions failed: %v len=%d", err, len(sessions))
	}
	if sessions[0].ID != appRep2.RollbackID || sessions[0].Source != SessionSourceTransferSync || sessions[0].Status != SessionStatusClosed {
		t.Fatalf("unexpected rollback session metadata: %+v", sessions[0])
	}
	if lbl := formatSessionSourceLabel(SessionSourceTransferSync); lbl != "弱网同步" {
		t.Fatalf("unexpected source label: %q", lbl)
	}

	// 调用 restoreRollbackSessionWithForce 100% 还原
	if err := restoreRollbackSessionWithForce(h2.workDir, appRep2.RollbackID, false); err != nil {
		t.Fatalf("restoreRollbackSessionWithForce failed: %v", err)
	}
	for rel, want := range map[string][]byte{
		"conf/app.json":  oldConf,
		"bin/engine.bin": oldBig,
		"keep/same.txt":  sameData,
	} {
		got, err := os.ReadFile(filepath.Join(h2.recvDir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restored %s mismatch: err=%v", rel, err)
		}
	}
	for _, addedRel := range []string{"added/extra.txt", "added/extra_big.bin"} {
		if _, err := os.Stat(filepath.Join(h2.recvDir, filepath.FromSlash(addedRel))); !os.IsNotExist(err) {
			t.Fatalf("expected added file %s removed on rollback, stat err=%v", addedRel, err)
		}
	}
}

func TestSyncCreateOnlyAndNewOnlySkipsOverwrite(t *testing.T) {
	h := newTestSyncHarness(t, func(_ context.Context, _ *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
		return SyncApproveReply{Approved: true, Mode: "new_only", SyncID: req.SyncID}, nil
	})
	origSmall := []byte("keep-original-small")
	origBig := bytes.Repeat([]byte("KEEP-BIG-ORIG-"), 32*1024)
	writeTestSyncFile(t, h.recvDir, "existing.txt", origSmall)
	writeTestSyncFile(t, h.recvDir, "existing.bin", origBig)

	src := filepath.Join(t.TempDir(), "src")
	writeTestSyncFile(t, src, "existing.txt", []byte("attempt-overwrite-small"))
	newBig := bytes.Repeat([]byte("ATTEMPT-NEW-"), 32*1024)
	bigSrc := writeTestSyncFile(t, src, "existing.bin", newBig)
	brandNew := []byte("brand-new-file")
	writeTestSyncFile(t, src, "brandnew.txt", brandNew)

	scan, err := scanSyncSource(h.ctx, src, false)
	if err != nil {
		t.Fatal(err)
	}
	pre, err := runSyncPreflight(h.ctx, h.ref, scan, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range pre.NewItems {
		it.Policy = SyncPolicyCreateOnly
	}
	for _, it := range pre.DiffItems {
		it.Policy = SyncPolicyOverwriteBackup
	}
	syncID, appReq := buildSyncIDAndApproveReq(pre)
	var appRep SyncApproveReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", appReq, &appRep, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if !appRep.Approved || appRep.Mode != "new_only" || appRep.EffectivePolicy["existing.txt"] != "skip" {
		t.Fatalf("unexpected new_only reply: %+v", appRep)
	}

	// 直接以 create_only 尝试发送已存在的大文件与小文件，必须跳过且绝不覆盖
	_, err = SendFileWithOptions(h.ctx, h.ref.AcquireForTransfer, bigSrc, SendFileOptions{
		RemoteDestPath: "existing.bin",
		SyncID:         syncID,
		ConflictPolicy: SyncPolicyCreateOnly,
	}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "目标文件已存在") {
		t.Fatalf("expected create_only rejection for existing big file, got: %v", err)
	}

	// 未获覆盖批准时以 overwrite_backup 发起 transfer.init 必须被拒绝
	_, err = SendFileWithOptions(h.ctx, h.ref.AcquireForTransfer, bigSrc, SendFileOptions{
		RemoteDestPath: "existing.bin",
		SyncID:         syncID,
		ConflictPolicy: SyncPolicyOverwriteBackup,
	}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "未批准覆盖") {
		t.Fatalf("expected unapproved overwrite rejection, got: %v", err)
	}

	// small_batch 以 create_only 发已存在文件和新文件：已存在被跳过，新文件正常落盘
	var batchRep SmallBatchReply
	err = callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.small_batch", SmallBatchReq{
		SyncID: syncID,
		Items: []SmallBatchItemReq{
			{RelPath: "existing.txt", Size: 10, SHA256: sha256HexBytes([]byte("1234567890")), ConflictPolicy: SyncPolicyCreateOnly, Data: []byte("1234567890")},
			{RelPath: "brandnew.txt", Size: int64(len(brandNew)), SHA256: sha256HexBytes(brandNew), ConflictPolicy: SyncPolicyCreateOnly, Data: brandNew},
		},
	}, &batchRep, 10*time.Second, nil)
	if err != nil || len(batchRep.Results) != 2 {
		t.Fatalf("small_batch failed: %+v err=%v", batchRep, err)
	}
	if !batchRep.Results[0].Skipped || batchRep.Results[0].OK || !batchRep.Results[1].OK {
		t.Fatalf("unexpected small_batch create_only results: %+v", batchRep.Results)
	}

	if got, _ := os.ReadFile(filepath.Join(h.recvDir, "existing.txt")); !bytes.Equal(got, origSmall) {
		t.Fatalf("existing.txt modified under create_only: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(h.recvDir, "existing.bin")); !bytes.Equal(got, origBig) {
		t.Fatal("existing.bin modified under create_only")
	}
	if got, _ := os.ReadFile(filepath.Join(h.recvDir, "brandnew.txt")); !bytes.Equal(got, brandNew) {
		t.Fatalf("brandnew.txt missing or mismatched: %q", got)
	}
}

func TestSyncReconnectNoDuplicatePromptAndMixedResume(t *testing.T) {
	var confirmCalls atomic.Int32
	h := newTestSyncHarness(t, func(_ context.Context, _ *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
		confirmCalls.Add(1)
		return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
	})
	writeTestSyncFile(t, h.recvDir, "ov.txt", []byte("old-ov"))

	src := filepath.Join(t.TempDir(), "mixed")
	expected := make(map[string][]byte)
	write := func(rel string, data []byte) {
		writeTestSyncFile(t, src, rel, data)
		expected[rel] = data
	}
	write("ov.txt", []byte("new-ov-content"))
	for i := 0; i < 20; i++ {
		rel := fmt.Sprintf("small/f%02d.txt", i)
		write(rel, []byte(fmt.Sprintf("small-item-%02d-%s", i, strings.Repeat("x", 512))))
	}
	write("large/l1.bin", bytes.Repeat([]byte("LARGE-ONE-"), 40*1024))
	write("large/l2.bin", bytes.Repeat([]byte("LARGE-TWO-"), 40*1024))

	scan, err := scanSyncSource(h.ctx, src, false)
	if err != nil {
		t.Fatal(err)
	}
	pre, err := runSyncPreflight(h.ctx, h.ref, scan, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range pre.NewItems {
		it.Policy = SyncPolicyCreateOnly
	}
	for _, it := range pre.DiffItems {
		it.Policy = SyncPolicyOverwriteBackup
	}

	syncID, appReq := buildSyncIDAndApproveReq(pre)
	var rep1 SyncApproveReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", appReq, &rep1, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if !rep1.Approved || confirmCalls.Load() != 1 {
		t.Fatalf("first approve unexpected: %+v calls=%d", rep1, confirmCalls.Load())
	}

	// 模拟断线重连后重发相同 SyncID 与 PolicySignature：严禁二次弹窗
	h.dropCurrentSession()
	var rep2 SyncApproveReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", appReq, &rep2, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if rep2.RollbackID != rep1.RollbackID || confirmCalls.Load() != 1 {
		t.Fatalf("reconnect re-prompted or changed rollback ID: rep1=%+v rep2=%+v calls=%d", rep1, rep2, confirmCalls.Load())
	}

	// 同一 SyncID 篡改 PolicySignature 必须拒绝
	badReq := appReq
	badReq.PolicySignature = "tampered-signature-0000"
	var badRep SyncApproveReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", badReq, &badRep, 5*time.Second, nil); err == nil {
		t.Fatal("expected error when reusing SyncID with mismatched PolicySignature")
	}

	// 构建持久化任务：在执行过程中再次制造断线，验证 small_batch + 大文件均可无缝续传完成
	task := &persistedSyncTask{
		SyncID:   syncID,
		Approved: true,
		Items:    make([]persistedSyncItem, 0, len(pre.Items)),
	}
	for _, it := range pre.Items {
		task.Items = append(task.Items, persistedSyncItem{
			RelPath:   it.Source.RelPath,
			LocalPath: it.Source.LocalPath,
			Size:      it.Source.Size,
			ModTime:   it.Source.ModTime,
			Mode:      it.Source.Mode,
			SHA:       it.Source.LocalSHA,
			Policy:    it.Policy,
		})
	}
	taskPath := syncTaskFilePath(t.TempDir(), syncID)
	go func() {
		time.Sleep(35 * time.Millisecond)
		h.dropCurrentSession()
	}()
	stats, err := executeSyncTaskItems(h.ctx, nil, h.ref, task, taskPath, 0, time.Time{}, false, nil)
	if err != nil {
		t.Fatalf("mixed resume failed: %v stats=%+v", err, stats)
	}
	if stats.AddedCount != 22 || stats.UpdatedCount != 1 || stats.FailedCount != 0 {
		t.Fatalf("unexpected mixed stats: %+v", stats)
	}
	var fin SyncFinishReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_finish", SyncFinishReq{
		SyncID:       syncID,
		AddedCount:   stats.AddedCount,
		UpdatedCount: stats.UpdatedCount,
		TotalBytes:   stats.TransferredBytes,
	}, &fin, 10*time.Second, nil); err != nil || !fin.OK {
		t.Fatalf("sync_finish failed: %+v err=%v", fin, err)
	}

	for rel, want := range expected {
		got, err := os.ReadFile(filepath.Join(h.recvDir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("mixed item %s mismatch: err=%v", rel, err)
		}
	}
}

func TestSyncFileLockedNoInfiniteReconnectLoop(t *testing.T) {
	// 1. 静态错误分类契约校验
	for _, e := range []error{
		errors.New(fileLockedErrPrefix + "目标文件正在被其他程序占用"),
		errors.New("目标文件已存在，已按不覆盖策略跳过"),
		errors.New("磁盘写入失败: disk full"),
		errors.New("空间不足"),
	} {
		if !isNonRetryableTransferErr(e) {
			t.Fatalf("expected non-retryable for %q", e)
		}
	}

	// 2. 跨平台 RPC 返回 FILE_LOCKED 时 SendFileWithOptions 绝不无限重连（getSession 仅调用 1 次）
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	srcFile := writeTestSyncFile(t, t.TempDir(), "app.exe", bytes.Repeat([]byte("LOCKED-BIN-"), 30*1024))
	var calls atomic.Int32
	_, err := SendFileWithOptions(ctx, func(cCtx context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		calls.Add(1)
		a, b := makeConnectedSessionPair(t)
		router := NewChunkAckRouter()
		b.Start(func(method string, _ json.RawMessage, _ uint64) (any, error) {
			switch method {
			case "transfer.init":
				return TransferInitReply{BlockSize: 256 << 10, TotalChunks: 2, DoneBitmap: []byte{0}}, nil
			case "transfer.commit":
				return nil, errors.New(fileLockedErrPrefix + "目标文件正在被其他程序占用（app.exe）")
			default:
				return map[string]bool{"ok": true}, nil
			}
		}, func(cf ChunkFrame) ChunkAck {
			return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: true}
		}, nil)
		a.Start(nil, nil, router.Dispatch)
		a.SetPeerCapabilities([]string{CapAbortV1})
		return a, router, nil
	}, srcFile, SendFileOptions{RemoteDestPath: "app.exe"}, nil, nil)
	if err == nil || !isFileLockedError(err) {
		t.Fatalf("expected FILE_LOCKED error, got: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected single attempt without reconnect loop on FILE_LOCKED, got %d calls", calls.Load())
	}

	// 3. Windows 真实句柄独占锁：验证保留 .assist.part / .assist.meta.json、HandleSmallBatch 仅标 Locked、解锁后秒级完成落盘
	if runtime.GOOS == "windows" {
		h := newTestSyncHarness(t, func(_ context.Context, _ *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
			return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
		})
		oldLarge := bytes.Repeat([]byte("OLD-APP-EXE-"), 30*1024)
		lockedLargeTarget := writeTestSyncFile(t, h.recvDir, "bin/locked_app.exe", oldLarge)
		lockedSmallTarget := writeTestSyncFile(t, h.recvDir, "bin/locked_helper.dll", []byte("old-dll"))

		srcDir := filepath.Join(t.TempDir(), "src")
		newLarge := bytes.Repeat([]byte("NEW-APP-EXE-"), 30*1024)
		newLargeSrc := writeTestSyncFile(t, srcDir, "bin/locked_app.exe", newLarge)
		newSmall := []byte("new-dll-bytes")
		writeTestSyncFile(t, srcDir, "bin/locked_helper.dll", newSmall)
		okSmall := []byte("unlocked-ok")
		writeTestSyncFile(t, srcDir, "bin/unlocked.txt", okSmall)

		scan, err := scanSyncSource(h.ctx, srcDir, false)
		if err != nil {
			t.Fatal(err)
		}
		pre, err := runSyncPreflight(h.ctx, h.ref, scan, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range pre.NewItems {
			it.Policy = SyncPolicyCreateOnly
		}
		for _, it := range pre.DiffItems {
			it.Policy = SyncPolicyOverwriteBackup
		}
		syncID, appReq := buildSyncIDAndApproveReq(pre)
		var appRep SyncApproveReply
		if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", appReq, &appRep, 10*time.Second, nil); err != nil {
			t.Fatal(err)
		}

		unlockLarge := lockExistingFileForTransferTest(t, lockedLargeTarget)
		unlockSmall := lockExistingFileForTransferTest(t, lockedSmallTarget)

		// 小文件批传：被锁项报 Locked=true，未锁同批项仍正常落盘
		var batchRep SmallBatchReply
		err = callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.small_batch", SmallBatchReq{
			SyncID: syncID,
			Items: []SmallBatchItemReq{
				{RelPath: "bin/locked_helper.dll", Size: int64(len(newSmall)), SHA256: sha256HexBytes(newSmall), ConflictPolicy: SyncPolicyOverwriteBackup, Data: newSmall},
				{RelPath: "bin/unlocked.txt", Size: int64(len(okSmall)), SHA256: sha256HexBytes(okSmall), ConflictPolicy: SyncPolicyCreateOnly, Data: okSmall},
			},
		}, &batchRep, 10*time.Second, nil)
		if err != nil || len(batchRep.Results) != 2 {
			unlockLarge()
			unlockSmall()
			t.Fatalf("small_batch failed: %+v err=%v", batchRep, err)
		}
		if !batchRep.Results[0].Locked || batchRep.Results[0].OK || !batchRep.Results[1].OK {
			unlockLarge()
			unlockSmall()
			t.Fatalf("unexpected locked small_batch results: %+v", batchRep.Results)
		}

		// 大文件写入：触发 FILE_LOCKED，不重连，并保留 .assist.part / .assist.meta.json
		beforeDial := h.dialCount.Load()
		_, sendErr := SendFileWithOptions(h.ctx, h.ref.AcquireForTransfer, newLargeSrc, SendFileOptions{
			RemoteDestPath: "bin/locked_app.exe",
			SyncID:         syncID,
			ConflictPolicy: SyncPolicyOverwriteBackup,
		}, nil, nil)
		if sendErr == nil || !isFileLockedError(sendErr) {
			unlockLarge()
			unlockSmall()
			t.Fatalf("expected OS FILE_LOCKED error, got: %v", sendErr)
		}
		if h.dialCount.Load() != beforeDial {
			unlockLarge()
			unlockSmall()
			t.Fatalf("FILE_LOCKED triggered reconnect: before=%d after=%d", beforeDial, h.dialCount.Load())
		}
		if _, stErr := os.Stat(lockedLargeTarget + ".assist.part"); stErr != nil {
			unlockLarge()
			unlockSmall()
			t.Fatalf("expected .assist.part preserved on FILE_LOCKED: %v", stErr)
		}
		if _, stErr := os.Stat(lockedLargeTarget + ".assist.meta.json"); stErr != nil {
			unlockLarge()
			unlockSmall()
			t.Fatalf("expected .assist.meta.json preserved on FILE_LOCKED: %v", stErr)
		}

		// 解锁后秒级断点续传落盘（0 块重传）
		unlockLarge()
		unlockSmall()
		var resumedChunks uint32
		reply, err := SendFileWithOptions(h.ctx, h.ref.AcquireForTransfer, newLargeSrc, SendFileOptions{
			RemoteDestPath: "bin/locked_app.exe",
			SyncID:         syncID,
			ConflictPolicy: SyncPolicyOverwriteBackup,
		}, func(p TransferProgress) {
			if p.ResumedChunks > resumedChunks {
				resumedChunks = p.ResumedChunks
			}
		}, nil)
		if err != nil {
			t.Fatalf("retry after unlock failed: %v", err)
		}
		if resumedChunks == 0 {
			t.Fatal("expected preserved part chunks to be resumed after unlock")
		}
		if got, err := os.ReadFile(lockedLargeTarget); err != nil || !bytes.Equal(got, newLarge) || reply.VerifiedSHA != sha256HexBytes(newLarge) {
			t.Fatalf("unlocked commit content mismatch: err=%v", err)
		}
	}
}

func TestSyncHardLinkUnsupportedFallbackAndReadOnly(t *testing.T) {
	if os.Getenv("ASSIST_TEST_HOTSWAP_CHILD") == "1" {
		_, _ = fmt.Fprintln(os.Stdout, "READY")
		time.Sleep(5 * time.Second)
		return
	}
	if runtime.GOOS == "windows" {
		for _, code := range []syscall.Errno{1, 17, 50} {
			if !isHardLinkUnsupported(code) {
				t.Fatalf("windows errno %d should be treated as hard-link unsupported", code)
			}
		}
		if isHardLinkUnsupported(syscall.Errno(5)) || isHardLinkUnsupported(os.ErrExist) {
			t.Fatal("unexpected hard-link unsupported match for access denied / ErrExist")
		}
	} else {
		for _, code := range []syscall.Errno{syscall.ENOTSUP, syscall.EOPNOTSUPP, syscall.EXDEV, syscall.EPERM, syscall.ENOSYS} {
			if !isHardLinkUnsupported(code) {
				t.Fatalf("unix errno %v should be treated as hard-link unsupported", code)
			}
		}
		if isHardLinkUnsupported(syscall.EEXIST) {
			t.Fatal("EEXIST should not match hard-link unsupported")
		}
	}

	// 验证只读目标文件在覆盖前可自动清除只读位并备份到统一回滚仓
	h := newTestSyncHarness(t, func(_ context.Context, _ *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
		return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
	})
	roTarget := writeTestSyncFile(t, h.recvDir, "readonly.txt", []byte("old-ro"))
	if err := os.Chmod(roTarget, 0444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roTarget, 0600) })

	srcDir := filepath.Join(t.TempDir(), "src")
	newRO := []byte("new-over-ro")
	writeTestSyncFile(t, srcDir, "readonly.txt", newRO)

	scan, err := scanSyncSource(h.ctx, srcDir, false)
	if err != nil {
		t.Fatal(err)
	}
	pre, err := runSyncPreflight(h.ctx, h.ref, scan, nil)
	if err != nil {
		t.Fatal(err)
	}
	pre.DiffItems[0].Policy = SyncPolicyOverwriteBackup
	syncID, appReq := buildSyncIDAndApproveReq(pre)
	var appRep SyncApproveReply
	if err := callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.sync_approve", appReq, &appRep, 10*time.Second, nil); err != nil {
		t.Fatal(err)
	}

	var batchRep SmallBatchReply
	err = callSyncRPCWithReconnect(h.ctx, h.ref, "transfer.small_batch", SmallBatchReq{
		SyncID: syncID,
		Items: []SmallBatchItemReq{
			{RelPath: "readonly.txt", Size: int64(len(newRO)), SHA256: sha256HexBytes(newRO), ConflictPolicy: SyncPolicyOverwriteBackup, Data: newRO},
		},
	}, &batchRep, 10*time.Second, nil)
	if err != nil || len(batchRep.Results) != 1 || !batchRep.Results[0].OK {
		t.Fatalf("overwrite read-only file failed: %+v err=%v", batchRep, err)
	}
	if got, err := os.ReadFile(roTarget); err != nil || !bytes.Equal(got, newRO) {
		t.Fatalf("readonly overwrite content mismatch: %q err=%v", got, err)
	}

	// 验证 create_only 独立提交在目标不存在时可创建，存在时拒绝覆盖
	root, err := os.OpenRoot(h.recvDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.WriteFile(filepath.Join(h.recvDir, ".tmp-c1"), []byte("c1"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err = replaceReceivedFileWithSyncPolicy(root, ".tmp-c1", "created_via_policy.txt", 0600, SyncPolicyCreateOnly, "", sha256HexBytes([]byte("c1")), false, nil, nil)
	if err != nil {
		t.Fatalf("create_only new target failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(h.recvDir, ".tmp-c2"), []byte("c2"), 0600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(filepath.Join(h.recvDir, ".tmp-c2"))
	if _, _, _, _, err := replaceReceivedFileWithSyncPolicy(root, ".tmp-c2", "created_via_policy.txt", 0600, SyncPolicyCreateOnly, "", sha256HexBytes([]byte("c2")), false, nil, nil); err == nil {
		t.Fatal("expected create_only to reject existing target")
	}

	// 验证热替换旧映像临时名被保留过滤，且 Windows 运行中 .exe 可走 publishOverwriteInRoot 热替换
	if !isReservedAssistTempName(".assist-sync-old-1a2b3c4d") {
		t.Fatal("expected .assist-sync-old-* to be treated as reserved temp name")
	}
	hotTarget := filepath.Join(h.recvDir, "hotswap.exe")
	if err := os.WriteFile(filepath.Join(h.recvDir, ".tmp-hot"), []byte("running-new"), 0700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		selfExe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		selfBytes, err := os.ReadFile(selfExe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hotTarget, selfBytes, 0700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(h.ctx, hotTarget, "-test.run=^TestSyncHardLinkUnsupportedFallbackAndReadOnly$")
		cmd.Env = append(os.Environ(), "ASSIST_TEST_HOTSWAP_CHILD=1")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var readyBuf [16]byte
		_, _ = stdout.Read(readyBuf[:])

		hotErr := publishOverwriteInRoot(root, ".tmp-hot", "hotswap.exe", true)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if entries, rErr := os.ReadDir(h.recvDir); rErr == nil {
			for _, de := range entries {
				if strings.HasPrefix(de.Name(), ".assist-sync-old-") {
					_ = os.Remove(filepath.Join(h.recvDir, de.Name()))
				}
			}
		}
		if hotErr != nil {
			t.Fatalf("publishOverwriteInRoot failed on running exe: %v", hotErr)
		}
	} else {
		if err := os.WriteFile(hotTarget, []byte("running-old"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := publishOverwriteInRoot(root, ".tmp-hot", "hotswap.exe", true); err != nil {
			t.Fatalf("publishOverwriteInRoot failed: %v", err)
		}
	}
	if got, err := os.ReadFile(hotTarget); err != nil || string(got) != "running-new" {
		t.Fatalf("hotswap content mismatch: %q err=%v", got, err)
	}
}

func TestDirLeaseEndToEndFlowAndBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	baseRecv := t.TempDir()
	recvWork := filepath.Join(baseRecv, "assist-local")
	recvDir := filepath.Join(baseRecv, "received")
	if err := os.MkdirAll(recvWork, 0700); err != nil {
		t.Fatal(err)
	}
	box, err := openDedicatedReceiveBox(recvWork, recvDir)
	if err != nil {
		t.Fatal(err)
	}
	oldSmall := []byte("old-lease-small")
	alreadySame := []byte("already-on-receiver-same")
	writeTestSyncFile(t, recvDir, "sub/ov.txt", oldSmall)
	writeTestSyncFile(t, recvDir, "sub/already.txt", alreadySame)

	srcDir := filepath.Join(t.TempDir(), "dirsrc")
	newSmall := []byte("new-lease-small-updated")
	newCreate := []byte("new-lease-create")
	bigPayload := bytes.Repeat([]byte("DIR-LEASE-BIG-"), 32*1024)
	writeTestSyncFile(t, srcDir, "sub/ov.txt", newSmall)
	writeTestSyncFile(t, srcDir, "sub/already.txt", alreadySame)
	writeTestSyncFile(t, srcDir, "new.txt", newCreate)
	writeTestSyncFile(t, srcDir, "big.bin", bigPayload)

	key, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	syncID := "sync-dirleasee2e01"
	job := fileLease{
		leaseGrant: leaseGrant{
			ID:      newRandomClientID(),
			Key:     key.Raw,
			Created: time.Now().UTC(),
		},
		Send:     false,
		Path:     recvDir,
		Work:     recvWork,
		RelayURL: "https://relay.example.com",
		IsDir:    true,
		SyncID:   syncID,
		Files: []leaseSyncEntry{
			{RelPath: "sub/ov.txt", Size: int64(len(newSmall)), SHA: sha256HexBytes(newSmall), Mode: 0644, Policy: SyncPolicyOverwriteBackup},
			{RelPath: "sub/already.txt", Size: int64(len(alreadySame)), SHA: sha256HexBytes(alreadySame), Mode: 0644, Policy: SyncPolicyCreateOnly},
			{RelPath: "new.txt", Size: int64(len(newCreate)), SHA: sha256HexBytes(newCreate), Mode: 0644, Policy: SyncPolicyCreateOnly},
			{RelPath: "big.bin", Size: int64(len(bigPayload)), SHA: sha256HexBytes(bigPayload), Mode: 0644, Policy: SyncPolicyCreateOnly},
		},
	}

	ctrl := NewEndpointController(ctx, nil, nil, nil)
	ctrl.PreApproveReceiveOnly(box)
	ctrl.receiver.leaseOnly = false
	lr := &leaseReceiver{
		task:    job,
		ctx:     ctx,
		done:    make(chan struct{}),
		syncMgr: ctrl.currentSyncManager(),
	}
	lr.mu.Lock()
	lr.initDirMapsLocked()
	lr.mu.Unlock()
	if _, err := lr.syncMgr.RegisterLeaseSync(job); err != nil {
		t.Fatal(err)
	}
	ctrl.lease = lr
	t.Cleanup(ctrl.Close)

	a, b := makeConnectedSessionPair(t)
	router := NewChunkAckRouter()
	ctrl.BindSession(b, nil)
	a.Start(nil, nil, router.Dispatch)

	var g AccessGrant
	err = a.CallContext(ctx, "session.request_access", AccessRequest{
		Mode:         "transfer",
		ClientID:     job.ID,
		AttemptSeq:   1,
		Capabilities: LocalCapabilities(),
	}, &g, 3*time.Second, nil)
	if err != nil || !g.Approved || !slices.Contains(g.Capabilities, leaseSyncCap) {
		t.Fatalf("dir lease grant failed: %+v err=%v", g, err)
	}
	a.SetPeerCapabilities(g.Capabilities)

	// 校验安全边界：非清单路径、错误 SyncID、未知 TID 分块、非同步 RPC 均拒绝
	if lr.allowChunk([16]byte{9, 9, 9}) {
		t.Fatal("allowChunk accepted unregistered transfer ID")
	}
	if err := a.CallContext(ctx, "fs.list", map[string]string{"path": "."}, nil, 2*time.Second, nil); err == nil {
		t.Fatal("dir lease accepted fs.list")
	}
	if err := a.CallContext(ctx, "transfer.init", TransferInitReq{
		TransferID:     [16]byte{1},
		FileName:       "evil.txt",
		DestRelPath:    "evil.txt",
		FileSize:       5,
		BlockSize:      16 << 10,
		TotalChunks:    1,
		Fingerprint:    "fp",
		SyncID:         syncID,
		ConflictPolicy: SyncPolicyCreateOnly,
	}, nil, 2*time.Second, nil); err == nil {
		t.Fatal("dir lease init accepted non-whitelisted path")
	}

	// 验证目标已存在且 SHA 一致的条目在 transfer.init 返回 Committed != nil（幂等跳过）
	var alreadyRep TransferInitReply
	err = a.CallContext(ctx, "transfer.init", TransferInitReq{
		TransferID:     [16]byte{2},
		FileName:       "already.txt",
		DestRelPath:    "sub/already.txt",
		FileSize:       int64(len(alreadySame)),
		BlockSize:      256 << 10,
		TotalChunks:    1,
		Fingerprint:    "same",
		CommitSHA:      sha256HexBytes(alreadySame),
		SyncID:         syncID,
		ConflictPolicy: SyncPolicyCreateOnly,
	}, &alreadyRep, 3*time.Second, nil)
	if err != nil || alreadyRep.Committed == nil || alreadyRep.Committed.VerifiedSHA != sha256HexBytes(alreadySame) {
		t.Fatalf("expected idempotent Committed reply for already.txt: %+v err=%v", alreadyRep, err)
	}

	// 以发送端视角执行 sendDirLease
	sendJob := job
	sendJob.Send = true
	sendJob.Path = srcDir
	senderWork := filepath.Join(t.TempDir(), "sender-work")
	ref := NewSessionRef(a, router, nil)
	if err := sendDirLease(ctx, RuntimePaths{WorkDir: senderWork, RelayURL: job.RelayURL}, nil, ref, &sendJob); err != nil {
		t.Fatalf("sendDirLease failed: %v", err)
	}
	select {
	case <-lr.done:
	case <-ctx.Done():
		t.Fatal("missing dir lease transfer.finished completion signal")
	}

	for rel, want := range map[string][]byte{
		"sub/ov.txt":      newSmall,
		"sub/already.txt": alreadySame,
		"new.txt":         newCreate,
		"big.bin":         bigPayload,
	} {
		got, err := os.ReadFile(filepath.Join(recvDir, filepath.FromSlash(rel)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("dir lease delivered %s mismatch: err=%v", rel, err)
		}
	}

	// 验证重连/重启恢复场景：新起 leaseReceiver 内存 doneFiles 为空时，reconcileDiskDoneLocked 按磁盘实况补齐并允许直接收尾
	lrRestart := &leaseReceiver{
		task:    job,
		ctx:     ctx,
		done:    make(chan struct{}),
		syncMgr: ctrl.currentSyncManager(),
	}
	finRaw, _ := json.Marshal(SyncFinishReq{SyncID: syncID, AddedCount: 3, UpdatedCount: 1})
	if _, err := lrRestart.rpcDirSync(ctx, nil, ctrl.receiver, ctrl.currentSyncManager(), "transfer.sync_finish", finRaw); err != nil {
		t.Fatalf("restart reconcile sync_finish failed: %v", err)
	}
	idRaw, _ := json.Marshal(job.ID)
	if _, err := lrRestart.rpcDirSync(ctx, nil, ctrl.receiver, ctrl.currentSyncManager(), "transfer.finished", idRaw); err != nil {
		t.Fatalf("restart reconcile transfer.finished failed: %v", err)
	}
	select {
	case <-lrRestart.done:
	default:
		t.Fatal("expected restarted leaseReceiver done channel to close")
	}

	// 验证目录托管覆盖同样留底至接收端统一回滚仓且可还原
	sessions, err := listRollbackSessions(recvWork)
	if err != nil || len(sessions) == 0 {
		t.Fatalf("expected dir lease rollback session: %v len=%d", err, len(sessions))
	}
	if err := restoreRollbackSessionWithForce(recvWork, sessions[0].ID, false); err != nil {
		t.Fatalf("restore dir lease rollback failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(recvDir, "sub", "ov.txt")); err != nil || !bytes.Equal(got, oldSmall) {
		t.Fatalf("expected sub/ov.txt restored after dir lease rollback: %q err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(recvDir, "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected new.txt removed after dir lease rollback, err=%v", err)
	}
}

func TestSyncSecurityBoundariesAndReplay(t *testing.T) {
	h := newTestSyncHarness(t, nil)
	sess, _, err := h.ref.AcquireForTransfer(h.ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.PeerHasCap(CapSyncManifestV1) {
		t.Fatalf("expected peer capability %q", CapSyncManifestV1)
	}

	// 1. EndpointModeReceiveOnly 严禁助手法权越界接口
	for _, blocked := range []struct {
		method string
		arg    any
	}{
		{"fs.list", map[string]string{"path": "."}},
		{"fs.read", map[string]string{"path": "a.txt"}},
		{"fs.write", map[string]any{"path": "a.txt", "data": []byte("x")}},
		{"fs.delete", map[string]any{"path": "a.txt"}},
		{"cmd.exec", ExecRequest{Command: "echo hi"}},
	} {
		if err := sess.CallContext(h.ctx, blocked.method, blocked.arg, nil, 2*time.Second, nil); err == nil {
			t.Fatalf("ReceiveOnly unexpectedly allowed %s", blocked.method)
		}
	}

	// 2. 路径逃逸、保留文件名、assist-local 拦截与批大小限制
	for _, badPath := range []string{"../escape.txt", "sub/../../escape.txt", "/abs/path.txt", "foo.assist.part", ".assist-tmp-123"} {
		if err := sess.CallContext(h.ctx, "transfer.sync_plan", SyncPlanReq{
			Items: []SyncPlanEntryReq{{RelPath: badPath, Size: 10}},
		}, nil, 2*time.Second, nil); err == nil {
			t.Fatalf("sync_plan accepted invalid path %q", badPath)
		}
	}
	if err := sess.CallContext(h.ctx, "transfer.init", TransferInitReq{
		TransferID:  [16]byte{7},
		FileName:    "a.txt",
		FileSize:    5,
		BlockSize:   16 << 10,
		TotalChunks: 1,
		Fingerprint: "fp",
		TargetSHA:   strings.Repeat("a", 64),
	}, nil, 2*time.Second, nil); err == nil {
		t.Fatal("ReceiveOnly transfer.init accepted non-empty TargetSHA")
	}

	tooMany := make([]SmallBatchItemReq, syncSmallBatchMaxCount+1)
	for i := range tooMany {
		tooMany[i] = SmallBatchItemReq{RelPath: fmt.Sprintf("f%d.txt", i), Size: 1, SHA256: sha256HexBytes([]byte("x")), ConflictPolicy: SyncPolicyCreateOnly, Data: []byte("x")}
	}
	syncID := "sync-secbound0001"
	var appRep SyncApproveReply
	if err := sess.CallContext(h.ctx, "transfer.sync_approve", SyncApproveReq{
		SyncID:          syncID,
		PolicySignature: "sig-001",
		NewCount:        1,
	}, &appRep, 2*time.Second, nil); err != nil || !appRep.Approved {
		t.Fatalf("approve setup failed: %+v err=%v", appRep, err)
	}
	if err := sess.CallContext(h.ctx, "transfer.small_batch", SmallBatchReq{SyncID: syncID, Items: tooMany}, nil, 2*time.Second, nil); err == nil {
		t.Fatal("small_batch accepted >16 items")
	}

	// 3. 验证 establishSecureFrameConnChecked 与 HostEndpoint.checkHelloNonce 防 helloA 重放拦截
	key, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	ep := &HostEndpoint{seenHelloA: make(map[[16]byte]struct{})}

	// 首次合法握手：在 initiator 侧记录真实发送的 80 字节 helloA 载荷
	var capturedHelloA []byte
	c1, s1 := net.Pipe()
	c1Rec := &recordingWriteConn{Conn: c1}
	errCh := make(chan error, 2)
	go func() {
		_, e := establishSecureFrameConnChecked(h.ctx, s1, key, false, ep.checkHelloNonce)
		errCh <- e
	}()
	go func() {
		_, e := establishSecureFrameConn(h.ctx, c1Rec, key, true)
		errCh <- e
	}()
	if e1, e2 := <-errCh, <-errCh; e1 != nil || e2 != nil {
		t.Fatalf("initial handshake failed: %v / %v", e1, e2)
	}
	capturedHelloA = c1Rec.firstWrite()
	_ = c1.Close()
	_ = s1.Close()
	if len(capturedHelloA) != helloWireLen {
		t.Fatalf("expected captured helloA length=%d, got %d", helloWireLen, len(capturedHelloA))
	}

	// 重放攻击：把捕获到的完全相同 helloA 发给 responder，必须静默断开并报防重放错
	c2, s2 := net.Pipe()
	defer c2.Close()
	defer s2.Close()
	repErrCh := make(chan error, 1)
	go func() {
		_, e := establishSecureFrameConnChecked(h.ctx, s2, key, false, ep.checkHelloNonce)
		repErrCh <- e
	}()
	if _, e := c2.Write(capturedHelloA); e != nil {
		t.Fatal(e)
	}
	var dummy [1]byte
	_, _ = c2.Read(dummy[:])
	if repErr := <-repErrCh; repErr == nil || !strings.Contains(repErr.Error(), "防重放") {
		t.Fatalf("expected replay rejection error, got: %v", repErr)
	}
}

type recordingWriteConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

func (r *recordingWriteConn) Write(p []byte) (int, error) {
	r.mu.Lock()
	if len(r.buf) < helloWireLen {
		need := min(len(p), helloWireLen-len(r.buf))
		r.buf = append(r.buf, p[:need]...)
	}
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recordingWriteConn) firstWrite() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.buf...)
}
