package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUploadClearsRejectedBitmapPreservesInitialBakAndRecoversCommitReply(t *testing.T) {
	ctx := context.Background()
	folder := t.TempDir()
	box, err := OpenFSBox(false, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	receiver := NewTransferReceiver(box, nil, nil)
	defer receiver.CloseAll()

	payload := []byte("new file")
	sum := sha256.Sum256(payload)
	totalSHA := hex.EncodeToString(sum[:])
	finalPath := filepath.Join(folder, "sample.txt")
	if err := os.WriteFile(finalPath, []byte("previous file"), 0600); err != nil {
		t.Fatal(err)
	}
	initReq := TransferInitReq{
		TransferID:  [16]byte{1},
		FileName:    "sample.txt",
		FileSize:    int64(len(payload)),
		BlockSize:   16 << 10,
		TotalChunks: 1,
		Fingerprint: "sample",
	}
	if _, err := receiver.HandleInitWithSession(nil, initReq); err != nil {
		t.Fatal(err)
	}
	block := ChunkFrame{
		TransferID: initReq.TransferID,
		RawLen:     uint32(len(payload)),
		SHA256:     sum,
		Data:       payload,
	}
	if ack := receiver.HandleChunk(block); !ack.OK {
		t.Fatal(ack.Error)
	}
	wrongHash := strings.Repeat("0", sha256.Size*2)
	if _, err := receiver.HandleCommitWithContext(ctx, nil, TransferCommitReq{TransferID: initReq.TransferID, TotalSHA256: wrongHash}); err == nil {
		t.Fatal("accepted an incorrect final checksum")
	}

	receiver.CloseAll()
	reopened := NewTransferReceiver(box, nil, nil)
	defer reopened.CloseAll()
	resume, err := reopened.HandleInitWithSession(nil, initReq)
	if err != nil || resume.DoneChunks != 0 || hasBit(resume.DoneBitmap, 0) {
		t.Fatalf("expected the persisted rejected bitmap to be empty: %+v, %v", resume, err)
	}
	if ack := reopened.HandleChunk(block); !ack.OK {
		t.Fatal(ack.Error)
	}

	commitReq := TransferCommitReq{TransferID: initReq.TransferID, TotalSHA256: totalSHA}
	blockingBackup := finalPath + ".assist.bak"
	if err := os.Mkdir(blockingBackup, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.HandleCommitWithContext(ctx, nil, commitReq); err == nil {
		t.Fatal("committed despite an unavailable backup destination")
	}
	unchanged, err := os.ReadFile(finalPath)
	if err != nil || string(unchanged) != "previous file" {
		t.Fatalf("existing destination changed after a failed commit: %q, %v", unchanged, err)
	}
	resume, err = reopened.HandleInitWithSession(nil, initReq)
	if err != nil || resume.DoneChunks != 1 {
		t.Fatalf("failed commit lost the validated block: %+v, %v", resume, err)
	}
	if err := os.Remove(blockingBackup); err != nil {
		t.Fatal(err)
	}
	committed, err := reopened.HandleCommitWithContext(ctx, nil, commitReq)
	if err != nil {
		t.Fatal(err)
	}
	afterCommit := initReq
	afterCommit.CommitSHA = totalSHA
	recovered, err := reopened.HandleInitWithSession(nil, afterCommit)
	if err != nil || recovered.Committed == nil || *recovered.Committed != committed {
		t.Fatalf("lost completion reply was not recovered: %+v, %v", recovered, err)
	}
	saved, err := os.ReadFile(committed.SavedPath)
	if err != nil || string(saved) != string(payload) {
		t.Fatalf("saved file differs from the uploaded payload: %q, %v", saved, err)
	}
	backup, err := os.ReadFile(committed.BackupPath)
	if err != nil || string(backup) != "previous file" {
		t.Fatalf("backup differs from the old destination: %q, %v", backup, err)
	}

	// 同会话内第二次上传覆盖：必须保留首次改动前的最初原版 "previous file" 而不冲掉 .assist.bak
	payload2 := []byte("second revision")
	sum2 := sha256.Sum256(payload2)
	initReq2 := TransferInitReq{
		TransferID:  [16]byte{2},
		FileName:    "sample.txt",
		FileSize:    int64(len(payload2)),
		BlockSize:   16 << 10,
		TotalChunks: 1,
		Fingerprint: "sample-v2",
	}
	if _, err := reopened.HandleInitWithSession(nil, initReq2); err != nil {
		t.Fatal(err)
	}
	if ack := reopened.HandleChunk(ChunkFrame{TransferID: initReq2.TransferID, RawLen: uint32(len(payload2)), SHA256: sum2, Data: payload2}); !ack.OK {
		t.Fatal(ack.Error)
	}
	if _, err := reopened.HandleCommitWithContext(ctx, nil, TransferCommitReq{TransferID: initReq2.TransferID, TotalSHA256: hex.EncodeToString(sum2[:])}); err != nil {
		t.Fatal(err)
	}
	backupAfterSecond, err := os.ReadFile(committed.BackupPath)
	if err != nil || string(backupAfterSecond) != "previous file" {
		t.Fatalf("second upload overwrote original session backup: got %q", backupAfterSecond)
	}

	// 删除目标文件后发起上传再取消：绝不能把历史 .assist.bak 幽灵复活成原文件
	if err := os.Remove(finalPath); err != nil {
		t.Fatal(err)
	}
	initReq3 := TransferInitReq{
		TransferID:  [16]byte{3},
		FileName:    "sample.txt",
		FileSize:    128,
		BlockSize:   16 << 10,
		TotalChunks: 1,
		Fingerprint: "sample-v3",
	}
	if _, err := reopened.HandleInitWithSession(nil, initReq3); err != nil {
		t.Fatal(err)
	}
	_ = reopened.HandleAbort(nil, TransferAbortReq{TransferID: initReq3.TransferID})
	if _, err := os.Lstat(finalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted target file was ghost-resurrected from .assist.bak on init/abort: err=%v", err)
	}
}

func TestUploadDisconnectReleasesHandleForWindowsDirMoveAndAllowsResume(t *testing.T) {
	folder := t.TempDir()
	box, err := OpenFSBox(false, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	receiver := NewTransferReceiver(box, nil, nil)
	defer receiver.CloseAll()

	cSess, sSess := makeConnectedSessionPair(t)
	sSess.Start(nil, nil, nil)
	cSess.Start(nil, nil, nil)

	chunk0 := make([]byte, 16<<10)
	for i := range chunk0 {
		chunk0[i] = byte(i)
	}
	sum0 := sha256.Sum256(chunk0)
	req := TransferInitReq{
		TransferID:  [16]byte{42},
		FileName:    "big.bin",
		DestRelPath: "active_sub/big.bin",
		FileSize:    32 << 10,
		BlockSize:   16 << 10,
		TotalChunks: 2,
		Fingerprint: "fp-resume-win",
	}
	if _, err := receiver.HandleInitWithSession(sSess, req); err != nil {
		t.Fatal(err)
	}
	if ack := receiver.HandleChunk(ChunkFrame{TransferID: req.TransferID, Index: 0, Offset: 0, RawLen: uint32(len(chunk0)), SHA256: sum0, Data: chunk0}); !ack.OK {
		t.Fatal(ack.Error)
	}

	// 模拟连接闪断关闭：TransferReceiver 必须自动落盘位图并释放打开的 .part 句柄，使 Windows 下父目录可重命名移动！
	sSess.ForceClose(errors.New("network drop"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		receiver.mu.Lock()
		rem := len(receiver.jobs)
		receiver.mu.Unlock()
		if rem == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if err := box.Move("active_sub", "moved_sub"); err != nil {
		t.Fatalf("parent directory move failed after disconnect (handle leaked!): %v", err)
	}
	if err := box.Move("moved_sub", "active_sub"); err != nil {
		t.Fatal(err)
	}

	// 重连后从磁盘 .meta.json + .part 无损恢复第 0 块断点
	rep, err := receiver.HandleInitWithSession(nil, req)
	if err != nil || rep.DoneChunks != 1 || !hasBit(rep.DoneBitmap, 0) {
		t.Fatalf("expected seamless disk bitmap resume after handle release, got rep=%+v err=%v", rep, err)
	}
}

func TestGuardedProjectTransferRejectsConflictsAndAllowsRetries(t *testing.T) {
	ctx := context.Background()
	folder := t.TempDir()
	box, err := OpenFSBox(false, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()

	const name = "sample.txt"
	finalPath := filepath.Join(folder, name)
	base := sha256.Sum256([]byte("base"))
	baseSHA := hex.EncodeToString(base[:])
	payload := []byte("my update")
	sum := sha256.Sum256(payload)
	newSHA := hex.EncodeToString(sum[:])
	writeRemote := func(data string) {
		t.Helper()
		if err := os.WriteFile(finalPath, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	checkRemote := func(want string) {
		t.Helper()
		got, err := os.ReadFile(finalPath)
		if err != nil || string(got) != want {
			t.Fatalf("destination = %q, %v; want %q", got, err, want)
		}
	}
	upload := func(expected string, beforeCommit func()) error {
		t.Helper()
		r := NewTransferReceiver(box, nil, nil)
		defer r.CloseAll()
		tid := [16]byte{1}
		if _, err := r.HandleInitWithSession(nil, TransferInitReq{
			TransferID: tid, FileName: name, DestRelPath: name, BlockSize: 16 << 10,
			FileSize: int64(len(payload)), TotalChunks: 1, Fingerprint: "sample", TargetSHA: expected,
		}); err != nil {
			t.Fatal(err)
		}
		if ack := r.HandleChunk(ChunkFrame{TransferID: tid, RawLen: uint32(len(payload)), SHA256: sum, Data: payload}); !ack.OK {
			t.Fatal(ack.Error)
		}
		if beforeCommit != nil {
			beforeCommit()
		}
		_, err := r.HandleCommitWithContext(ctx, nil, TransferCommitReq{TransferID: tid, TotalSHA256: newSHA})
		return err
	}

	writeRemote("base")
	if err := upload(baseSHA, func() { writeRemote("remote edit") }); !errors.Is(err, ErrRemoteFileConflict) {
		t.Fatalf("expected conflict at commit, got %v", err)
	}
	checkRemote("remote edit")
	writeRemote("base")
	for range 2 {
		if err := upload(baseSHA, nil); err != nil {
			t.Fatal(err)
		}
		checkRemote(string(payload))
	}
	if err := box.deleteProjectFile(ctx, nil, ProjectDeleteReq{Path: name, ExpectedSHA256: baseSHA}); !errors.Is(err, ErrRemoteFileConflict) {
		t.Fatalf("expected delete conflict, got %v", err)
	}
	for range 2 {
		if err := box.deleteProjectFile(ctx, nil, ProjectDeleteReq{Path: name, ExpectedSHA256: newSHA}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := upload(transferTargetMissing, nil); err != nil {
			t.Fatal(err)
		}
		checkRemote(string(payload))
	}
	if matches, err := filepath.Glob(filepath.Join(folder, ".assist-project-*")); err != nil || len(matches) != 0 {
		t.Fatalf("staged files not cleaned: %v, %v", matches, err)
	}
}

func TestUploadReplacementRestoresOriginalAfterRenameFailure(t *testing.T) {
	folder := t.TempDir()
	finalPath := filepath.Join(folder, "old.txt")
	if err := os.WriteFile(finalPath, []byte("previous file"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := replaceReceivedFileInRoot(root, "missing.part", "old.txt"); err == nil {
		t.Fatal("expected a failed move")
	}
	restored, err := os.ReadFile(finalPath)
	if err != nil || string(restored) != "previous file" {
		t.Fatalf("the original destination was not restored: %q, %v", restored, err)
	}
}

func TestUploadStopsOnRemoteCommitRejection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	key, err := NewInviteKey()
	if err != nil {
		t.Fatal(err)
	}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	rejection := errors.New("接收目录暂不可写")
	serverReady := make(chan error, 1)
	go func() {
		secured, err := EstablishSecureFrameConnContext(ctx, serverConn, key, false)
		if err == nil {
			server := NewMuxSession(secured, "本机测试")
			server.Start(func(method string, _ json.RawMessage, _ uint64) (any, error) {
				switch method {
				case "transfer.init":
					return TransferInitReply{BlockSize: 16 << 10}, nil
				case "transfer.commit":
					return nil, rejection
				default:
					return nil, errors.New("unexpected RPC")
				}
			}, nil, nil)
		}
		serverReady <- err
	}()
	secured, err := EstablishSecureFrameConnContext(ctx, clientConn, key, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-serverReady; err != nil {
		t.Fatal(err)
	}
	router := NewChunkAckRouter()
	client := NewMuxSession(secured, "本机测试")
	client.Start(nil, nil, router.Dispatch)
	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	_, err = SendFileResilient(ctx, func(_ context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
		attempts++
		if attempt > 0 {
			return nil, nil, errUploadReconnectUnavailable
		}
		return client, router, nil
	}, path, "", nil, nil)
	if attempts != 1 || err == nil || err.Error() != rejection.Error() {
		t.Fatalf("expected rejection after one attempt, got attempts=%d, err=%v", attempts, err)
	}
}

func TestUploadCommitAndReceiverShutdownComplete(t *testing.T) {
	ctx := context.Background()
	folder := t.TempDir()
	box, err := OpenFSBox(false, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	sum := sha256.Sum256(nil)
	for iteration := range 12 {
		receiver := NewTransferReceiver(box, nil, nil)
		tid := [16]byte{byte(iteration)}
		initReq := TransferInitReq{
			TransferID: tid, FileName: "empty.txt", BlockSize: 16 << 10, Fingerprint: "sample",
		}
		if _, err := receiver.HandleInitWithSession(nil, initReq); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		finished := make(chan struct{}, 2)
		go func() {
			<-start
			_, _ = receiver.HandleCommitWithContext(ctx, nil, TransferCommitReq{TransferID: tid, TotalSHA256: hex.EncodeToString(sum[:])})
			finished <- struct{}{}
		}()
		go func() {
			<-start
			receiver.CloseAll()
			finished <- struct{}{}
		}()
		close(start)
		timeout := time.NewTimer(2 * time.Second)
		for range 2 {
			select {
			case <-finished:
			case <-timeout.C:
				t.Fatal("commit and shutdown did not both finish")
			}
		}
		timeout.Stop()
	}
}

func TestTransferReceiverRejectsMalformedChunkCountsAndOffsets(t *testing.T) {
	folder := t.TempDir()
	box, err := OpenFSBox(false, folder)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	receiver := NewTransferReceiver(box, nil, nil)
	defer receiver.CloseAll()

	if _, err := receiver.HandleInitWithSession(nil, TransferInitReq{
		TransferID:  [16]byte{9},
		FileName:    "bomb.bin",
		FileSize:    1024,
		BlockSize:   16 << 10,
		TotalChunks: 0xFFFFFFFF,
		Fingerprint: "bomb",
	}); err == nil {
		t.Fatal("expected oversized TotalChunks to be rejected")
	}

	if _, err := receiver.HandleInitWithSession(nil, TransferInitReq{
		TransferID:  [16]byte{10},
		FileName:    "tiny.bin",
		FileSize:    16,
		BlockSize:   16 << 10,
		TotalChunks: 1,
		Fingerprint: "tiny",
	}); err != nil {
		t.Fatal(err)
	}
	badOffsetAck := receiver.HandleChunk(ChunkFrame{
		TransferID: [16]byte{10},
		Index:      0,
		Offset:     1 << 30,
		RawLen:     16,
		Data:       make([]byte, 16),
	})
	if badOffsetAck.OK {
		t.Fatal("expected chunk with forged sparse offset to be rejected")
	}
	badRawLenAck := receiver.HandleChunk(ChunkFrame{
		TransferID: [16]byte{10},
		Index:      0,
		Offset:     0,
		RawLen:     1 << 20,
		Compressed: true,
		Data:       []byte{0x01, 0x02},
	})
	if badRawLenAck.OK {
		t.Fatal("expected chunk with forged decompression length to be rejected")
	}
}
