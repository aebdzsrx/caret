package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func newDownloadV2TestSession(t testing.TB, handler func(*MuxSession, string, json.RawMessage) (any, error)) *MuxSession {
	t.Helper()
	client, server := net.Pipe()
	newFrame := func(conn net.Conn) *SecureFrameConn {
		key := make([]byte, 32)
		aead, err := newAESGCM(key)
		if err != nil {
			t.Fatal(err)
		}
		return &SecureFrameConn{raw: conn, sendAEAD: aead, recvAEAD: aead}
	}
	peer := NewMuxSession(newFrame(server), "本机下载回归")
	sess := NewMuxSession(newFrame(client), "本机下载回归")
	sess.SetPeerCapabilities(LocalCapabilities())
	sess.SetPullDataHandler(dispatchPullDataFrame)
	peer.Start(func(method string, body json.RawMessage, _ uint64) (any, error) {
		return handler(peer, method, body)
	}, nil, nil)
	sess.Start(nil, nil, nil)
	t.Cleanup(func() {
		sess.shutdown(nil)
		peer.shutdown(nil)
	})
	return sess
}

func TestDownloadV2RetainsVerifiedPrefixAndResetsOnFingerprintChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	const blockSize = 64 * 1024
	payload := bytes.Repeat([]byte("pullv2-block-data-"), (4*blockSize)/len("pullv2-block-data-")+1)
	sum := sha256.Sum256(payload)
	dest := filepath.Join(t.TempDir(), "download.bin")

	var failSecondBlock atomic.Bool
	failSecondBlock.Store(true)
	currentFP := "fp-v1"
	currentPayload := payload
	currentSum := sum

	var requestedStarts []int64
	dlID := [16]byte{7, 7, 7}

	sess := newDownloadV2TestSession(t, func(peer *MuxSession, method string, body json.RawMessage) (any, error) {
		switch method {
		case "download.init":
			return DownloadInitReply{
				DownloadID:  dlID,
				FileName:    "download.bin",
				FileSize:    int64(len(currentPayload)),
				BlockSize:   blockSize,
				Fingerprint: currentFP,
			}, nil
		case "download.stream":
			var req DownloadStreamReq
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
			requestedStarts = append(requestedStarts, req.StartOffset)
			off := req.StartOffset
			sent := 0
			for i := 0; i < req.BlockCount && off < int64(len(currentPayload)); i++ {
				if off == blockSize && failSecondBlock.Load() {
					return nil, errors.New("模拟第2块传输中断")
				}
				end := min(off+int64(blockSize), int64(len(currentPayload)))
				chunk := append([]byte(nil), currentPayload[off:end]...)
				if err := peer.PushPullData(ctx, PullDataFrame{
					DownloadID: req.DownloadID,
					Index:      uint32(off / blockSize),
					Offset:     off,
					RawLen:     uint32(len(chunk)),
					SHA256:     sha256.Sum256(chunk),
					Data:       chunk,
				}); err != nil {
					return nil, err
				}
				off = end
				sent++
			}
			return DownloadStreamReply{SentBlocks: sent}, nil
		case "download.finish":
			return DownloadFinishReply{SHA256: hex.EncodeToString(currentSum[:])}, nil
		case "download.abort":
			return map[string]bool{"ok": true}, nil
		}
		return nil, errors.New("意外的下载 RPC: " + method)
	})

	if _, err := DownloadRemoteFile(ctx, sess, "download.bin", dest, nil); err == nil {
		t.Fatal("expected stream error on 2nd block")
	}
	part, err := os.ReadFile(dest + ".assist.part")
	if err != nil || !bytes.Equal(part, payload[:blockSize]) {
		t.Fatalf("expected verified 1st block prefix in .part, got len=%d err=%v", len(part), err)
	}

	// 恢复正常续传：必须从第 2 块（offset == blockSize）续拉，且报告核验阶段进度
	failSecondBlock.Store(false)
	sawVerifyStage := false
	if _, err := DownloadRemoteFile(ctx, sess, "download.bin", dest, func(p TransferProgress) {
		if p.Stage != "" {
			sawVerifyStage = true
		}
	}); err != nil {
		t.Fatalf("resume failed: %v", err)
	}
	if !sawVerifyStage {
		t.Fatal("expected Stage progress notification during final SHA-256 verification")
	}
	if len(requestedStarts) < 2 || requestedStarts[len(requestedStarts)-1] != blockSize {
		t.Fatalf("expected resume StartOffset=%d, got %v", blockSize, requestedStarts)
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("resumed file mismatch: len=%d err=%v", len(got), err)
	}

	// 验证远端文件轮转（指纹变化）时不会把旧 .assist.part 错误拼入新文件
	if err := os.WriteFile(dest+".assist.part", bytes.Repeat([]byte("OLD"), blockSize/3+10)[:blockSize], 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(dest+".assist.dl.json", []byte(`{"fingerprint":"stale-fp","file_size":`+jsonNumber(len(payload))+`}`), 0600)
	currentFP = "fp-v2-rotated"
	newPayload := bytes.Repeat([]byte("NEW-ROTATED-LOG-"), (3*blockSize)/16+5)
	currentPayload = newPayload
	currentSum = sha256.Sum256(newPayload)

	if _, err := DownloadRemoteFile(ctx, sess, "download.bin", dest, nil); err != nil {
		t.Fatalf("download after remote file rotation failed: %v", err)
	}
	gotNew, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotNew, newPayload) {
		t.Fatal("expected fingerprint mismatch to reset .part and download clean new file")
	}
}

func jsonNumber(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestDownloadVerificationFailurePreservesSessionAndReleasesManagerSlots(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	payload := []byte("already downloaded pull_v2 payload")
	sum := sha256.Sum256(payload)
	dest := filepath.Join(t.TempDir(), "download.bin")
	part := dest + ".assist.part"
	if err := os.WriteFile(part, payload, 0600); err != nil {
		t.Fatal(err)
	}

	var verifications atomic.Int32
	sess := newDownloadV2TestSession(t, func(_ *MuxSession, method string, _ json.RawMessage) (any, error) {
		switch method {
		case "download.init":
			return DownloadInitReply{
				DownloadID: [16]byte{9, 9},
				FileName:   "download.bin",
				FileSize:   int64(len(payload)),
				BlockSize:  64 * 1024,
			}, nil
		case "download.finish":
			if verifications.Add(1) == 1 {
				return nil, errors.New(errRPCResponseTimeout.Error())
			}
			return DownloadFinishReply{SHA256: hex.EncodeToString(sum[:])}, nil
		case "download.abort":
			return map[string]bool{"ok": true}, nil
		}
		return nil, errors.New("完整临时文件续传不应重新请求数据块")
	})

	getSession := func(_ context.Context, attempt int) (*MuxSession, error) {
		if attempt > 0 {
			t.Error("远端 RPC 错误不应触发会话重连")
			return nil, ErrTransferReconnectDenied
		}
		return sess, nil
	}
	var remoteErr *rpcRemoteError
	if _, err := DownloadRemoteFileResilient(ctx, getSession, "download.bin", dest, nil); !errors.As(err, &remoteErr) {
		t.Fatalf("unexpected verification error: %v", err)
	}
	if isDownloadSessionUnavailable(sess, errDownloadHashTimeout) {
		t.Fatal("hash timeout should not mark session unavailable")
	}
	if !isDownloadSessionUnavailable(sess, errRPCResponseTimeout) {
		t.Fatal("response timeout must allow resilient retry")
	}
	if isSessionClosed(sess) {
		t.Fatal("session was unexpectedly closed")
	}
	if _, err := DownloadRemoteFileResilient(ctx, getSession, "download.bin", dest, nil); err != nil {
		t.Fatal(err)
	}

	// 验证 DownloadManager.HandleFinish 在取消/失败时仍立即释放句柄与并发槽位（不再占死 4 槽位 2 小时）
	dirB := t.TempDir()
	targetFile := filepath.Join(dirB, "slot.bin")
	if err := os.WriteFile(targetFile, payload, 0644); err != nil {
		t.Fatal(err)
	}
	box, err := OpenFSBox(false, dirB)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	dm := NewDownloadManager(box, nil)
	defer dm.CloseAll()

	for i := 0; i < maxConcurrentDownloadsPerSession+2; i++ {
		initRep, err := dm.HandleInit(sess, DownloadInitReq{Path: "slot.bin"})
		if err != nil {
			t.Fatalf("iteration %d HandleInit failed (handle slot leaked!): %v", i, err)
		}
		canceledCtx, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		if _, err := dm.HandleFinish(canceledCtx, sess, DownloadFinishReq{DownloadID: initRep.DownloadID}); err == nil {
			t.Fatal("expected canceled HandleFinish to fail")
		}
	}
	// 句柄已全部关闭，Windows 下删除与移动父目录必须畅通无阻
	if err := box.Delete("slot.bin", false); err != nil {
		t.Fatalf("delete after failed HandleFinish blocked by leaked handle: %v", err)
	}
}
