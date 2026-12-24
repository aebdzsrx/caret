// Zero-copy pooled flate chunked sender with bitmap resume support.
package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var errUploadReconnectUnavailable = errors.New("当前会话无法自动重连，请恢复连接后重新上传")

// flateWriterPool 池化复用 ~700 KiB 的 flate.Writer 字典结构，消除大文件高速分块传输时的数 GiB 堆内存 GC 抖动。
var flateWriterPool = sync.Pool{
	New: func() any {
		zw, err := flate.NewWriter(io.Discard, flate.BestSpeed)
		if err != nil {
			return nil
		}
		return zw
	},
}

// TransferProgress 实时传输指标快照（用于终端进度条与 AI 状态回报）。
type TransferProgress struct {
	LeaseUntil    time.Time `json:"-"`
	FileName      string
	AckedBytes    int64
	TotalBytes    int64
	SpeedBps      float64
	DoneChunks    uint32
	TotalChunks   uint32
	Retransmits   uint32
	ResumedChunks uint32
	Transport     string
	Stage         string
}

// ComputeQuickFingerprint 采样文件多点各 64 KiB + 文件大小与修改时间，2ms 内生成确定性指纹与 TransferID，杜绝定长文件原地改块碰撞。
func ComputeQuickFingerprint(f *os.File, fileName string, size int64) ([16]byte, string, error) {
	h := sha256.New()
	var numBuf [8]byte
	binary.BigEndian.PutUint64(numBuf[:], uint64(size))
	h.Write([]byte(filepath.Base(fileName)))
	h.Write(numBuf[:])
	if st, err := f.Stat(); err == nil {
		binary.BigEndian.PutUint64(numBuf[:], uint64(st.ModTime().UTC().UnixNano()))
		h.Write(numBuf[:])
	}

	const sampleWindow = 64 * 1024
	sample := make([]byte, sampleWindow)
	offsets := []int64{0}
	if size > 2*sampleWindow {
		offsets = append(offsets, size/4, size/2, (size*3)/4, size-sampleWindow)
	}
	lastOff := int64(-1)
	for _, off := range offsets {
		if off < 0 || off == lastOff {
			continue
		}
		lastOff = off
		n, err := f.ReadAt(sample, off)
		if n > 0 {
			h.Write(sample[:n])
		}
		if err != nil && err != io.EOF {
			return [16]byte{}, "", err
		}
	}
	sum := h.Sum(nil)
	var tid [16]byte
	copy(tid[:], sum[:16])
	return tid, hex.EncodeToString(sum), nil
}

func chooseOptimalBlockSize(fileSize int64, kind TransportKind) int {
	if kind == TransportMQTTBus {
		return 64 * 1024
	}
	switch {
	case fileSize < 16<<20:
		return 256 * 1024
	case fileSize < 512<<20:
		return 512 * 1024
	default:
		return 1 << 20 // >= 512 MiB 使用 1 MiB 块 × 并发滑窗跑满带宽
	}
}

func chooseWindowConcurrency(kind TransportKind) int {
	switch kind {
	case TransportMQTTBus:
		return 3
	case TransportTunnel, TransportRelay:
		return 8
	default:
		return 12
	}
}

func maybeCompressBlock(raw []byte, skipCompress bool) ([]byte, bool) {
	if skipCompress || len(raw) < 1024 {
		return raw, false
	}
	var buf bytes.Buffer
	var zw *flate.Writer
	if pooled := flateWriterPool.Get(); pooled != nil {
		zw = pooled.(*flate.Writer)
		zw.Reset(&buf)
	} else {
		var err error
		zw, err = flate.NewWriter(&buf, flate.BestSpeed)
		if err != nil {
			return raw, false
		}
	}
	_, wErr := zw.Write(raw)
	cErr := zw.Close()
	zw.Reset(io.Discard)
	flateWriterPool.Put(zw)
	if wErr != nil || cErr != nil {
		return raw, false
	}
	if buf.Len() < len(raw)*90/100 {
		return buf.Bytes(), true
	}
	return raw, false
}

func isLikelyCompressedExt(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".mp4", ".mkv", ".avi", ".mov", ".mp3", ".flac", ".jpg", ".jpeg", ".png", ".webp", ".gif", ".pdf":
		return true
	}
	return false
}

// ChunkAckRouter 在发送端把 MuxSession 收到的异步 ChunkAck 分发给当前传输流水线。
type ChunkAckRouter struct {
	mu        sync.RWMutex
	listeners map[[16]byte]func(ChunkAck)
}

func NewChunkAckRouter() *ChunkAckRouter {
	return &ChunkAckRouter{listeners: make(map[[16]byte]func(ChunkAck))}
}

func (r *ChunkAckRouter) Dispatch(ack ChunkAck) {
	r.mu.RLock()
	fn := r.listeners[ack.TransferID]
	r.mu.RUnlock()
	if fn != nil {
		fn(ack)
	}
}

func (r *ChunkAckRouter) Register(tid [16]byte, fn func(ChunkAck)) {
	r.mu.Lock()
	r.listeners[tid] = fn
	r.mu.Unlock()
}

func (r *ChunkAckRouter) Unregister(tid [16]byte) {
	r.mu.Lock()
	delete(r.listeners, tid)
	r.mu.Unlock()
}

// SendFileResilient 执行支持自动断线重连、位图断点续传、块级重传与整文件终极 SHA-256 校验的大文件发送。
func SendFileResilient(
	ctx context.Context,
	getSession func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
	localFilePath string,
	remoteDestPath string,
	onProgress func(TransferProgress),
	onNote func(string),
) (TransferCommitReply, error) {
	return sendFile(ctx, getSession, CleanUserPath(localFilePath), remoteDestPath, "", "", onProgress, onNote)
}

// SendFileGuarded 在接收端校验项目基线后写回文件。空的远端哈希表示新增文件。
func SendFileGuarded(
	ctx context.Context,
	getSession func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
	localFilePath, remoteDestPath, expectedRemoteSHA, expectedLocalSHA string,
	onProgress func(TransferProgress), onNote func(string),
) (TransferCommitReply, error) {
	if expectedRemoteSHA == "" {
		expectedRemoteSHA = transferTargetMissing
	} else if !validTransferSHA(expectedRemoteSHA) {
		return TransferCommitReply{}, errors.New("远端基线 SHA-256 无效")
	}
	if expectedLocalSHA != "" && !validTransferSHA(expectedLocalSHA) {
		return TransferCommitReply{}, errors.New("本机预览 SHA-256 无效")
	}
	return sendFile(ctx, getSession, localFilePath, remoteDestPath, strings.ToLower(expectedRemoteSHA), expectedLocalSHA, onProgress, onNote)
}

func sendFile(
	ctx context.Context,
	getSession func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
	localFilePath, remoteDestPath, targetSHA, expectedLocalSHA string,
	onProgress func(TransferProgress), onNote func(string),
) (TransferCommitReply, error) {
	f, err := os.Open(localFilePath)
	if err != nil {
		return TransferCommitReply{}, fmt.Errorf("无法打开本地待发送文件：%w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return TransferCommitReply{}, errors.New("待发送目标必须是普通文件")
	}
	fileSize := st.Size()
	fileName := filepath.Base(localFilePath)
	tid, fp, err := ComputeQuickFingerprint(f, fileName, fileSize)
	if err != nil {
		return TransferCommitReply{}, err
	}
	skipCompress := isLikelyCompressedExt(fileName)

	var totalRetransmits atomic.Uint32
	var commitSHA string
	if targetSHA == "" && expectedLocalSHA != "" {
		commitSHA = expectedLocalSHA
	}
	var responseTimeouts int
	var lastSess *MuxSession
	var jobInitialized atomic.Bool
	completed := false
	preserveUncertainCommit := false

	defer func() {
		if !completed && !preserveUncertainCommit && jobInitialized.Load() && lastSess != nil && !isSessionClosed(lastSess) && lastSess.PeerHasCap(CapAbortV1) {
			abortCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = lastSess.CallContext(abortCtx, "transfer.abort", TransferAbortReq{TransferID: tid}, nil, 2*time.Second, nil)
			cancel()
		}
	}()

	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return TransferCommitReply{}, ctx.Err()
		}
		sess, router, sErr := getSession(ctx, attempt)
		if sErr != nil {
			if ctx.Err() != nil {
				return TransferCommitReply{}, ctx.Err()
			}
			if errors.Is(sErr, ErrTransferReconnectDenied) || errors.Is(sErr, errUploadReconnectUnavailable) {
				return TransferCommitReply{}, sErr
			}
			if onNote != nil {
				onNote(fmt.Sprintf("重新连接失败（%v），正在重试...", sErr))
			}
			select {
			case <-ctx.Done():
				return TransferCommitReply{}, ctx.Err()
			case <-time.After(1200 * time.Millisecond):
			}
			continue
		}
		lastSess = sess
		if targetSHA != "" && !sess.PeerHasCap(CapUploadGuardV1) {
			return TransferCommitReply{}, errors.New("对端版本不支持带冲突检查的项目回传")
		}

		reply, retryable, runErr := sendAttemptOnce(
			ctx, sess, router, f, tid, fp, fileName, remoteDestPath,
			fileSize, uint32(st.Mode().Perm()), skipCompress, targetSHA, expectedLocalSHA, &commitSHA, &totalRetransmits, &jobInitialized, onProgress,
		)
		if runErr == nil {
			completed = true
			return reply, nil
		}
		if !retryable || ctx.Err() != nil {
			return TransferCommitReply{}, ProjectTransferError(runErr)
		}
		if errors.Is(runErr, errRPCResponseTimeout) {
			responseTimeouts++
			if responseTimeouts > 1 {
				preserveUncertainCommit = commitSHA != ""
				return TransferCommitReply{}, fmt.Errorf("上传确认连续超时，请确认接收端保存结果后再重试：%w", runErr)
			}
		}
		go sess.ForceClose(fmt.Errorf("上传链路中断重连：%w", runErr))
		if onNote != nil {
			onNote(fmt.Sprintf("检测到弱网抖动或链路中断（%v），正在自动重连并从已落盘分块继续...", runErr))
		}
		select {
		case <-ctx.Done():
			return TransferCommitReply{}, ctx.Err()
		case <-time.After(1200 * time.Millisecond):
		}
	}
}

func sendAttemptOnce(
	ctx context.Context,
	sess *MuxSession,
	router *ChunkAckRouter,
	f *os.File,
	tid [16]byte,
	fp string,
	fileName string,
	remoteDestPath string,
	fileSize int64,
	fileMode uint32,
	skipCompress bool,
	targetSHA, expectedLocalSHA string,
	commitSHA *string,
	totalRetransmits *atomic.Uint32,
	jobInitialized *atomic.Bool,
	onProgress func(TransferProgress),
) (TransferCommitReply, bool, error) {
	preferredBlock := chooseOptimalBlockSize(fileSize, sess.Kind())
	var totalChunks uint32
	if fileSize > 0 {
		totalChunks = uint32((fileSize + int64(preferredBlock) - 1) / int64(preferredBlock))
	}

	commitTimeout := downloadHashTimeout(fileSize)
	initTimeout := 25 * time.Second
	if *commitSHA != "" {
		// 重连时上一会话的提交可能仍在核验同一文件。
		initTimeout = commitTimeout
	}
	var initReply TransferInitReply
	err := sess.CallContext(ctx, "transfer.init", TransferInitReq{
		TransferID:  tid,
		FileName:    fileName,
		DestRelPath: remoteDestPath,
		FileSize:    fileSize,
		BlockSize:   preferredBlock,
		TotalChunks: totalChunks,
		FileMode:    fileMode,
		Fingerprint: fp,
		CommitSHA:   *commitSHA,
		TargetSHA:   targetSHA,
	}, &initReply, initTimeout, nil)
	if err != nil {
		return TransferCommitReply{}, uploadRPCNeedsReconnect(sess, err), err
	}
	if initReply.Committed != nil {
		if *commitSHA == "" || initReply.Committed.Size != fileSize || !stringsEqualFoldHex(initReply.Committed.VerifiedSHA, *commitSHA) {
			return TransferCommitReply{}, false, errors.New("接收端上传完成回执与待确认传输不一致")
		}
		return *initReply.Committed, false, nil
	}
	jobInitialized.Store(true)

	// 采用接收端确认的块大小（兼容跨会话断点续传）
	blockSize := initReply.BlockSize
	totalChunks = initReply.TotalChunks
	bitmap := initReply.DoneBitmap
	resumedChunks := initReply.DoneChunks

	var ackedBytes atomic.Int64
	var doneChunks atomic.Uint32
	doneChunks.Store(resumedChunks)
	for idx := uint32(0); idx < totalChunks; idx++ {
		if hasBit(bitmap, idx) {
			ackedBytes.Add(chunkLenAt(fileSize, blockSize, idx))
		}
	}

	startTime := time.Now()
	baseBytes := ackedBytes.Load()

	// 组装异步 ACK 等待表与滑窗并发发送器
	var waitMu sync.Mutex
	waiters := make(map[uint32]chan ChunkAck)
	router.Register(tid, func(ack ChunkAck) {
		waitMu.Lock()
		ch := waiters[ack.Index]
		waitMu.Unlock()
		if ch != nil {
			select {
			case ch <- ack:
			default:
			}
		}
	})
	defer router.Unregister(tid)

	if totalChunks > 0 {
		win := chooseWindowConcurrency(sess.Kind())
		sem := make(chan struct{}, win)
		errCh := make(chan error, 1)
		var wg sync.WaitGroup

		// 进度刷新协程（采用 EWMA 实时速率，灵敏反映链路波动）
		stopProg := make(chan struct{})
		if onProgress != nil {
			go func() {
				tk := time.NewTicker(250 * time.Millisecond)
				defer tk.Stop()
				prevBytes := baseBytes
				prevTime := startTime
				var ewmaSpd float64
				for {
					select {
					case <-stopProg:
						return
					case now := <-tk.C:
						cur := ackedBytes.Load()
						dt := now.Sub(prevTime).Seconds()
						if dt >= 0.1 && cur >= prevBytes {
							inst := float64(cur-prevBytes) / dt
							if ewmaSpd == 0 {
								ewmaSpd = inst
							} else {
								ewmaSpd = 0.35*inst + 0.65*ewmaSpd
							}
							prevBytes = cur
							prevTime = now
						}
						onProgress(TransferProgress{
							FileName:      fileName,
							AckedBytes:    cur,
							TotalBytes:    fileSize,
							SpeedBps:      ewmaSpd,
							DoneChunks:    doneChunks.Load(),
							TotalChunks:   totalChunks,
							Retransmits:   totalRetransmits.Load(),
							ResumedChunks: resumedChunks,
							Transport:     sess.TransportDesc(),
						})
					}
				}
			}()
		}

		for idx := uint32(0); idx < totalChunks; idx++ {
			if hasBit(bitmap, idx) {
				continue
			}
			select {
			case err := <-errCh:
				close(stopProg)
				wg.Wait()
				return TransferCommitReply{}, true, err
			case <-ctx.Done():
				close(stopProg)
				wg.Wait()
				return TransferCommitReply{}, false, ctx.Err()
			case <-sess.Done():
				close(stopProg)
				wg.Wait()
				return TransferCommitReply{}, true, sess.CloseErr()
			case sem <- struct{}{}:
			}

			chunkIdx := idx
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()

				off := int64(chunkIdx) * int64(blockSize)
				clen := int(chunkLenAt(fileSize, blockSize, chunkIdx))
				raw := make([]byte, clen)
				n, rErr := f.ReadAt(raw, off)
				if (rErr != nil && rErr != io.EOF) || n != clen {
					select {
					case errCh <- errors.New("读取本地文件块失败"):
					default:
					}
					return
				}
				sum := sha256.Sum256(raw)
				wireData, compressed := maybeCompressBlock(raw, skipCompress)

				// 单块最多本地重试 4 次（处理弱网偶发超时或校验错），仍失败则交由外层断线重连
				for retry := 0; retry < 4; retry++ {
					if retry > 0 {
						totalRetransmits.Add(1)
					}
					ackCh := make(chan ChunkAck, 1)
					waitMu.Lock()
					waiters[chunkIdx] = ackCh
					waitMu.Unlock()

					pushErr := sess.PushChunkContext(ctx, ChunkFrame{
						TransferID: tid,
						Index:      chunkIdx,
						Offset:     off,
						RawLen:     uint32(clen),
						Compressed: compressed,
						SHA256:     sum,
						Data:       wireData,
					})
					if pushErr != nil {
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						select {
						case errCh <- pushErr:
						default:
						}
						return
					}

					t := time.NewTimer(18 * time.Second)
					select {
					case ack := <-ackCh:
						t.Stop()
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						if ack.OK {
							ackedBytes.Add(int64(clen))
							doneChunks.Add(1)
							return
						}
						if strings.Contains(ack.Error, "磁盘写入失败") {
							select {
							case errCh <- errors.New(ack.Error):
							default:
							}
							return
						}
					case <-t.C:
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
					case <-sess.Done():
						t.Stop()
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						select {
						case errCh <- sess.CloseErr():
						default:
						}
						return
					case <-ctx.Done():
						t.Stop()
						return
					}
				}
				select {
				case errCh <- errors.New("弱网连续分块确认超时"):
				default:
				}
			}()
		}

		wg.Wait()
		close(stopProg)
		select {
		case err := <-errCh:
			if strings.Contains(err.Error(), "磁盘写入失败") || strings.Contains(err.Error(), "读取本地") {
				return TransferCommitReply{}, false, err
			}
			return TransferCommitReply{}, true, err
		default:
		}
	}

	dt := time.Since(startTime).Seconds()
	avgSpd := 0.0
	if dt > 0.01 && fileSize >= baseBytes {
		avgSpd = float64(fileSize-baseBytes) / dt
	}
	if onProgress != nil {
		onProgress(TransferProgress{
			FileName:      fileName,
			AckedBytes:    fileSize,
			TotalBytes:    fileSize,
			SpeedBps:      avgSpd,
			DoneChunks:    totalChunks,
			TotalChunks:   totalChunks,
			Retransmits:   totalRetransmits.Load(),
			ResumedChunks: resumedChunks,
			Transport:     sess.TransportDesc(),
			Stage:         "正在核验整文件 SHA-256...",
		})
	}

	if err := ctx.Err(); err != nil {
		return TransferCommitReply{}, false, err
	}
	// 计算发送端全文件 SHA-256 并请求对端核验落盘。
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return TransferCommitReply{}, false, err
	}
	hbCtx, stopHB := context.WithCancel(ctx)
	if sess.PeerHasCap(CapAbortV1) {
		go func() {
			tk := time.NewTicker(15 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-hbCtx.Done():
					return
				case <-sess.Done():
					return
				case <-tk.C:
					_ = sess.CallContext(hbCtx, "transfer.heartbeat", TransferHeartbeatReq{TransferID: tid}, nil, 8*time.Second, nil)
				}
			}
		}()
	}
	source := io.LimitReader(f, fileSize)
	if onProgress != nil && fileSize >= 8<<20 {
		source = withHashProgress(source, fileSize, "发送校验 SHA-256", func(line string) {
			onProgress(TransferProgress{FileName: fileName, AckedBytes: fileSize, TotalBytes: fileSize, DoneChunks: totalChunks, TotalChunks: totalChunks, Stage: line})
		})
	}
	totalHex, err := hashDownloadFile(ctx, sess.Done(), source)
	stopHB()
	if err != nil {
		if ctx.Err() != nil {
			return TransferCommitReply{}, false, ctx.Err()
		}
		if isSessionClosed(sess) {
			return TransferCommitReply{}, true, sess.CloseErr()
		}
		return TransferCommitReply{}, false, err
	}
	if expectedLocalSHA != "" {
		current, err := f.Stat()
		if err != nil {
			return TransferCommitReply{}, false, err
		}
		if current.Size() != fileSize || !stringsEqualFoldHex(totalHex, expectedLocalSHA) {
			return TransferCommitReply{}, false, errors.New("本机文件在预览后发生变化，请重新预览")
		}
	}
	*commitSHA = totalHex

	var commitReply TransferCommitReply
	if err := sess.CallContext(ctx, "transfer.commit", TransferCommitReq{
		TransferID:  tid,
		TotalSHA256: totalHex,
	}, &commitReply, commitTimeout, nil); err != nil {
		return TransferCommitReply{}, uploadRPCNeedsReconnect(sess, err), err
	}
	if commitReply.Size != fileSize || !stringsEqualFoldHex(commitReply.VerifiedSHA, totalHex) {
		return TransferCommitReply{}, false, errors.New("接收端上传完成回执与已发送文件不一致")
	}
	return commitReply, false, nil
}

func uploadRPCNeedsReconnect(sess *MuxSession, err error) bool {
	var remoteErr *rpcRemoteError
	if errors.As(err, &remoteErr) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if IsNotSentError(err) {
		return true
	}
	var sendErr *rpcSendError
	if errors.As(err, &sendErr) || errors.Is(err, errRPCResponseTimeout) {
		return true
	}
	if sess != nil {
		select {
		case <-sess.Done():
			return true
		default:
		}
	}
	return false
}

func chunkLenAt(fileSize int64, blockSize int, idx uint32) int64 {
	off := int64(idx) * int64(blockSize)
	rem := fileSize - off
	if rem > int64(blockSize) {
		return int64(blockSize)
	}
	if rem < 0 {
		return 0
	}
	return rem
}

func FormatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
