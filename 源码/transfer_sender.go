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

var compressBufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

var chunkReadBufPool sync.Pool

func borrowChunkReadBuf(clen, blockSize int) (*[]byte, []byte) {
	if pooled := chunkReadBufPool.Get(); pooled != nil {
		bp := pooled.(*[]byte)
		if cap(*bp) >= clen {
			return bp, (*bp)[:clen]
		}
	}
	b := make([]byte, max(clen, blockSize))
	return &b, b[:clen]
}

func returnChunkReadBuf(bp *[]byte) {
	if bp != nil && cap(*bp) <= MaxFrameChunkCap() {
		chunkReadBufPool.Put(bp)
	}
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
		offsets = append(offsets, size/4, size/2, (size*3)/4)
	}
	if size > sampleWindow {
		offsets = append(offsets, size-sampleWindow)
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
	if kind == TransportTunnel || kind == TransportRelay {
		if fileSize < 64<<20 {
			return 256 * 1024
		}
		return 512 * 1024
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

type aimdWindow struct {
	mu         sync.Mutex
	cond       *sync.Cond
	curWin     int
	minWin     int
	maxWin     int
	inFlight   int
	ackStreak  int
	closed     bool
	ewmaNs     int64
	minTimeout time.Duration
	maxTimeout time.Duration
}

func newAIMDWindow(kind TransportKind) *aimdWindow {
	minW, initW, maxW := 1, 8, 16
	minTO := 30 * time.Second
	switch kind {
	case TransportTunnel, TransportRelay:
		minW, initW, maxW = 1, 6, 12
	case TransportMQTTBus:
		minW, initW, maxW = 1, 2, 4
		minTO = 45 * time.Second
	}
	w := &aimdWindow{
		curWin:     initW,
		minWin:     minW,
		maxWin:     maxW,
		minTimeout: minTO,
		maxTimeout: 120 * time.Second,
	}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *aimdWindow) Close() {
	w.mu.Lock()
	w.closed = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *aimdWindow) IsClosed() bool {
	w.mu.Lock()
	closed := w.closed
	w.mu.Unlock()
	return closed
}

func (w *aimdWindow) Acquire() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for !w.closed && w.inFlight >= w.curWin {
		w.cond.Wait()
	}
	if w.closed {
		return false
	}
	w.inFlight++
	return true
}

func (w *aimdWindow) Release() {
	w.mu.Lock()
	if w.inFlight > 0 {
		w.inFlight--
	}
	w.cond.Broadcast()
	w.mu.Unlock()
}

func (w *aimdWindow) OnAck(rtt time.Duration) {
	w.mu.Lock()
	if ns := rtt.Nanoseconds(); ns > 0 {
		if w.ewmaNs == 0 {
			w.ewmaNs = ns
		} else {
			w.ewmaNs = (w.ewmaNs*3 + ns) / 4
		}
	}
	w.ackStreak++
	if w.ackStreak >= w.curWin {
		w.ackStreak = 0
		if w.curWin < w.maxWin {
			w.curWin++
			w.cond.Broadcast()
		}
	}
	w.mu.Unlock()
}

func (w *aimdWindow) OnCongestion() {
	w.mu.Lock()
	w.ackStreak = 0
	w.curWin = max(w.minWin, w.curWin/2)
	w.mu.Unlock()
}

func (w *aimdWindow) ChunkTimeout() time.Duration {
	w.mu.Lock()
	ewma := time.Duration(w.ewmaNs)
	w.mu.Unlock()
	to := max(w.minTimeout, 3*ewma)
	if to > w.maxTimeout {
		to = w.maxTimeout
	}
	if to < w.minTimeout {
		to = w.minTimeout
	}
	return to
}

func maybeCompressBlock(raw []byte, skipCompress bool) ([]byte, bool) {
	if skipCompress || len(raw) < 1024 {
		return raw, false
	}
	buf := compressBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer func() {
		if buf.Cap() <= 2<<20 {
			buf.Reset()
			compressBufPool.Put(buf)
		}
	}()
	var zw *flate.Writer
	if pooled := flateWriterPool.Get(); pooled != nil {
		zw = pooled.(*flate.Writer)
		zw.Reset(buf)
	} else {
		var err error
		zw, err = flate.NewWriter(buf, flate.BestSpeed)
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
		out := make([]byte, buf.Len())
		copy(out, buf.Bytes())
		return out, true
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

// SendFileOptions 配置大文件/同步文件的发送目标、基线校验与冲突覆盖策略。
type SendFileOptions struct {
	RemoteDestPath   string
	TargetSHA        string
	ExpectedLocalSHA string
	SyncID           string
	ConflictPolicy   string // "", "create_only", "overwrite_backup", "overwrite"
}

// isNonRetryableTransferErr 判定传输错误是否属于不可通过断线重连恢复的确定性终止条件。
func isNonRetryableTransferErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrRemoteFileConflict) || isFileLockedError(err) {
		return true
	}
	msg := err.Error()
	for _, needle := range []string{
		"磁盘写入失败",
		"磁盘同步失败",
		"无法保存续传进度",
		"空间不足",
		"读取本地",
		fileLockedErrPrefix,
		ErrRemoteFileConflict.Error(),
		"禁止覆盖",
		"目标文件已存在",
		"已按不覆盖策略跳过",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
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
	return SendFileWithOptions(ctx, getSession, CleanUserPath(localFilePath), SendFileOptions{
		RemoteDestPath: remoteDestPath,
	}, onProgress, onNote)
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
	return SendFileWithOptions(ctx, getSession, localFilePath, SendFileOptions{
		RemoteDestPath:   remoteDestPath,
		TargetSHA:        strings.ToLower(expectedRemoteSHA),
		ExpectedLocalSHA: expectedLocalSHA,
	}, onProgress, onNote)
}

func sendFile(
	ctx context.Context,
	getSession func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
	localFilePath, remoteDestPath, targetSHA, expectedLocalSHA string,
	onProgress func(TransferProgress), onNote func(string),
) (TransferCommitReply, error) {
	return SendFileWithOptions(ctx, getSession, localFilePath, SendFileOptions{
		RemoteDestPath:   remoteDestPath,
		TargetSHA:        targetSHA,
		ExpectedLocalSHA: expectedLocalSHA,
	}, onProgress, onNote)
}

// SendFileWithOptions 执行带同步标识、覆盖策略及自适应 AIMD 滑窗的大文件发送。
func SendFileWithOptions(
	ctx context.Context,
	getSession func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error),
	localFilePath string,
	opts SendFileOptions,
	onProgress func(TransferProgress),
	onNote func(string),
) (TransferCommitReply, error) {
	targetSHA := strings.TrimSpace(opts.TargetSHA)
	if targetSHA != "" && targetSHA != transferTargetMissing {
		if !validTransferSHA(targetSHA) {
			return TransferCommitReply{}, errors.New("远端基线 SHA-256 无效")
		}
		targetSHA = strings.ToLower(targetSHA)
	}
	expectedLocalSHA := strings.TrimSpace(opts.ExpectedLocalSHA)
	if expectedLocalSHA != "" && !validTransferSHA(expectedLocalSHA) {
		return TransferCommitReply{}, errors.New("本机预览 SHA-256 无效")
	}
	conflictPolicy := strings.TrimSpace(opts.ConflictPolicy)
	switch conflictPolicy {
	case "", "create_only", "overwrite_backup", "overwrite":
	default:
		return TransferCommitReply{}, fmt.Errorf("不支持的文件覆盖策略：%s", conflictPolicy)
	}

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
			if errors.Is(sErr, ErrTransferReconnectDenied) || errors.Is(sErr, errUploadReconnectUnavailable) || isNonRetryableTransferErr(sErr) {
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

		reply, retryable, madeProgress, runErr := sendAttemptOnce(
			ctx, sess, router, f, tid, fp, fileName, opts.RemoteDestPath,
			fileSize, uint32(st.Mode().Perm()), skipCompress, targetSHA, expectedLocalSHA, opts.SyncID, conflictPolicy, &commitSHA, &totalRetransmits, &jobInitialized, onProgress,
		)
		if runErr == nil {
			completed = true
			return reply, nil
		}
		if madeProgress {
			responseTimeouts = 0
		}
		if !retryable || isNonRetryableTransferErr(runErr) || ctx.Err() != nil {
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
	targetSHA, expectedLocalSHA, syncID, conflictPolicy string,
	commitSHA *string,
	totalRetransmits *atomic.Uint32,
	jobInitialized *atomic.Bool,
	onProgress func(TransferProgress),
) (TransferCommitReply, bool, bool, error) {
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
		TransferID:     tid,
		FileName:       fileName,
		DestRelPath:    remoteDestPath,
		FileSize:       fileSize,
		BlockSize:      preferredBlock,
		TotalChunks:    totalChunks,
		FileMode:       fileMode,
		Fingerprint:    fp,
		CommitSHA:      *commitSHA,
		TargetSHA:      targetSHA,
		SyncID:         syncID,
		ConflictPolicy: conflictPolicy,
	}, &initReply, initTimeout, nil)
	if err != nil {
		return TransferCommitReply{}, !isNonRetryableTransferErr(err) && uploadRPCNeedsReconnect(sess, err), false, err
	}
	if initReply.Committed != nil {
		if *commitSHA == "" || initReply.Committed.Size != fileSize || !stringsEqualFoldHex(initReply.Committed.VerifiedSHA, *commitSHA) {
			return TransferCommitReply{}, false, false, errors.New("接收端上传完成回执与待确认传输不一致")
		}
		return *initReply.Committed, false, false, nil
	}
	if initReply.BlockSize < 16<<10 || initReply.BlockSize > MaxFrameChunkCap() {
		return TransferCommitReply{}, false, false, fmt.Errorf("接收端返回了无效的分块大小：%d", initReply.BlockSize)
	}
	wantChunks, cErr := expectedChunkTotal(fileSize, initReply.BlockSize)
	if cErr != nil || initReply.TotalChunks != wantChunks {
		return TransferCommitReply{}, false, false, errors.New("接收端返回的分块数量与文件大小不一致")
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

	// 组装异步 ACK 等待表与自适应 AIMD 滑窗并发发送器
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
		win := newAIMDWindow(sess.Kind())
		errCh := make(chan error, 1)
		var errOnce sync.Once
		reportErr := func(e error) {
			errOnce.Do(func() {
				select {
				case errCh <- e:
				default:
				}
				win.Close()
			})
		}

		gateCtx, cancelGate := context.WithCancel(ctx)
		var gateWG sync.WaitGroup
		gateWG.Add(1)
		go func() {
			defer gateWG.Done()
			select {
			case <-gateCtx.Done():
			case <-sess.Done():
			}
			win.Close()
		}()
		defer func() {
			cancelGate()
			gateWG.Wait()
		}()

		var wg sync.WaitGroup

		// 进度刷新协程（采用 EWMA 实时速率，灵敏反映链路波动）
		stopProg := make(chan struct{})
		var stopProgOnce sync.Once
		closeStopProg := func() {
			stopProgOnce.Do(func() { close(stopProg) })
		}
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
				closeStopProg()
				wg.Wait()
				return TransferCommitReply{}, !isNonRetryableTransferErr(err), doneChunks.Load() > resumedChunks, err
			case <-ctx.Done():
				closeStopProg()
				wg.Wait()
				return TransferCommitReply{}, false, doneChunks.Load() > resumedChunks, ctx.Err()
			case <-sess.Done():
				closeStopProg()
				wg.Wait()
				return TransferCommitReply{}, true, doneChunks.Load() > resumedChunks, sess.CloseErr()
			default:
			}
			if !win.Acquire() {
				closeStopProg()
				wg.Wait()
				select {
				case err := <-errCh:
					return TransferCommitReply{}, !isNonRetryableTransferErr(err), doneChunks.Load() > resumedChunks, err
				default:
				}
				if ctx.Err() != nil {
					return TransferCommitReply{}, false, doneChunks.Load() > resumedChunks, ctx.Err()
				}
				return TransferCommitReply{}, true, doneChunks.Load() > resumedChunks, sess.CloseErr()
			}
			select {
			case err := <-errCh:
				win.Release()
				closeStopProg()
				wg.Wait()
				return TransferCommitReply{}, !isNonRetryableTransferErr(err), doneChunks.Load() > resumedChunks, err
			default:
			}

			chunkIdx := idx
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer win.Release()

				off := int64(chunkIdx) * int64(blockSize)
				clen := int(chunkLenAt(fileSize, blockSize, chunkIdx))
				rawBufPtr, raw := borrowChunkReadBuf(clen, blockSize)
				defer returnChunkReadBuf(rawBufPtr)

				n, rErr := f.ReadAt(raw, off)
				if (rErr != nil && rErr != io.EOF) || n != clen {
					reportErr(errors.New("读取本地文件块失败"))
					return
				}
				sum := sha256.Sum256(raw)
				wireData, compressed := maybeCompressBlock(raw, skipCompress)

				// 单块最多本地重试 4 次（处理弱网偶发超时或校验错），仍失败则交由外层断线重连
				for retry := 0; retry < 4; retry++ {
					if win.IsClosed() {
						return
					}
					if retry > 0 {
						totalRetransmits.Add(1)
						backoff := time.Duration(250*retry) * time.Millisecond
						if backoff > 800*time.Millisecond {
							backoff = 800 * time.Millisecond
						}
						bt := time.NewTimer(backoff)
						select {
						case <-bt.C:
						case <-sess.Done():
							bt.Stop()
							reportErr(sess.CloseErr())
							return
						case <-ctx.Done():
							bt.Stop()
							return
						}
					}
					ackCh := make(chan ChunkAck, 1)
					waitMu.Lock()
					waiters[chunkIdx] = ackCh
					waitMu.Unlock()

					attemptStart := time.Now()
					chunkTO := win.ChunkTimeout()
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
						reportErr(pushErr)
						return
					}

					t := time.NewTimer(chunkTO)
					select {
					case ack := <-ackCh:
						t.Stop()
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						if ack.OK {
							win.OnAck(time.Since(attemptStart))
							ackedBytes.Add(int64(clen))
							doneChunks.Add(1)
							return
						}
						ackErr := errors.New(ack.Error)
						if isNonRetryableTransferErr(ackErr) {
							reportErr(ackErr)
							return
						}
						win.OnCongestion()
					case <-t.C:
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						win.OnCongestion()
					case <-sess.Done():
						t.Stop()
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						reportErr(sess.CloseErr())
						return
					case <-ctx.Done():
						t.Stop()
						waitMu.Lock()
						delete(waiters, chunkIdx)
						waitMu.Unlock()
						return
					}
				}
				reportErr(errors.New("弱网连续分块确认超时"))
			}()
		}

		wg.Wait()
		closeStopProg()
		if ctx.Err() != nil {
			return TransferCommitReply{}, false, doneChunks.Load() > resumedChunks, ctx.Err()
		}
		select {
		case err := <-errCh:
			return TransferCommitReply{}, !isNonRetryableTransferErr(err), doneChunks.Load() > resumedChunks, err
		default:
		}
	}

	madeProgress := doneChunks.Load() > resumedChunks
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
		return TransferCommitReply{}, false, madeProgress, err
	}
	// 计算发送端全文件 SHA-256 并请求对端核验落盘。
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return TransferCommitReply{}, false, madeProgress, err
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
			return TransferCommitReply{}, false, madeProgress, ctx.Err()
		}
		if isSessionClosed(sess) {
			return TransferCommitReply{}, true, madeProgress, sess.CloseErr()
		}
		return TransferCommitReply{}, false, madeProgress, err
	}
	if expectedLocalSHA != "" {
		current, err := f.Stat()
		if err != nil {
			return TransferCommitReply{}, false, madeProgress, err
		}
		if current.Size() != fileSize || !stringsEqualFoldHex(totalHex, expectedLocalSHA) {
			return TransferCommitReply{}, false, madeProgress, errors.New("本机文件在预览后发生变化，请重新预览")
		}
	}
	*commitSHA = totalHex

	var commitReply TransferCommitReply
	if err := sess.CallContext(ctx, "transfer.commit", TransferCommitReq{
		TransferID:  tid,
		TotalSHA256: totalHex,
	}, &commitReply, commitTimeout, nil); err != nil {
		return TransferCommitReply{}, !isNonRetryableTransferErr(err) && uploadRPCNeedsReconnect(sess, err), madeProgress, err
	}
	if commitReply.Size != fileSize || !stringsEqualFoldHex(commitReply.VerifiedSHA, totalHex) {
		return TransferCommitReply{}, false, madeProgress, errors.New("接收端上传完成回执与已发送文件不一致")
	}
	return commitReply, false, madeProgress, nil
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
