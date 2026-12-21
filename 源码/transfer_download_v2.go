package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxConcurrentDownloadsPerSession = 4
	downloadReadIdleTimeout          = 60 * time.Second
	pullV2BatchBlocks                = 16
	pullV2RouterQueueCap             = 128
	inlineArchiveMaxBytes            = 2 << 20 // <= 2 MiB 目录归档单次 RPC 内联直传
	archiveChunkMaxBytes             = 1 << 20 // 大目录归档分块大小 1 MiB
	maxArchiveWireBytes              = 2 << 30 // 单次目录归档压缩包体积上限 2 GiB
	archiveIdleTimeout               = 90 * time.Second
)

// ============================================================================
// PullDataFrame 客户端分发路由器（支持并发多下载流零锁争抢、零阻塞 readLoop）
// ============================================================================

type pullDataRouter struct {
	mu        sync.RWMutex
	listeners map[[16]byte]chan PullDataFrame
}

var globalPullRouter = &pullDataRouter{
	listeners: make(map[[16]byte]chan PullDataFrame),
}

func dispatchPullDataFrame(pf PullDataFrame) {
	globalPullRouter.Dispatch(pf)
}

func (r *pullDataRouter) Register(id [16]byte) chan PullDataFrame {
	ch := make(chan PullDataFrame, pullV2RouterQueueCap)
	r.mu.Lock()
	r.listeners[id] = ch
	r.mu.Unlock()
	return ch
}

func (r *pullDataRouter) Unregister(id [16]byte) {
	r.mu.Lock()
	delete(r.listeners, id)
	r.mu.Unlock()
}

func (r *pullDataRouter) Dispatch(pf PullDataFrame) {
	r.mu.RLock()
	ch := r.listeners[pf.DownloadID]
	r.mu.RUnlock()
	if ch == nil {
		return
	}
	select {
	case ch <- pf:
	default:
		// 缓冲扩至 128（8 倍于单批 16 块），极端拥塞溢出时交由下载端原连接单批次重试恢复，绝不阻塞 readLoop。
	}
}

// ============================================================================
// pull_v2 协议请求与响应定义
// ============================================================================

type DownloadInitReq struct {
	Path      string `json:"path"`
	BlockSize int    `json:"block_size,omitempty"`
}

type DownloadInitReply struct {
	DownloadID  [16]byte `json:"dl_id"`
	FileName    string   `json:"file_name"`
	FileSize    int64    `json:"file_size"`
	FileMode    uint32   `json:"file_mode"`
	BlockSize   int      `json:"block_size"`
	Fingerprint string   `json:"fingerprint,omitempty"`
}

type DownloadStreamReq struct {
	DownloadID   [16]byte `json:"dl_id"`
	StartOffset  int64    `json:"start_offset"`
	BlockCount   int      `json:"block_count"`
	SkipCompress bool     `json:"skip_compress,omitempty"`
}

type DownloadStreamReply struct {
	SentBlocks int   `json:"sent_blocks"`
	SentBytes  int64 `json:"sent_bytes"`
}

type DownloadFinishReq struct {
	DownloadID [16]byte `json:"dl_id"`
}

type DownloadFinishReply struct {
	SHA256 string `json:"sha256"`
}

type DownloadAbortReq struct {
	DownloadID [16]byte `json:"dl_id"`
}

type persistedDownloadMeta struct {
	Fingerprint string `json:"fingerprint"`
	FileSize    int64  `json:"file_size"`
}

// ============================================================================
// B 端 DownloadManager：单句柄贯穿读块与终极哈希、4 句柄上限、分阶段空闲回收与结束即关
// ============================================================================

type downloadPhase uint8

const (
	dlPhaseReading downloadPhase = iota
	dlPhaseHashing
)

type activeDownloadHandle struct {
	mu          sync.Mutex
	cond        *sync.Cond
	id          [16]byte
	ownerSess   *MuxSession
	virtPath    string
	fileName    string
	file        *os.File
	initSize    int64
	fileMode    uint32
	blockSize   int
	phase       downloadPhase
	lastActive  time.Time
	inFlightOps int
	aborted     bool
	closed      bool
	abortCh     chan struct{}
	abortOnce   sync.Once
}

func (h *activeDownloadHandle) signalAbort() {
	h.abortOnce.Do(func() {
		close(h.abortCh)
	})
}

type DownloadManager struct {
	mu      sync.Mutex
	box     *FSBox
	audit   *AuditLogger
	handles map[[16]byte]*activeDownloadHandle
	closed  bool
	stopCh  chan struct{}
	stopOne sync.Once
}

func NewDownloadManager(box *FSBox, audit *AuditLogger) *DownloadManager {
	dm := &DownloadManager{
		box:     box,
		audit:   audit,
		handles: make(map[[16]byte]*activeDownloadHandle),
		stopCh:  make(chan struct{}),
	}
	go dm.reapLoop()
	return dm
}

func (dm *DownloadManager) reapLoop() {
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-dm.stopCh:
			return
		case <-tk.C:
			dm.reapExpired(time.Now())
		}
	}
}

func (dm *DownloadManager) reapExpired(now time.Time) {
	var victims []*activeDownloadHandle
	dm.mu.Lock()
	for id, h := range dm.handles {
		h.mu.Lock()
		expired := h.aborted || (h.ownerSess != nil && isSessionClosed(h.ownerSess))
		if !expired {
			budget := downloadReadIdleTimeout
			if h.phase == dlPhaseHashing {
				budget = downloadHashTimeout(h.initSize)
			}
			if now.Sub(h.lastActive) > budget {
				expired = true
			}
		}
		if expired {
			h.aborted = true
			h.signalAbort()
			delete(dm.handles, id)
			victims = append(victims, h)
		}
		h.mu.Unlock()
	}
	dm.mu.Unlock()

	for _, h := range victims {
		dm.drainAndCloseHandle(h)
	}
}

func (dm *DownloadManager) drainAndCloseHandle(h *activeDownloadHandle) {
	h.mu.Lock()
	h.aborted = true
	h.signalAbort()
	for h.inFlightOps > 0 {
		h.cond.Wait()
	}
	if !h.closed && h.file != nil {
		_ = h.file.Close()
		h.file = nil
		h.closed = true
	}
	h.mu.Unlock()
}

// AbortAll 在五步撤销第 3 步调用，立即唤醒并打断所有正在进行的单句柄读块或哈希扫描。
func (dm *DownloadManager) AbortAll() {
	if dm == nil {
		return
	}
	dm.stopOne.Do(func() { close(dm.stopCh) })
	if dm.box != nil {
		dm.box.Abort()
	}
	dm.mu.Lock()
	dm.closed = true
	for _, h := range dm.handles {
		h.signalAbort()
	}
	dm.mu.Unlock()
}

// CloseSession 在某条 MuxSession 断开时立即回收其名下全部下载句柄。
func (dm *DownloadManager) CloseSession(sess *MuxSession) {
	if dm == nil || sess == nil {
		return
	}
	var victims []*activeDownloadHandle
	dm.mu.Lock()
	for id, h := range dm.handles {
		if h.ownerSess == sess {
			h.signalAbort()
			delete(dm.handles, id)
			victims = append(victims, h)
		}
	}
	dm.mu.Unlock()

	for _, h := range victims {
		dm.drainAndCloseHandle(h)
	}
}

// CloseAll 在五步撤销第 5 步（inFlight 排空后）释放全部剩余下载文件句柄。
func (dm *DownloadManager) CloseAll() {
	if dm == nil {
		return
	}
	dm.stopOne.Do(func() { close(dm.stopCh) })
	dm.mu.Lock()
	dm.closed = true
	victims := make([]*activeDownloadHandle, 0, len(dm.handles))
	for id, h := range dm.handles {
		h.signalAbort()
		victims = append(victims, h)
		delete(dm.handles, id)
	}
	dm.mu.Unlock()

	for _, h := range victims {
		dm.drainAndCloseHandle(h)
	}
}

func (dm *DownloadManager) HandleInit(sess *MuxSession, req DownloadInitReq) (DownloadInitReply, error) {
	dm.reapExpired(time.Now())

	dm.mu.Lock()
	if dm.closed || dm.box == nil {
		dm.mu.Unlock()
		return DownloadInitReply{}, errors.New("下载管理器已关闭")
	}
	activeForSess := 0
	for _, h := range dm.handles {
		if h.ownerSess == sess {
			activeForSess++
		}
	}
	if activeForSess >= maxConcurrentDownloadsPerSession {
		dm.mu.Unlock()
		return DownloadInitReply{}, fmt.Errorf("单会话并发下载句柄已达上限 (%d)，请等待当前下载完成后重试", maxConcurrentDownloadsPerSession)
	}
	box := dm.box
	dm.mu.Unlock()

	f, st, baseName, err := box.OpenRegularRead(req.Path)
	if err != nil {
		return DownloadInitReply{}, err
	}

	_, fp, fpErr := ComputeQuickFingerprint(f, baseName, st.Size())
	if fpErr != nil {
		_ = f.Close()
		return DownloadInitReply{}, fpErr
	}

	var id [16]byte
	if _, rErr := rand.Read(id[:]); rErr != nil {
		_ = f.Close()
		return DownloadInitReply{}, rErr
	}

	blkSize := req.BlockSize
	if blkSize < 16*1024 || blkSize > MaxFrameChunkCap() {
		kind := TransportDirect
		if sess != nil {
			kind = sess.Kind()
		}
		blkSize = chooseOptimalBlockSize(st.Size(), kind)
	}

	h := &activeDownloadHandle{
		id:         id,
		ownerSess:  sess,
		virtPath:   req.Path,
		fileName:   baseName,
		file:       f,
		initSize:   st.Size(),
		fileMode:   uint32(st.Mode().Perm()),
		blockSize:  blkSize,
		phase:      dlPhaseReading,
		lastActive: time.Now(),
		abortCh:    make(chan struct{}),
	}
	h.cond = sync.NewCond(&h.mu)

	dm.mu.Lock()
	if dm.closed || (sess != nil && isSessionClosed(sess)) {
		dm.mu.Unlock()
		_ = f.Close()
		return DownloadInitReply{}, errors.New("下载会话已关闭")
	}
	// 二次复核槽位，消除锁外 OpenRegularRead 期间的并发竞态超限
	recheck := 0
	for _, cur := range dm.handles {
		if cur.ownerSess == sess {
			recheck++
		}
	}
	if recheck >= maxConcurrentDownloadsPerSession {
		dm.mu.Unlock()
		_ = f.Close()
		return DownloadInitReply{}, fmt.Errorf("单会话并发下载句柄已达上限 (%d)", maxConcurrentDownloadsPerSession)
	}
	dm.handles[id] = h
	dm.mu.Unlock()

	return DownloadInitReply{
		DownloadID:  id,
		FileName:    baseName,
		FileSize:    h.initSize,
		FileMode:    h.fileMode,
		BlockSize:   blkSize,
		Fingerprint: fp,
	}, nil
}

func (dm *DownloadManager) HandleStream(ctx context.Context, sess *MuxSession, req DownloadStreamReq) (DownloadStreamReply, error) {
	if sess == nil {
		return DownloadStreamReply{}, errors.New("无效的下载会话")
	}
	if req.StartOffset < 0 {
		return DownloadStreamReply{}, errors.New("读取偏移量无效")
	}
	count := req.BlockCount
	if count <= 0 || count > pullV2BatchBlocks*2 {
		count = pullV2BatchBlocks
	}

	dm.mu.Lock()
	h := dm.handles[req.DownloadID]
	dm.mu.Unlock()
	if h == nil || h.ownerSess != sess {
		return DownloadStreamReply{}, errors.New("下载句柄不存在或已过期释放")
	}

	h.mu.Lock()
	if h.aborted || h.closed || h.file == nil {
		h.mu.Unlock()
		return DownloadStreamReply{}, errors.New("下载句柄已关闭")
	}
	h.phase = dlPhaseReading
	h.lastActive = time.Now()
	h.inFlightOps++
	f := h.file
	initSize := h.initSize
	blkSize := h.blockSize
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		h.inFlightOps--
		h.lastActive = time.Now()
		h.cond.Broadcast()
		h.mu.Unlock()
	}()

	// 复核同一个底层文件描述符的当前元数据，杜绝文件被中途截断产生短读脏块
	curSt, stErr := f.Stat()
	if stErr != nil {
		return DownloadStreamReply{}, fmt.Errorf("复核下载文件状态失败：%w", stErr)
	}
	if !curSt.Mode().IsRegular() || curSt.Size() < initSize {
		return DownloadStreamReply{}, fmt.Errorf("远端文件已被截断或替换（初始 %d 字节，当前 %d 字节）", initSize, curSt.Size())
	}
	if req.StartOffset >= initSize {
		return DownloadStreamReply{}, nil
	}

	var sentBlocks int
	var sentBytes int64
	off := req.StartOffset
	buf := make([]byte, blkSize)

	for i := 0; i < count && off < initSize; i++ {
		select {
		case <-ctx.Done():
			return DownloadStreamReply{}, ctx.Err()
		case <-sess.Done():
			return DownloadStreamReply{}, sess.CloseErr()
		case <-h.abortCh:
			return DownloadStreamReply{}, errors.New("下载任务已取消")
		default:
		}

		want := int(min(int64(blkSize), initSize-off))
		chunk := buf[:want]
		n, rErr := f.ReadAt(chunk, off)
		if (rErr != nil && rErr != io.EOF) || n != want {
			if rErr != nil {
				return DownloadStreamReply{}, rErr
			}
			return DownloadStreamReply{}, io.ErrUnexpectedEOF
		}

		rawCopy := chunk[:n]
		sum := sha256.Sum256(rawCopy)
		wire, comp := maybeCompressBlock(rawCopy, req.SkipCompress)
		if !comp {
			// PushPullData 异步入队发送，拷贝独立切片避免下一轮 ReadAt 复用 buf 造成数据竞态
			wire = append([]byte(nil), rawCopy...)
		}

		idx := uint32(off / int64(blkSize))
		if pErr := sess.PushPullData(ctx, PullDataFrame{
			DownloadID: req.DownloadID,
			Index:      idx,
			Offset:     off,
			RawLen:     uint32(n),
			Compressed: comp,
			SHA256:     sum,
			Data:       wire,
		}); pErr != nil {
			return DownloadStreamReply{}, pErr
		}

		h.mu.Lock()
		h.lastActive = time.Now()
		h.mu.Unlock()

		off += int64(n)
		sentBlocks++
		sentBytes += int64(n)
	}

	return DownloadStreamReply{
		SentBlocks: sentBlocks,
		SentBytes:  sentBytes,
	}, nil
}

func (dm *DownloadManager) HandleFinish(ctx context.Context, sess *MuxSession, req DownloadFinishReq) (DownloadFinishReply, error) {
	dm.mu.Lock()
	h := dm.handles[req.DownloadID]
	dm.mu.Unlock()
	if h == nil || (sess != nil && h.ownerSess != sess) {
		return DownloadFinishReply{}, errors.New("下载句柄不存在或已过期释放")
	}

	h.mu.Lock()
	if h.aborted || h.closed || h.file == nil {
		h.mu.Unlock()
		return DownloadFinishReply{}, errors.New("下载句柄已关闭")
	}
	// 切换至整文件哈希保护期，豁免 60s 普通读块空闲回收
	h.phase = dlPhaseHashing
	h.lastActive = time.Now()
	h.inFlightOps++
	f := h.file
	initSize := h.initSize
	virtPath := h.virtPath
	h.mu.Unlock()

	hashCtx, cancel := context.WithTimeout(ctx, downloadHashTimeout(initSize))
	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	secReader := io.NewSectionReader(f, 0, initSize)
	hexSum, hashErr := hashInterruptible(hashCtx, sessDone, h.abortCh, secReader)
	cancel()

	h.mu.Lock()
	h.inFlightOps--
	h.cond.Broadcast()
	h.mu.Unlock()

	// 无论校验成功或失败，download.finish 结束后一律移除并关闭底层句柄，杜绝占死 4 并发槽与 Windows DELETE_PENDING 锁死。
	dm.mu.Lock()
	delete(dm.handles, req.DownloadID)
	dm.mu.Unlock()
	dm.drainAndCloseHandle(h)

	if hashErr == nil {
		if dm.audit != nil {
			dm.audit.Record("B", "download.finish", virtPath, fmt.Sprintf("size=%d sha256=%s...", initSize, hexSum[:12]), true, nil)
		}
		return DownloadFinishReply{SHA256: hexSum}, nil
	}
	return DownloadFinishReply{}, hashErr
}

func (dm *DownloadManager) HandleAbort(sess *MuxSession, req DownloadAbortReq) {
	dm.mu.Lock()
	h := dm.handles[req.DownloadID]
	if h != nil && (sess == nil || h.ownerSess == sess) {
		h.signalAbort()
		delete(dm.handles, req.DownloadID)
	} else {
		h = nil
	}
	dm.mu.Unlock()

	if h != nil {
		dm.drainAndCloseHandle(h)
	}
}

// ============================================================================
// A 端 pull_v2 二进制流高速下载客户端实现（带指纹断点核验 + 全新下载边写边算哈希免二次读盘）
// ============================================================================

func downloadRemoteFileV2(
	ctx context.Context,
	sess *MuxSession,
	remotePath string,
	localDest string,
	onProgress func(TransferProgress),
) (string, error) {
	sess.SetPullDataHandler(dispatchPullDataFrame)

	var initRep DownloadInitReply
	if err := sess.CallContext(ctx, "download.init", DownloadInitReq{
		Path: remotePath,
	}, &initRep, 20*time.Second, nil); err != nil {
		return "", err
	}
	if initRep.FileSize < 0 {
		return "", errors.New("远端文件大小无效")
	}

	dlID := initRep.DownloadID
	finishedCleanly := false
	dataCh := globalPullRouter.Register(dlID)
	defer func() {
		globalPullRouter.Unregister(dlID)
		if !finishedCleanly && !isSessionClosed(sess) && sess.PeerHasCap(CapAbortV1) {
			abortCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = sess.CallContext(abortCtx, "download.abort", DownloadAbortReq{DownloadID: dlID}, nil, 2*time.Second, nil)
			cancel()
		}
	}()

	dest := CleanUserPath(localDest)
	if dest == "" || dest == "." {
		dest = initRep.FileName
	}
	if st, err := os.Stat(dest); err == nil && st.IsDir() {
		dest = filepath.Join(dest, initRep.FileName)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
		return "", err
	}

	partPath := dest + ".assist.part"
	metaPath := dest + ".assist.dl.json"
	blockSize := initRep.BlockSize
	if blockSize <= 0 {
		blockSize = chooseOptimalBlockSize(initRep.FileSize, sess.Kind())
	}
	skipComp := isLikelyCompressedExt(initRep.FileName)

	var startOff int64
	if st, err := os.Stat(partPath); err == nil && !st.IsDir() && st.Size() > 0 && st.Size() <= initRep.FileSize {
		canResume := true
		if initRep.Fingerprint != "" {
			rawMeta, mErr := os.ReadFile(metaPath)
			var dm persistedDownloadMeta
			if mErr != nil || json.Unmarshal(rawMeta, &dm) != nil ||
				dm.Fingerprint != initRep.Fingerprint || dm.FileSize != initRep.FileSize {
				canResume = false
			}
		}
		if canResume {
			if st.Size() == initRep.FileSize {
				startOff = initRep.FileSize
			} else {
				startOff = (st.Size() / int64(blockSize)) * int64(blockSize)
			}
		}
	}

	pf, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer func() {
		if pf != nil {
			_ = pf.Sync()
			_ = pf.Close()
		}
	}()
	if err := pf.Truncate(startOff); err != nil {
		return "", err
	}
	if initRep.Fingerprint != "" {
		if rawMeta, mErr := json.Marshal(persistedDownloadMeta{
			Fingerprint: initRep.Fingerprint,
			FileSize:    initRep.FileSize,
		}); mErr == nil {
			_ = os.WriteFile(metaPath, rawMeta, 0600)
		}
	}

	t0 := time.Now()
	prevOff := startOff
	prevTime := t0
	var ewmaSpd float64

	chunkCount := func(size int64) uint32 {
		if size == 0 {
			return 0
		}
		return uint32((size-1)/int64(blockSize)) + 1
	}
	totalChunks, resumedChunks := chunkCount(initRep.FileSize), chunkCount(startOff)
	reportProgress := func(off int64, stage string) {
		if onProgress == nil {
			return
		}
		now := time.Now()
		dt := now.Sub(prevTime).Seconds()
		if dt >= 0.08 && off >= prevOff {
			inst := float64(off-prevOff) / dt
			if ewmaSpd == 0 {
				ewmaSpd = inst
			} else {
				ewmaSpd = 0.35*inst + 0.65*ewmaSpd
			}
			prevOff = off
			prevTime = now
		} else if ewmaSpd == 0 {
			if totalDt := now.Sub(t0).Seconds(); totalDt > 0.02 && off >= startOff {
				ewmaSpd = float64(off-startOff) / totalDt
			}
		}
		onProgress(TransferProgress{
			FileName:      initRep.FileName,
			AckedBytes:    off,
			TotalBytes:    initRep.FileSize,
			SpeedBps:      ewmaSpd,
			DoneChunks:    chunkCount(off),
			TotalChunks:   totalChunks,
			ResumedChunks: resumedChunks,
			Transport:     sess.TransportDesc(),
			Stage:         stage,
		})
	}

	var inlineHasher hash.Hash
	if startOff == 0 {
		inlineHasher = sha256.New()
	}

	if startOff == initRep.FileSize {
		reportProgress(startOff, "")
	} else if err := receivePullV2Stream(ctx, sess, dlID, dataCh, pf, inlineHasher, startOff, initRep.FileSize, blockSize, skipComp, func(off int64) {
		reportProgress(off, "")
	}); err != nil {
		return "", err
	}

	if err := pf.Sync(); err != nil {
		return "", err
	}

	reportProgress(initRep.FileSize, "正在核验整文件 SHA-256...")

	var finRep DownloadFinishReply
	if err := sess.CallContext(ctx, "download.finish", DownloadFinishReq{
		DownloadID: dlID,
	}, &finRep, downloadHashTimeout(initRep.FileSize), nil); err != nil {
		if errors.Is(err, errRPCResponseTimeout) {
			return "", errDownloadHashTimeout
		}
		return "", fmt.Errorf("获取远端整文件哈希失败，已保留临时文件供续传：%w", err)
	}
	finishedCleanly = true

	if len(finRep.SHA256) != sha256.Size*2 {
		return "", errors.New("远端未返回有效的整文件 SHA-256，已保留临时文件供续传")
	}

	var localHex string
	if inlineHasher != nil {
		localHex = hex.EncodeToString(inlineHasher.Sum(nil))
	} else {
		if _, err := pf.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		localHex, err = hashDownloadFile(ctx, sess.Done(), io.LimitReader(pf, initRep.FileSize))
		if err != nil {
			return "", err
		}
	}

	if !stringsEqualFoldHex(localHex, finRep.SHA256) {
		_ = os.Remove(metaPath)
		mismatchErr := fmt.Errorf("下载文件终极哈希不一致（远端 %s，本地 %s），已清空无法续传的临时文件", finRep.SHA256, localHex)
		return "", errors.Join(mismatchErr, pf.Truncate(0))
	}
	if err := pf.Close(); err != nil {
		return "", err
	}
	pf = nil
	_ = os.Remove(metaPath)

	backup := ""
	if st, err := os.Lstat(dest); err == nil && !st.IsDir() {
		backup = dest + ".assist.bak"
		_ = os.Remove(backup)
		if err := os.Rename(dest, backup); err != nil {
			return "", fmt.Errorf("备份原下载文件失败：%w", err)
		}
	}
	if err := os.Rename(partPath, dest); err != nil {
		if backup != "" {
			err = errors.Join(err, os.Rename(backup, dest))
		}
		return "", err
	}
	if initRep.FileMode != 0 {
		_ = os.Chmod(dest, os.FileMode(initRep.FileMode)&0777)
	}
	return dest, nil
}

func receivePullV2Stream(
	ctx context.Context,
	sess *MuxSession,
	dlID [16]byte,
	dataCh <-chan PullDataFrame,
	pf *os.File,
	inlineHasher hash.Hash,
	startOff, fileSize int64,
	blockSize int,
	skipComp bool,
	reportProgress func(int64),
) error {
	curOff := startOff
	batchTimeouts := 0
	for curOff < fileSize {
		remBytes := fileSize - curOff
		remBlocks := int((remBytes + int64(blockSize) - 1) / int64(blockSize))
		batchBlocks := min(remBlocks, pullV2BatchBlocks)

		streamErrCh := make(chan error, 1)
		streamCtx, cancelStream := context.WithCancel(ctx)
		go func(reqOff int64, cnt int) {
			var rep DownloadStreamReply
			err := sess.CallContext(streamCtx, "download.stream", DownloadStreamReq{
				DownloadID:   dlID,
				StartOffset:  reqOff,
				BlockCount:   cnt,
				SkipCompress: skipComp,
			}, &rep, 60*time.Second, nil)
			streamErrCh <- err
		}(curOff, batchBlocks)

		pendingFrames := make(map[int64]PullDataFrame, batchBlocks)
		receivedInBatch := 0
		timedOutInBatch := false

		for receivedInBatch < batchBlocks && curOff < fileSize {
			if frame, ok := pendingFrames[curOff]; ok {
				delete(pendingFrames, curOff)
				n, wErr := verifyAndWritePullFrameHashed(pf, inlineHasher, frame, curOff, fileSize, blockSize)
				if wErr != nil {
					cancelStream()
					return errors.Join(wErr, pf.Truncate(curOff))
				}
				curOff += int64(n)
				receivedInBatch++
				batchTimeouts = 0
				reportProgress(curOff)
				continue
			}

			frameTimer := time.NewTimer(25 * time.Second)
			select {
			case <-ctx.Done():
				frameTimer.Stop()
				cancelStream()
				return ctx.Err()
			case <-sess.Done():
				frameTimer.Stop()
				cancelStream()
				return sess.CloseErr()
			case sErr := <-streamErrCh:
				frameTimer.Stop()
				streamErrCh = nil // 仅消费一次，继续收完已在管道中的剩余帧
				if sErr != nil {
					cancelStream()
					return sErr
				}
			case <-frameTimer.C:
				cancelStream()
				batchTimeouts++
				if batchTimeouts <= 1 && !isSessionClosed(sess) {
					timedOutInBatch = true
					break
				}
				return errRPCResponseTimeout
			case frame := <-dataCh:
				frameTimer.Stop()
				if frame.Offset < curOff {
					continue
				}
				if frame.Offset == curOff {
					n, wErr := verifyAndWritePullFrameHashed(pf, inlineHasher, frame, curOff, fileSize, blockSize)
					if wErr != nil {
						cancelStream()
						return errors.Join(wErr, pf.Truncate(curOff))
					}
					curOff += int64(n)
					receivedInBatch++
					batchTimeouts = 0
					reportProgress(curOff)
				} else {
					pendingFrames[frame.Offset] = frame
				}
			}
			if timedOutInBatch {
				break
			}
		}

		if timedOutInBatch {
			cancelStream()
			continue
		}

		if streamErrCh != nil {
			select {
			case sErr := <-streamErrCh:
				if sErr != nil {
					cancelStream()
					return sErr
				}
			case <-ctx.Done():
				cancelStream()
				return ctx.Err()
			case <-sess.Done():
				cancelStream()
				return sess.CloseErr()
			case <-time.After(15 * time.Second):
				cancelStream()
				return errRPCResponseTimeout
			}
		}
		cancelStream()
	}
	return nil
}

func verifyAndWritePullFrame(pf *os.File, frame PullDataFrame, wantOff, fileSize int64, blockSize int) (int, error) {
	return verifyAndWritePullFrameHashed(pf, nil, frame, wantOff, fileSize, blockSize)
}

func verifyAndWritePullFrameHashed(pf *os.File, inlineHasher hash.Hash, frame PullDataFrame, wantOff, fileSize int64, blockSize int) (int, error) {
	wantLen := int(min(int64(blockSize), fileSize-wantOff))
	if int(frame.RawLen) != wantLen {
		return 0, fmt.Errorf("二进制下载块长度不符：期望 %d，收到 %d", wantLen, frame.RawLen)
	}
	raw := frame.Data
	if frame.Compressed {
		fr := flate.NewReader(bytes.NewReader(frame.Data))
		dec, err := io.ReadAll(io.LimitReader(fr, int64(wantLen)+1))
		_ = fr.Close()
		if err != nil || len(dec) != wantLen {
			return 0, errors.New("二进制下载块解压失败")
		}
		raw = dec
	} else if len(raw) != wantLen {
		return 0, errors.New("未压缩二进制下载块载荷长度不符")
	}
	if sha256.Sum256(raw) != frame.SHA256 {
		return 0, errors.New("二进制下载块 SHA-256 校验不匹配")
	}
	written, err := pf.WriteAt(raw, wantOff)
	if err == nil && written != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil && inlineHasher != nil {
		_, _ = inlineHasher.Write(raw)
	}
	return written, err
}

// ============================================================================
// tar.gz 目录安全打包上传与下载管理（*os.Root 防逃逸 + assist-local/tmp 绿色收纳）
// ============================================================================

type ArchiveUploadOneshotReq struct {
	DestDir string `json:"dest_dir"`
	Data    []byte `json:"data"`
	SHA256  string `json:"sha256"`
}

type ArchiveUploadInitReq struct {
	DestDir   string `json:"dest_dir"`
	TotalSize int64  `json:"total_size"`
}

type ArchiveUploadInitReply struct {
	ArchiveID [16]byte `json:"arc_id"`
}

type ArchiveUploadChunkReq struct {
	ArchiveID [16]byte `json:"arc_id"`
	Offset    int64    `json:"offset"`
	Data      []byte   `json:"data"`
}

type ArchiveUploadFinishReq struct {
	ArchiveID [16]byte `json:"arc_id"`
	SHA256    string   `json:"sha256"`
}

type ArchiveUploadReply struct {
	DestDir        string `json:"dest_dir"`
	ExtractedFiles int    `json:"extracted_files"`
	ArchiveBytes   int64  `json:"archive_bytes"`
}

type ArchiveDownloadInitReq struct {
	SrcDir  string `json:"src_dir"`
	Project bool   `json:"project,omitempty"`
}

type ArchiveDownloadInitReply struct {
	ArchiveID   [16]byte `json:"arc_id,omitempty"`
	PackedFiles int      `json:"packed_files"`
	TotalSize   int64    `json:"total_size"`
	SHA256      string   `json:"sha256"`
	InlineData  []byte   `json:"inline_data,omitempty"`
}

type ArchiveDownloadChunkReq struct {
	ArchiveID [16]byte `json:"arc_id"`
	Offset    int64    `json:"offset"`
	Length    int      `json:"length"`
}

type ArchiveDownloadChunkReply struct {
	Data []byte `json:"data"`
}

type ArchiveAbortOrFinishReq struct {
	ArchiveID [16]byte `json:"arc_id"`
}

type activeArchiveSession struct {
	mu         sync.Mutex
	cond       *sync.Cond
	id         [16]byte
	ownerSess  *MuxSession
	isUpload   bool
	targetPath string
	tmpFile    *os.File
	tmpPath    string
	totalSize  int64
	written    int64
	sha256Hex  string
	inFlight   int
	closed     bool
	lastActive time.Time
}

type ArchiveManager struct {
	mu       sync.Mutex
	box      *FSBox
	sessions map[[16]byte]*activeArchiveSession
	closed   bool
	stopCh   chan struct{}
	stopOnce sync.Once
}

// resolveArchiveTempDir 优先将归档临时包收纳至已激活的运行目录 assist-local/tmp；
// 单元测试或无 assist-local 环境自动安全回退系统临时目录，绝不污染源码树。
func resolveArchiveTempDir(box *FSBox) string {
	if box != nil && box.rollbackWorkDir != "" {
		if st, err := os.Stat(box.rollbackWorkDir); err == nil && st.IsDir() {
			dir := filepath.Join(box.rollbackWorkDir, "tmp")
			if os.MkdirAll(dir, 0700) == nil {
				return dir
			}
		}
	}
	if env := strings.TrimSpace(os.Getenv("ASSIST_HOME")); env != "" {
		if st, err := os.Stat(env); err == nil && st.IsDir() {
			dir := filepath.Join(env, "tmp")
			if os.MkdirAll(dir, 0700) == nil {
				return dir
			}
		}
	}
	if exe, err := os.Executable(); err == nil {
		lowerExe := strings.ToLower(exe)
		if !strings.HasSuffix(lowerExe, ".test") && !strings.HasSuffix(lowerExe, ".test.exe") {
			exeDir := filepath.Dir(exe)
			parentDir := filepath.Dir(exeDir)
			var candidate string
			switch {
			case filepath.Base(exeDir) == "bin" && strings.EqualFold(filepath.Base(parentDir), "assist-local"):
				candidate = parentDir
			case filepath.Base(parentDir) == "bin" && isReleasePlatformDir(filepath.Base(exeDir)):
				candidate = filepath.Join(filepath.Dir(parentDir), "assist-local")
			}
			if candidate != "" {
				if st, sErr := os.Stat(candidate); sErr == nil && st.IsDir() {
					dir := filepath.Join(candidate, "tmp")
					if os.MkdirAll(dir, 0700) == nil {
						return dir
					}
				}
			}
		}
	}
	return ""
}

func sweepArchiveTempDir(box *FSBox) {
	if box == nil || box.rollbackWorkDir == "" {
		return
	}
	tmpDir := filepath.Join(box.rollbackWorkDir, "tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "assist-tar-") {
			_ = os.Remove(filepath.Join(tmpDir, e.Name()))
		}
	}
}

func NewArchiveManager(box *FSBox) *ArchiveManager {
	sweepArchiveTempDir(box)
	am := &ArchiveManager{
		box:      box,
		sessions: make(map[[16]byte]*activeArchiveSession),
		stopCh:   make(chan struct{}),
	}
	go am.reapLoop()
	return am
}

func (am *ArchiveManager) reapLoop() {
	tk := time.NewTicker(15 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-am.stopCh:
			return
		case <-tk.C:
			am.reapExpired(time.Now())
		}
	}
}

func (am *ArchiveManager) reapExpired(now time.Time) {
	var victims []*activeArchiveSession
	am.mu.Lock()
	for id, s := range am.sessions {
		s.mu.Lock()
		expired := (s.ownerSess != nil && isSessionClosed(s.ownerSess)) || now.Sub(s.lastActive) > archiveIdleTimeout
		s.mu.Unlock()
		if expired {
			delete(am.sessions, id)
			victims = append(victims, s)
		}
	}
	am.mu.Unlock()
	for _, s := range victims {
		am.cleanupSession(s)
	}
}

func (am *ArchiveManager) cleanupSession(s *activeArchiveSession) {
	s.mu.Lock()
	s.closed = true
	for s.inFlight > 0 {
		s.cond.Wait()
	}
	if s.tmpFile != nil {
		_ = s.tmpFile.Close()
		s.tmpFile = nil
	}
	p := s.tmpPath
	s.tmpPath = ""
	s.mu.Unlock()
	if p != "" {
		_ = os.Remove(p)
	}
}

func (am *ArchiveManager) CloseSession(sess *MuxSession) {
	if am == nil || sess == nil {
		return
	}
	var victims []*activeArchiveSession
	am.mu.Lock()
	for id, s := range am.sessions {
		if s.ownerSess == sess {
			delete(am.sessions, id)
			victims = append(victims, s)
		}
	}
	am.mu.Unlock()
	for _, s := range victims {
		am.cleanupSession(s)
	}
}

func (am *ArchiveManager) CloseAll() {
	if am == nil {
		return
	}
	am.stopOnce.Do(func() { close(am.stopCh) })
	am.mu.Lock()
	am.closed = true
	box := am.box
	victims := make([]*activeArchiveSession, 0, len(am.sessions))
	for id, s := range am.sessions {
		victims = append(victims, s)
		delete(am.sessions, id)
	}
	am.mu.Unlock()
	for _, s := range victims {
		am.cleanupSession(s)
	}
	sweepArchiveTempDir(box)
}

func (am *ArchiveManager) HandleUploadOneshot(ctx context.Context, req ArchiveUploadOneshotReq) (ArchiveUploadReply, error) {
	if int64(len(req.Data)) > maxFramePlain {
		return ArchiveUploadReply{}, errors.New("单包归档体积超出上限")
	}
	sum := sha256.Sum256(req.Data)
	if !stringsEqualFoldHex(hex.EncodeToString(sum[:]), req.SHA256) {
		return ArchiveUploadReply{}, errors.New("目录归档 SHA-256 校验失败")
	}
	am.mu.Lock()
	box := am.box
	closed := am.closed
	am.mu.Unlock()
	if closed || box == nil {
		return ArchiveUploadReply{}, errors.New("归档管理器已关闭")
	}
	dest := req.DestDir
	if dest == "" {
		dest = "."
	}
	extracted, err := box.UnpackTarGz(ctx, dest, bytes.NewReader(req.Data))
	if err != nil {
		return ArchiveUploadReply{}, err
	}
	return ArchiveUploadReply{
		DestDir:        dest,
		ExtractedFiles: extracted,
		ArchiveBytes:   int64(len(req.Data)),
	}, nil
}

func (am *ArchiveManager) HandleUploadInit(sess *MuxSession, req ArchiveUploadInitReq) (ArchiveUploadInitReply, error) {
	if req.TotalSize < 0 || req.TotalSize > maxArchiveWireBytes {
		return ArchiveUploadInitReply{}, errors.New("目录归档体积超出 2 GiB 安全限制")
	}
	am.reapExpired(time.Now())

	am.mu.Lock()
	if am.closed || am.box == nil {
		am.mu.Unlock()
		return ArchiveUploadInitReply{}, errors.New("归档管理器已关闭")
	}
	if len(am.sessions) >= 8 {
		am.mu.Unlock()
		return ArchiveUploadInitReply{}, errors.New("并发目录归档任务过多，请稍后重试")
	}
	box := am.box
	am.mu.Unlock()

	tf, err := os.CreateTemp(resolveArchiveTempDir(box), "assist-tar-up-*.tar.gz")
	if err != nil {
		return ArchiveUploadInitReply{}, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		_ = tf.Close()
		_ = os.Remove(tf.Name())
		return ArchiveUploadInitReply{}, err
	}
	dest := req.DestDir
	if dest == "" {
		dest = "."
	}
	s := &activeArchiveSession{
		id:         id,
		ownerSess:  sess,
		isUpload:   true,
		targetPath: dest,
		tmpFile:    tf,
		tmpPath:    tf.Name(),
		totalSize:  req.TotalSize,
		lastActive: time.Now(),
	}
	s.cond = sync.NewCond(&s.mu)

	am.mu.Lock()
	if am.closed {
		am.mu.Unlock()
		am.cleanupSession(s)
		return ArchiveUploadInitReply{}, errors.New("归档管理器已关闭")
	}
	am.sessions[id] = s
	am.mu.Unlock()
	return ArchiveUploadInitReply{ArchiveID: id}, nil
}

func (am *ArchiveManager) HandleUploadChunk(sess *MuxSession, req ArchiveUploadChunkReq) error {
	am.mu.Lock()
	s := am.sessions[req.ArchiveID]
	am.mu.Unlock()
	if s == nil || !s.isUpload || (sess != nil && s.ownerSess != sess) {
		return errors.New("目录上传归档会话不存在或已过期")
	}
	s.mu.Lock()
	if s.closed || s.tmpFile == nil {
		s.mu.Unlock()
		return errors.New("临时归档文件已关闭")
	}
	if req.Offset != s.written || s.written+int64(len(req.Data)) > s.totalSize {
		s.mu.Unlock()
		return errors.New("归档分块偏移或长度不匹配")
	}
	s.inFlight++
	f := s.tmpFile
	s.mu.Unlock()

	wErr := writeFullBytes(f, req.Data)

	s.mu.Lock()
	s.inFlight--
	s.cond.Broadcast()
	if wErr == nil && !s.closed {
		s.written += int64(len(req.Data))
		s.lastActive = time.Now()
	}
	s.mu.Unlock()
	return wErr
}

func (am *ArchiveManager) HandleUploadFinish(ctx context.Context, sess *MuxSession, req ArchiveUploadFinishReq) (ArchiveUploadReply, error) {
	am.mu.Lock()
	s := am.sessions[req.ArchiveID]
	box := am.box
	if s != nil && s.isUpload && (sess == nil || s.ownerSess == sess) {
		delete(am.sessions, req.ArchiveID)
	} else {
		s = nil
	}
	am.mu.Unlock()
	if s == nil || box == nil {
		return ArchiveUploadReply{}, errors.New("目录上传归档会话不存在")
	}
	defer am.cleanupSession(s)

	s.mu.Lock()
	for s.inFlight > 0 {
		s.cond.Wait()
	}
	if s.closed || s.tmpFile == nil || s.written != s.totalSize {
		s.mu.Unlock()
		return ArchiveUploadReply{}, errors.New("目录归档分块尚未接收完整")
	}
	if _, err := s.tmpFile.Seek(0, io.SeekStart); err != nil {
		s.mu.Unlock()
		return ArchiveUploadReply{}, err
	}
	s.inFlight++
	f := s.tmpFile
	dest := s.targetPath
	sz := s.totalSize
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.inFlight--
		s.cond.Broadcast()
		s.mu.Unlock()
	}()

	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	actualHex, hErr := hashDownloadFile(ctx, sessDone, io.LimitReader(f, sz))
	if hErr != nil {
		return ArchiveUploadReply{}, hErr
	}
	if !stringsEqualFoldHex(actualHex, req.SHA256) {
		return ArchiveUploadReply{}, errors.New("目录归档整包 SHA-256 校验不一致")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ArchiveUploadReply{}, err
	}

	extracted, err := box.UnpackTarGz(ctx, dest, io.LimitReader(f, sz))
	if err != nil {
		return ArchiveUploadReply{}, err
	}
	return ArchiveUploadReply{
		DestDir:        dest,
		ExtractedFiles: extracted,
		ArchiveBytes:   sz,
	}, nil
}

func (am *ArchiveManager) HandleDownloadInit(ctx context.Context, sess *MuxSession, req ArchiveDownloadInitReq) (ArchiveDownloadInitReply, error) {
	am.reapExpired(time.Now())

	am.mu.Lock()
	if am.closed || am.box == nil {
		am.mu.Unlock()
		return ArchiveDownloadInitReply{}, errors.New("归档管理器已关闭")
	}
	if len(am.sessions) >= 8 {
		am.mu.Unlock()
		return ArchiveDownloadInitReply{}, errors.New("并发目录归档任务过多，请稍后重试")
	}
	box := am.box
	am.mu.Unlock()

	tf, err := os.CreateTemp(resolveArchiveTempDir(box), "assist-tar-dl-*.tar.gz")
	if err != nil {
		return ArchiveDownloadInitReply{}, err
	}
	cleanupTmp := func() {
		_ = tf.Close()
		_ = os.Remove(tf.Name())
	}

	src := req.SrcDir
	if src == "" {
		src = "."
	}
	packed, err := box.packTarGz(ctx, src, tf, req.Project)
	if err != nil {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, err
	}
	st, err := tf.Stat()
	if err != nil {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, err
	}
	totalSz := st.Size()
	if totalSz > maxArchiveWireBytes {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, errors.New("打包后归档体积超过 2 GiB 上限")
	}
	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, err
	}
	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	hexSum, err := hashDownloadFile(ctx, sessDone, io.LimitReader(tf, totalSz))
	if err != nil {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, err
	}

	// 小体积目录归档直接单包内联返回并立刻清理临时文件
	if totalSz <= inlineArchiveMaxBytes {
		if _, err := tf.Seek(0, io.SeekStart); err != nil {
			cleanupTmp()
			return ArchiveDownloadInitReply{}, err
		}
		raw, rErr := io.ReadAll(io.LimitReader(tf, totalSz))
		cleanupTmp()
		if rErr != nil {
			return ArchiveDownloadInitReply{}, rErr
		}
		return ArchiveDownloadInitReply{
			PackedFiles: packed,
			TotalSize:   totalSz,
			SHA256:      hexSum,
			InlineData:  raw,
		}, nil
	}

	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		cleanupTmp()
		return ArchiveDownloadInitReply{}, err
	}
	s := &activeArchiveSession{
		id:         id,
		ownerSess:  sess,
		isUpload:   false,
		targetPath: src,
		tmpFile:    tf,
		tmpPath:    tf.Name(),
		totalSize:  totalSz,
		sha256Hex:  hexSum,
		lastActive: time.Now(),
	}
	s.cond = sync.NewCond(&s.mu)

	am.mu.Lock()
	if am.closed {
		am.mu.Unlock()
		am.cleanupSession(s)
		return ArchiveDownloadInitReply{}, errors.New("归档管理器已关闭")
	}
	am.sessions[id] = s
	am.mu.Unlock()

	return ArchiveDownloadInitReply{
		ArchiveID:   id,
		PackedFiles: packed,
		TotalSize:   totalSz,
		SHA256:      hexSum,
	}, nil
}

func (am *ArchiveManager) HandleDownloadChunk(sess *MuxSession, req ArchiveDownloadChunkReq) (ArchiveDownloadChunkReply, error) {
	am.mu.Lock()
	s := am.sessions[req.ArchiveID]
	am.mu.Unlock()
	if s == nil || s.isUpload || (sess != nil && s.ownerSess != sess) {
		return ArchiveDownloadChunkReply{}, errors.New("目录下载归档会话不存在或已过期")
	}
	s.mu.Lock()
	if s.closed || s.tmpFile == nil {
		s.mu.Unlock()
		return ArchiveDownloadChunkReply{}, errors.New("临时归档文件已关闭")
	}
	if req.Offset < 0 || req.Offset >= s.totalSize {
		s.mu.Unlock()
		return ArchiveDownloadChunkReply{}, nil
	}
	length := req.Length
	if length <= 0 || length > archiveChunkMaxBytes {
		length = archiveChunkMaxBytes
	}
	want := int(min(int64(length), s.totalSize-req.Offset))
	s.inFlight++
	f := s.tmpFile
	s.mu.Unlock()

	buf := make([]byte, want)
	n, err := f.ReadAt(buf, req.Offset)

	s.mu.Lock()
	s.inFlight--
	if !s.closed {
		s.lastActive = time.Now()
	}
	s.cond.Broadcast()
	s.mu.Unlock()

	if err != nil && err != io.EOF {
		return ArchiveDownloadChunkReply{}, err
	}
	return ArchiveDownloadChunkReply{Data: buf[:n]}, nil
}

func (am *ArchiveManager) HandleCloseSessionID(sess *MuxSession, id [16]byte) {
	am.mu.Lock()
	s := am.sessions[id]
	if s != nil && (sess == nil || s.ownerSess == sess) {
		delete(am.sessions, id)
	} else {
		s = nil
	}
	am.mu.Unlock()
	if s != nil {
		am.cleanupSession(s)
	}
}

// ============================================================================
// A 端目录 tar.gz 上传与下载客户端高级封装
// ============================================================================

type DirTransferResult struct {
	LocalDir     string `json:"local_dir"`
	RemoteDir    string `json:"remote_dir"`
	FileCount    int    `json:"file_count"`
	ArchiveBytes int64  `json:"archive_bytes"`
}

func UploadDirectoryTarGz(ctx context.Context, ref *SessionRef, localDir, remoteDestDir string) (DirTransferResult, error) {
	cleanedLocal := CleanUserPath(localDir)
	st, err := os.Stat(cleanedLocal)
	if err != nil || !st.IsDir() {
		return DirTransferResult{}, fmt.Errorf("本地目录不存在或不是文件夹：%s", cleanedLocal)
	}
	sess := ref.Session()
	if sess == nil || isSessionClosed(sess) {
		var rErr error
		sess, _, rErr = ref.AcquireReconnect(ctx, sess)
		if rErr != nil {
			return DirTransferResult{}, rErr
		}
	}
	if !sess.PeerHasCap(CapTarV1) {
		return DirTransferResult{}, errors.New("对端版本不支持 tar.gz 目录归档传输（缺少 tar_v1 能力）")
	}

	tf, err := os.CreateTemp(resolveArchiveTempDir(nil), "assist-local-pack-*.tar.gz")
	if err != nil {
		return DirTransferResult{}, err
	}
	tmpName := tf.Name()
	defer func() {
		_ = tf.Close()
		_ = os.Remove(tmpName)
	}()

	if _, err := PackLocalDirTarGz(ctx, cleanedLocal, tf); err != nil {
		return DirTransferResult{}, err
	}
	fStat, err := tf.Stat()
	if err != nil {
		return DirTransferResult{}, err
	}
	totalSz := fStat.Size()
	if totalSz > maxArchiveWireBytes {
		return DirTransferResult{}, errors.New("打包后目录归档超过 2 GiB 上限")
	}
	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		return DirTransferResult{}, err
	}
	hexSum, err := hashDownloadFile(ctx, sess.Done(), io.LimitReader(tf, totalSz))
	if err != nil {
		return DirTransferResult{}, err
	}

	dest := CleanUserPath(remoteDestDir)
	if dest == "" {
		dest = filepath.Base(cleanedLocal)
	}

	if totalSz <= inlineArchiveMaxBytes {
		if _, err := tf.Seek(0, io.SeekStart); err != nil {
			return DirTransferResult{}, err
		}
		raw, rErr := io.ReadAll(io.LimitReader(tf, totalSz))
		if rErr != nil {
			return DirTransferResult{}, rErr
		}
		var rep ArchiveUploadReply
		if err := sess.CallContext(ctx, "archive.upload_oneshot", ArchiveUploadOneshotReq{
			DestDir: dest,
			Data:    raw,
			SHA256:  hexSum,
		}, &rep, 2*time.Minute, nil); err != nil {
			return DirTransferResult{}, err
		}
		return DirTransferResult{
			LocalDir:     cleanedLocal,
			RemoteDir:    rep.DestDir,
			FileCount:    rep.ExtractedFiles,
			ArchiveBytes: rep.ArchiveBytes,
		}, nil
	}

	var initRep ArchiveUploadInitReply
	if err := sess.CallContext(ctx, "archive.upload_init", ArchiveUploadInitReq{
		DestDir:   dest,
		TotalSize: totalSz,
	}, &initRep, 30*time.Second, nil); err != nil {
		return DirTransferResult{}, err
	}

	committed := false
	defer func() {
		if !committed && !isSessionClosed(sess) {
			abortCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = sess.CallContext(abortCtx, "archive.upload_abort", ArchiveAbortOrFinishReq{ArchiveID: initRep.ArchiveID}, nil, 2*time.Second, nil)
			cancel()
		}
	}()

	buf := make([]byte, archiveChunkMaxBytes)
	var off int64
	for off < totalSz {
		want := int(min(int64(archiveChunkMaxBytes), totalSz-off))
		n, rErr := tf.ReadAt(buf[:want], off)
		if (rErr != nil && rErr != io.EOF) || n != want {
			return DirTransferResult{}, errors.New("读取本地打包临时文件失败")
		}
		var ack map[string]bool
		if err := sess.CallContext(ctx, "archive.upload_chunk", ArchiveUploadChunkReq{
			ArchiveID: initRep.ArchiveID,
			Offset:    off,
			Data:      buf[:n],
		}, &ack, 45*time.Second, nil); err != nil {
			return DirTransferResult{}, err
		}
		off += int64(n)
	}

	var finRep ArchiveUploadReply
	if err := sess.CallContext(ctx, "archive.upload_finish", ArchiveUploadFinishReq{
		ArchiveID: initRep.ArchiveID,
		SHA256:    hexSum,
	}, &finRep, downloadHashTimeout(totalSz), nil); err != nil {
		return DirTransferResult{}, err
	}
	committed = true
	return DirTransferResult{
		LocalDir:     cleanedLocal,
		RemoteDir:    finRep.DestDir,
		FileCount:    finRep.ExtractedFiles,
		ArchiveBytes: finRep.ArchiveBytes,
	}, nil
}

func DownloadDirectoryTarGz(ctx context.Context, ref *SessionRef, remoteSrcDir, localDestDir string) (DirTransferResult, error) {
	sess := ref.Session()
	if sess == nil || isSessionClosed(sess) {
		var rErr error
		sess, _, rErr = ref.AcquireReconnect(ctx, sess)
		if rErr != nil {
			return DirTransferResult{}, rErr
		}
	}
	return downloadDirectoryTarGz(ctx, sess, remoteSrcDir, localDestDir, false)
}

func downloadDirectoryTarGz(ctx context.Context, sess *MuxSession, remoteSrcDir, localDestDir string, project bool) (DirTransferResult, error) {
	if !sess.PeerHasCap(CapTarV1) {
		return DirTransferResult{}, errors.New("对端版本不支持 tar.gz 目录归档传输（缺少 tar_v1 能力）")
	}

	src := remoteSrcDir
	if !project {
		src = CleanUserPath(src)
	}
	if src == "" {
		src = "."
	}
	dest := CleanUserPath(localDestDir)
	if dest == "" || dest == "." {
		base := filepath.Base(src)
		if base == "." || base == "/" || base == "" {
			base = "remote-dir"
		}
		dest = base
	}

	var initRep ArchiveDownloadInitReply
	if err := sess.CallContext(ctx, "archive.download_init", ArchiveDownloadInitReq{
		SrcDir:  src,
		Project: project,
	}, &initRep, 5*time.Minute, nil); err != nil {
		return DirTransferResult{}, err
	}

	if len(initRep.InlineData) > 0 || initRep.TotalSize == 0 {
		sum := sha256.Sum256(initRep.InlineData)
		if !stringsEqualFoldHex(hex.EncodeToString(sum[:]), initRep.SHA256) {
			return DirTransferResult{}, errors.New("远端目录归档 SHA-256 校验失败")
		}
		extracted, err := unpackLocalDirTarGz(ctx, dest, bytes.NewReader(initRep.InlineData), project)
		if err != nil {
			return DirTransferResult{}, err
		}
		return DirTransferResult{
			LocalDir:     dest,
			RemoteDir:    src,
			FileCount:    extracted,
			ArchiveBytes: initRep.TotalSize,
		}, nil
	}

	defer func() {
		if !isSessionClosed(sess) {
			finCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = sess.CallContext(finCtx, "archive.download_finish", ArchiveAbortOrFinishReq{ArchiveID: initRep.ArchiveID}, nil, 2*time.Second, nil)
			cancel()
		}
	}()

	tf, err := os.CreateTemp(resolveArchiveTempDir(nil), "assist-local-dl-*.tar.gz")
	if err != nil {
		return DirTransferResult{}, err
	}
	tmpName := tf.Name()
	defer func() {
		_ = tf.Close()
		_ = os.Remove(tmpName)
	}()

	var off int64
	for off < initRep.TotalSize {
		want := int(min(int64(archiveChunkMaxBytes), initRep.TotalSize-off))
		var chunkRep ArchiveDownloadChunkReply
		if err := sess.CallContext(ctx, "archive.download_chunk", ArchiveDownloadChunkReq{
			ArchiveID: initRep.ArchiveID,
			Offset:    off,
			Length:    want,
		}, &chunkRep, 45*time.Second, nil); err != nil {
			return DirTransferResult{}, err
		}
		if len(chunkRep.Data) == 0 {
			return DirTransferResult{}, io.ErrUnexpectedEOF
		}
		if err := writeFullBytes(tf, chunkRep.Data); err != nil {
			return DirTransferResult{}, err
		}
		off += int64(len(chunkRep.Data))
	}

	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		return DirTransferResult{}, err
	}
	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	localHex, err := hashDownloadFile(ctx, sessDone, io.LimitReader(tf, initRep.TotalSize))
	if err != nil {
		return DirTransferResult{}, err
	}
	if !stringsEqualFoldHex(localHex, initRep.SHA256) {
		return DirTransferResult{}, errors.New("下载目录归档整包 SHA-256 校验不一致")
	}
	if _, err := tf.Seek(0, io.SeekStart); err != nil {
		return DirTransferResult{}, err
	}
	extracted, err := unpackLocalDirTarGz(ctx, dest, io.LimitReader(tf, initRep.TotalSize), project)
	if err != nil {
		return DirTransferResult{}, err
	}
	return DirTransferResult{
		LocalDir:     dest,
		RemoteDir:    src,
		FileCount:    extracted,
		ArchiveBytes: initRep.TotalSize,
	}, nil
}

func isSessionClosed(sess *MuxSession) bool {
	if sess == nil {
		return true
	}
	select {
	case <-sess.Done():
		return true
	default:
		return false
	}
}
