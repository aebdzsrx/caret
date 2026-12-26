// Isolated root chunked receiver with whole-file SHA-256 commit.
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
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxTransferChunks     = 4_000_000        // 支持最高约 4 TiB 文件（1 MiB 分块），位图上限仅 500 KiB
	transferChunkLease    = 90 * time.Second // 分块接收阶段空闲租约
	transferTargetMissing = "-"
	fileLockedErrPrefix   = "FILE_LOCKED: "
)

var flateReaderPool sync.Pool

func clearReadOnlyInRoot(root *os.Root, rel string) func() {
	if root == nil || rel == "" {
		return func() {}
	}
	st, err := root.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() {
		return func() {}
	}
	perm := st.Mode().Perm()
	if perm&0200 != 0 {
		return func() {}
	}
	if err := root.Chmod(rel, perm|0600); err != nil {
		return func() {}
	}
	return func() {
		_ = root.Chmod(rel, perm)
	}
}

var ErrRemoteFileConflict = errors.New("远端文件与拉取时的版本冲突")

// ProjectTransferError 将项目回传的 RPC 冲突映射为本机可识别的错误。
func ProjectTransferError(err error) error {
	var remoteErr *rpcRemoteError
	if errors.As(err, &remoteErr) && remoteErr.message == ErrRemoteFileConflict.Error() {
		return ErrRemoteFileConflict
	}
	return err
}

func validTransferSHA(value string) bool {
	var digest [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(digest)) {
		return false
	}
	_, err := hex.Decode(digest[:], []byte(value))
	return err == nil
}

// TransferInitReq 初始化或恢复一次大文件传输任务。
type TransferInitReq struct {
	TransferID     [16]byte `json:"tid"`
	FileName       string   `json:"file_name"`
	DestRelPath    string   `json:"dest_path,omitempty"`
	FileSize       int64    `json:"file_size"`
	BlockSize      int      `json:"block_size"`
	TotalChunks    uint32   `json:"total_chunks"`
	FileMode       uint32   `json:"file_mode,omitempty"`
	Fingerprint    string   `json:"fingerprint"`
	CommitSHA      string   `json:"commit_sha256,omitempty"`
	TargetSHA      string   `json:"target_sha256,omitempty"`
	SyncID         string   `json:"sync_id,omitempty"`
	ConflictPolicy string   `json:"conflict_policy,omitempty"`
}

// TransferInitReply 返回接收端持久化的实际块大小与已完成块位图（Bitmap）。
type TransferInitReply struct {
	TransferID  [16]byte             `json:"tid"`
	BlockSize   int                  `json:"block_size"`
	TotalChunks uint32               `json:"total_chunks"`
	DoneBitmap  []byte               `json:"done_bitmap"`
	DoneChunks  uint32               `json:"done_chunks"`
	TargetPath  string               `json:"target_path"`
	Committed   *TransferCommitReply `json:"committed,omitempty"`
}

type TransferCommitReq struct {
	TransferID  [16]byte `json:"tid"`
	TotalSHA256 string   `json:"total_sha256"`
}

type TransferCommitReply struct {
	SavedPath   string `json:"saved_path"`
	BackupPath  string `json:"backup_path,omitempty"`
	VerifiedSHA string `json:"verified_sha256"`
	Size        int64  `json:"size"`
}

type TransferAbortReq struct {
	TransferID [16]byte `json:"tid"`
}

type TransferHeartbeatReq struct {
	TransferID [16]byte `json:"tid"`
}

type ProjectDeleteReq struct {
	Path           string `json:"path"`
	ExpectedSHA256 string `json:"expected_sha256"`
}

type persistedTransferMeta struct {
	TransferID  string `json:"tid"`
	FileName    string `json:"file_name"`
	FileSize    int64  `json:"file_size"`
	BlockSize   int    `json:"block_size"`
	TotalChunks uint32 `json:"total_chunks"`
	Fingerprint string `json:"fingerprint"`
	Bitmap      []byte `json:"bitmap"`
}

type activeReceiveJob struct {
	mu             sync.Mutex
	writeCond      *sync.Cond
	tid            [16]byte
	ownerSess      *MuxSession
	root           *os.Root
	ownRoot        bool
	destVirtPath   string
	relFinal       string
	relPart        string
	relMeta        string
	externalPart   string
	finalDisplay   string
	partFile       *os.File
	fileSize       int64
	blockSize      int
	totalChunks    uint32
	fileMode       os.FileMode
	fingerprint    string
	targetSHA      string
	syncID         string
	conflictPolicy string
	bitmap         []byte
	doneChunks     uint32
	chunksSinceS   int
	lastSave       time.Time
	lastActive     time.Time
	lastEventLog   time.Time
	lastEventStep  int
	lastEventBytes int64
	inFlightWrites int
	committing     bool
	aborted        bool
	abortCh        chan struct{}
	abortOnce      sync.Once
	committed      *TransferCommitReply
}

func (j *activeReceiveJob) signalAbort() {
	j.abortOnce.Do(func() {
		close(j.abortCh)
	})
}

func (j *activeReceiveJob) closeRootIfOwned() {
	if j.ownRoot && j.root != nil {
		_ = j.root.Close()
		j.root = nil
		j.ownRoot = false
	}
}

// isReclaimableLocked 在持有 j.mu 的前提下判定旧任务是否已释放目标路径所有权：
// 1. 收到显式 transfer.abort；
// 2. 原所属会话已关闭或已被新连接接管；
// 3. 超出当前所处阶段的动态租约（分块期 90s；分块满等待发送端全文件哈希期按 downloadHashTimeout 动态保护）。
func (j *activeReceiveJob) isReclaimableLocked(now time.Time) bool {
	if j.aborted {
		return true
	}
	if j.committing {
		return false
	}
	if j.ownerSess != nil && isSessionClosed(j.ownerSess) {
		return true
	}
	budget := transferChunkLease
	if j.doneChunks >= j.totalChunks {
		budget = downloadHashTimeout(j.fileSize)
	}
	return now.Sub(j.lastActive) > budget
}

type completedReceiveJob struct {
	tid       [16]byte
	reply     TransferCommitReply
	info      os.FileInfo
	targetSHA string
}

// TransferReceiver 管理接收端所有正在进行或待断点恢复的大文件落盘任务，全流程运行在 *os.Root 内核沙箱内，并内置断线与空闲句柄自回收。
type TransferReceiver struct {
	consoleProgress  bool
	leaseOnly        bool // 托管任务只允许原子新建，绝不替换本地同名文件。
	mu               sync.Mutex
	box              *FSBox
	audit            *AuditLogger
	jobs             map[[16]byte]*activeReceiveJob
	watched          map[*MuxSession]bool
	backedUp         map[string]bool
	recent           []completedReceiveJob
	closed           bool
	closeCh          chan struct{}
	closeOnce        sync.Once
	onEvent          func(string)
	beforeSyncCommit func(root *os.Root, syncID, relFinal, policy string) (backupPath string, handled bool, err error)
	afterSyncCommit  func(syncID, relFinal, finalSHA string)
}

// SetSyncBackupHooks 注册同步落盘前后的统一回滚留底钩子。
// beforeCommitBackup 若在提交前需要由同步回滚仓留底，返回 handled=true；如果目标原件已留底或新建登记完成，backupPath 为备份标识。
func (r *TransferReceiver) SetSyncBackupHooks(
	before func(root *os.Root, syncID, relFinal, policy string) (backupPath string, handled bool, err error),
	after func(syncID, relFinal, finalSHA string),
) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.beforeSyncCommit = before
	r.afterSyncCommit = after
	r.mu.Unlock()
}

func NewTransferReceiver(box *FSBox, audit *AuditLogger, onEvent func(string)) *TransferReceiver {
	r := &TransferReceiver{
		box:      box,
		audit:    audit,
		jobs:     make(map[[16]byte]*activeReceiveJob),
		watched:  make(map[*MuxSession]bool),
		backedUp: make(map[string]bool),
		closeCh:  make(chan struct{}),
		onEvent:  onEvent,
	}
	go r.reapLoop()
	return r
}

func (r *TransferReceiver) reapLoop() {
	tk := time.NewTicker(15 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-r.closeCh:
			return
		case now := <-tk.C:
			r.reapIdleJobs(now)
		}
	}
}

func (r *TransferReceiver) watchSessionLocked(sess *MuxSession) {
	if sess == nil || r.closed || r.watched[sess] {
		return
	}
	r.watched[sess] = true
	go func() {
		select {
		case <-r.closeCh:
			return
		case <-sess.Done():
			r.onSessionClosed(sess)
		}
	}()
}

// onSessionClosed 在会话断开时立即持久化位图并释放普通上传的 *os.File / *os.Root 句柄，
// 防止 Windows 下悬空句柄锁死目录移动/删除，同时磁盘 .part + .meta.json 保持完整可随时续传。
func (r *TransferReceiver) onSessionClosed(sess *MuxSession) {
	var candidates []*activeReceiveJob
	r.mu.Lock()
	delete(r.watched, sess)
	for _, job := range r.jobs {
		if job.ownerSess == sess {
			candidates = append(candidates, job)
		}
	}
	r.mu.Unlock()

	for _, job := range candidates {
		r.parkOrReleaseJob(job, sess)
	}
}

func (r *TransferReceiver) parkOrReleaseJob(job *activeReceiveJob, closedSess *MuxSession) {
	job.mu.Lock()
	if (closedSess != nil && job.ownerSess != closedSess) || job.committing || job.committed != nil {
		job.mu.Unlock()
		return
	}
	// 无磁盘元数据位图的暂存模式（完整回滚暂存 / 项目冲突守卫）保留短暂重连窗口，交由 15s reapLoop 回收。
	if job.relMeta == "" {
		job.mu.Unlock()
		return
	}
	for job.inFlightWrites > 0 {
		job.writeCond.Wait()
	}
	if (closedSess != nil && job.ownerSess != closedSess) || job.committing || job.committed != nil {
		job.mu.Unlock()
		return
	}
	if job.partFile != nil {
		if !job.aborted {
			_ = job.partFile.Sync()
			_ = job.saveMetaLocked()
		}
		_ = job.partFile.Close()
		job.partFile = nil
	}
	job.closeRootIfOwned()
	job.mu.Unlock()

	r.mu.Lock()
	if r.jobs != nil && r.jobs[job.tid] == job {
		delete(r.jobs, job.tid)
	}
	r.mu.Unlock()
}

func (r *TransferReceiver) reapIdleJobs(now time.Time) {
	var candidates []*activeReceiveJob
	r.mu.Lock()
	for _, job := range r.jobs {
		candidates = append(candidates, job)
	}
	r.mu.Unlock()

	for _, job := range candidates {
		job.mu.Lock()
		if !job.isReclaimableLocked(now) {
			job.mu.Unlock()
			continue
		}
		// 若仅因断线且处于无磁盘位图的内存暂存任务，给 15s 重连宽限期避免瞬间闪断丢失内存位图。
		if !job.aborted && job.relMeta == "" && now.Sub(job.lastActive) < 15*time.Second {
			job.mu.Unlock()
			continue
		}
		for job.inFlightWrites > 0 || job.committing {
			job.writeCond.Wait()
		}
		if !job.isReclaimableLocked(time.Now()) {
			job.mu.Unlock()
			continue
		}
		if job.partFile != nil {
			if !job.aborted {
				_ = job.partFile.Sync()
				_ = job.saveMetaLocked()
			}
			_ = job.partFile.Close()
			job.partFile = nil
		}
		job.removeGuardedPart()
		job.closeRootIfOwned()
		job.mu.Unlock()

		r.mu.Lock()
		if r.jobs != nil && r.jobs[job.tid] == job {
			delete(r.jobs, job.tid)
		}
		r.mu.Unlock()
	}
}

// AbortAll 在五步撤销第 3 步立即关闭 closeCh 并唤醒所有在途整文件哈希与回滚备份扫描。
func (r *TransferReceiver) AbortAll() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() { close(r.closeCh) })
	if r.box != nil {
		r.box.Abort()
	}
	r.mu.Lock()
	r.closed = true
	for _, job := range r.jobs {
		job.signalAbort()
	}
	r.mu.Unlock()
}

func (r *TransferReceiver) CloseAll() {
	if r == nil {
		return
	}
	r.closeOnce.Do(func() { close(r.closeCh) })
	if r.box != nil {
		r.box.Abort()
	}
	r.mu.Lock()
	jobs := r.jobs
	r.closed = true
	r.jobs = nil
	r.watched = nil
	r.recent = nil
	r.mu.Unlock()

	for _, job := range jobs {
		job.signalAbort()
		job.mu.Lock()
		for job.inFlightWrites > 0 || job.committing {
			job.writeCond.Wait()
		}
		if job.partFile != nil {
			if !job.aborted {
				_ = job.partFile.Sync()
				_ = job.saveMetaLocked()
			}
			_ = job.partFile.Close()
			job.partFile = nil
		}
		job.removeGuardedPart()
		job.closeRootIfOwned()
		job.mu.Unlock()
	}
}

func expectedChunkTotal(fileSize int64, blockSize int) (uint32, error) {
	if fileSize < 0 || blockSize < 16*1024 || blockSize > MaxFrameChunkCap() {
		return 0, errors.New("传输块参数超出有效范围")
	}
	if fileSize == 0 {
		return 0, nil
	}
	chunks := (fileSize + int64(blockSize) - 1) / int64(blockSize)
	if chunks > maxTransferChunks {
		return 0, errors.New("文件分块总数超出安全限制")
	}
	return uint32(chunks), nil
}

func (r *TransferReceiver) waitCommitSettle(job *activeReceiveJob, maxWait time.Duration) {
	if job == nil || maxWait <= 0 {
		return
	}
	job.mu.Lock()
	if job.committing && !job.aborted && job.committed == nil {
		deadline := time.Now().Add(maxWait)
		timer := time.AfterFunc(maxWait, func() {
			job.mu.Lock()
			job.writeCond.Broadcast()
			job.mu.Unlock()
		})
		for job.committing && !job.aborted && job.committed == nil && time.Now().Before(deadline) {
			job.writeCond.Wait()
		}
		timer.Stop()
	}
	job.mu.Unlock()
}

func (r *TransferReceiver) HandleInitWithSession(sess *MuxSession, req TransferInitReq) (TransferInitReply, error) {
	if req.TargetSHA != "" && req.TargetSHA != transferTargetMissing && !validTransferSHA(req.TargetSHA) {
		return TransferInitReply{}, errors.New("远端基线 SHA-256 无效")
	}
	switch req.ConflictPolicy {
	case "", "create_only", "overwrite_backup", "overwrite":
	default:
		return TransferInitReply{}, fmt.Errorf("不支持的文件覆盖策略：%s", req.ConflictPolicy)
	}
	wantChunks, err := expectedChunkTotal(req.FileSize, req.BlockSize)
	if err != nil {
		return TransferInitReply{}, err
	}
	if req.TotalChunks != wantChunks {
		return TransferInitReply{}, errors.New("传输分块总数与文件大小不一致")
	}

	cleanedName := req.FileName
	if req.TargetSHA == "" {
		cleanedName = CleanUserPath(cleanedName)
	}
	safeBase := filepath.Base(strings.ReplaceAll(cleanedName, "\\", "/"))
	if safeBase == "" || safeBase == "." || safeBase == ".." || strings.ContainsAny(safeBase, "/\\:\x00") {
		return TransferInitReply{}, errors.New("目标文件名无效")
	}

	root, ownRoot, nativeFinal, finalDisplay, err := r.box.prepareReceiveTarget(req.DestRelPath, safeBase, req.TargetSHA)
	if err != nil {
		return TransferInitReply{}, err
	}
	cleanupRoot := func() {
		if ownRoot && root != nil {
			_ = root.Close()
		}
	}

	destVirtPath := filepath.ToSlash(nativeFinal)
	if r.box != nil && r.box.IsFullAccess() {
		destVirtPath = filepath.ToSlash(finalDisplay)
	}

	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			cleanupRoot()
			return TransferInitReply{}, errors.New("文件接收器已关闭")
		}
		existing := r.jobs[req.TransferID]
		if existing == nil {
			var pathConflict *activeReceiveJob
			for _, job := range r.jobs {
				if sameTransferPath(finalDisplay, job.finalDisplay) {
					pathConflict = job
					break
				}
			}
			if pathConflict == nil {
				reply, startErr := r.startJobLocked(sess, req, root, ownRoot, destVirtPath, nativeFinal, finalDisplay)
				if startErr == nil && reply.Committed == nil {
					r.watchSessionLocked(sess)
				}
				r.mu.Unlock()
				if startErr != nil {
					cleanupRoot()
					return TransferInitReply{}, startErr
				}
				if reply.Committed != nil {
					cleanupRoot()
				} else {
					r.reportInit(req, reply, safeBase)
				}
				return reply, nil
			}
			r.mu.Unlock()

			r.waitCommitSettle(pathConflict, 3*time.Second)
			r.mu.Lock()
			stillInJobs := r.jobs != nil && r.jobs[pathConflict.tid] == pathConflict
			r.mu.Unlock()
			if !stillInJobs {
				continue
			}

			// 存在另一个不同指纹/TransferID 的同名目标任务：若其已取消、原会话已断或租约过期，排空在途写后安全清理覆盖。
			if !r.tryReclaimConflictJob(pathConflict, true) {
				cleanupRoot()
				return TransferInitReply{}, errors.New("已有传输任务正在写入此目标文件")
			}
			continue
		}
		r.watchSessionLocked(sess)
		r.mu.Unlock()

		sameSpec := sameTransferPath(finalDisplay, existing.finalDisplay) &&
			req.FileSize == existing.fileSize &&
			req.Fingerprint == existing.fingerprint &&
			strings.EqualFold(req.TargetSHA, existing.targetSHA) &&
			req.SyncID == existing.syncID &&
			req.ConflictPolicy == existing.conflictPolicy

		if !sameSpec {
			r.waitCommitSettle(existing, 3*time.Second)
			if !r.tryReclaimConflictJob(existing, true) {
				cleanupRoot()
				return TransferInitReply{}, errors.New("已有同一传输编号的任务正在处理其他文件或目标路径")
			}
			continue
		}

		existing.mu.Lock()
		if existing.committing {
			deadline := time.Now().Add(3 * time.Second)
			timer := time.AfterFunc(3*time.Second, func() {
				existing.mu.Lock()
				existing.writeCond.Broadcast()
				existing.mu.Unlock()
			})
			for existing.committing && !existing.aborted && existing.committed == nil && time.Now().Before(deadline) {
				existing.writeCond.Wait()
			}
			timer.Stop()
		}
		if existing.committed != nil {
			committed := *existing.committed
			reply := TransferInitReply{
				TransferID:  req.TransferID,
				BlockSize:   existing.blockSize,
				TotalChunks: existing.totalChunks,
				TargetPath:  existing.finalDisplay,
				Committed:   &committed,
			}
			existing.mu.Unlock()
			cleanupRoot()
			return reply, nil
		}
		if existing.committing {
			existing.mu.Unlock()
			cleanupRoot()
			return TransferInitReply{}, errors.New("文件正在进行后台整文件校验，请稍后重试")
		}
		if existing.aborted || existing.partFile == nil {
			existing.mu.Unlock()
			_ = r.tryReclaimConflictJob(existing, false)
			continue
		}
		if req.ConflictPolicy == "create_only" && existing.root != nil {
			if _, lErr := existing.root.Lstat(existing.relFinal); lErr == nil {
				existing.mu.Unlock()
				cleanupRoot()
				return TransferInitReply{}, errors.New("目标文件已存在，已按不覆盖策略跳过")
			} else if !errors.Is(lErr, os.ErrNotExist) {
				existing.mu.Unlock()
				cleanupRoot()
				return TransferInitReply{}, fmt.Errorf("检查目标文件失败：%w", lErr)
			}
		}
		if sess != nil {
			existing.ownerSess = sess
		}
		existing.lastActive = time.Now()
		reply := TransferInitReply{
			TransferID:  req.TransferID,
			BlockSize:   existing.blockSize,
			TotalChunks: existing.totalChunks,
			DoneBitmap:  append([]byte(nil), existing.bitmap...),
			DoneChunks:  existing.doneChunks,
			TargetPath:  existing.finalDisplay,
		}
		existing.mu.Unlock()
		cleanupRoot()
		return reply, nil
	}
}

// tryReclaimConflictJob 在不持有 r.mu 的前提下检查并排空已释放所有权的旧任务，保持锁序 r.mu / job.mu 严格解耦。
func (r *TransferReceiver) tryReclaimConflictJob(job *activeReceiveJob, removeMismatchFiles bool) bool {
	job.mu.Lock()
	if !job.isReclaimableLocked(time.Now()) {
		job.mu.Unlock()
		return false
	}
	job.aborted = true
	job.signalAbort()
	for job.inFlightWrites > 0 || job.committing {
		job.writeCond.Wait()
	}
	if job.partFile != nil {
		_ = job.partFile.Close()
		job.partFile = nil
	}
	if removeMismatchFiles && job.root != nil {
		if job.relPart != "" {
			_ = job.root.Remove(job.relPart)
		}
		if job.relMeta != "" {
			_ = job.root.Remove(job.relMeta)
		}
	}
	job.removeGuardedPart()
	job.closeRootIfOwned()
	job.mu.Unlock()

	r.mu.Lock()
	if r.jobs != nil && r.jobs[job.tid] == job {
		delete(r.jobs, job.tid)
	}
	r.mu.Unlock()
	return true
}

func (r *TransferReceiver) HandleAbort(sess *MuxSession, req TransferAbortReq) error {
	r.mu.Lock()
	job := r.jobs[req.TransferID]
	r.mu.Unlock()
	if job == nil {
		return nil
	}

	job.mu.Lock()
	if sess != nil && job.ownerSess != nil && job.ownerSess != sess && !isSessionClosed(job.ownerSess) {
		job.mu.Unlock()
		return errors.New("无权中止其他活跃会话的传输任务")
	}
	job.aborted = true
	job.signalAbort()
	for job.inFlightWrites > 0 || job.committing {
		job.writeCond.Wait()
	}
	if job.partFile != nil {
		_ = job.partFile.Sync()
		_ = job.saveMetaLocked()
		_ = job.partFile.Close()
		job.partFile = nil
	}
	job.removeGuardedPart()
	target := job.finalDisplay
	job.closeRootIfOwned()
	job.mu.Unlock()

	r.mu.Lock()
	if r.jobs != nil && r.jobs[req.TransferID] == job {
		delete(r.jobs, req.TransferID)
	}
	r.mu.Unlock()

	if r.audit != nil {
		r.audit.Record("B", "transfer_abort", target, "发送端已取消当前上传并释放文件锁", true, nil)
	}
	return nil
}

func (r *TransferReceiver) HandleHeartbeat(sess *MuxSession, req TransferHeartbeatReq) error {
	r.mu.Lock()
	job := r.jobs[req.TransferID]
	r.mu.Unlock()
	if job == nil {
		return nil
	}
	job.mu.Lock()
	if !job.aborted && (sess == nil || job.ownerSess == nil || job.ownerSess == sess) {
		job.lastActive = time.Now()
	}
	job.mu.Unlock()
	return nil
}

func sameTransferPath(a, b string) bool {
	return a == b || (runtime.GOOS == "windows" && strings.EqualFold(a, b))
}

func normTransferBackupKey(p string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}

func (r *TransferReceiver) startJobLocked(
	sess *MuxSession,
	req TransferInitReq,
	root *os.Root,
	ownRoot bool,
	destVirtPath string,
	nativeFinal string,
	finalDisplay string,
) (TransferInitReply, error) {
	for _, job := range r.jobs {
		if sameTransferPath(finalDisplay, job.finalDisplay) {
			return TransferInitReply{}, errors.New("已有传输任务正在写入此目标文件")
		}
	}
	if req.CommitSHA != "" {
		for _, recent := range r.recent {
			if recent.tid == req.TransferID && sameTransferPath(recent.reply.SavedPath, finalDisplay) &&
				strings.EqualFold(recent.targetSHA, req.TargetSHA) &&
				recent.reply.Size == req.FileSize && stringsEqualFoldHex(recent.reply.VerifiedSHA, req.CommitSHA) {
				if current, err := root.Stat(nativeFinal); err == nil && current.Size() == recent.info.Size() &&
					current.ModTime().Equal(recent.info.ModTime()) && os.SameFile(recent.info, current) {
					return TransferInitReply{TransferID: req.TransferID, TargetPath: finalDisplay, Committed: &recent.reply}, nil
				}
			}
		}
	}
	if req.ConflictPolicy == "create_only" {
		if _, lErr := root.Lstat(nativeFinal); lErr == nil {
			return TransferInitReply{}, errors.New("目标文件已存在，已按不覆盖策略跳过")
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return TransferInitReply{}, fmt.Errorf("检查目标文件失败：%w", lErr)
		}
	}

	relPart := nativeFinal + ".assist.part"
	relMeta := nativeFinal + ".assist.meta.json"
	strict := r.box != nil && r.box.rollback != nil
	if strict {
		relPart = ""
		relMeta = ""
	} else if req.TargetSHA != "" {
		relPart = filepath.Join(filepath.Dir(nativeFinal), ".assist-project-"+rand.Text())
		relMeta = ""
	}

	bitmapBytes := int((req.TotalChunks + 7) / 8)
	bitmap := make([]byte, bitmapBytes)
	blockSize := req.BlockSize
	totalChunks := req.TotalChunks
	matchedHistory := false

	// 通过 *os.Root 安全读取可能存在的历史断点元数据；若为失配新文件则清空旧临时分块避免脏尾残留
	if relMeta != "" {
		rawMeta, _ := root.ReadFile(relMeta)
		var pm persistedTransferMeta
		if json.Unmarshal(rawMeta, &pm) == nil &&
			pm.Fingerprint == req.Fingerprint &&
			pm.FileSize == req.FileSize {
			if pmChunks, cErr := expectedChunkTotal(pm.FileSize, pm.BlockSize); cErr == nil &&
				pm.TotalChunks == pmChunks &&
				len(pm.Bitmap) == int((pm.TotalChunks+7)/8) {
				if st, pErr := root.Stat(relPart); pErr == nil && st.Mode().IsRegular() {
					blockSize = pm.BlockSize
					totalChunks = pm.TotalChunks
					bitmap = pm.Bitmap
					// 只认可临时文件实际长度能覆盖的分块。
					for i := uint32(0); i < totalChunks; i++ {
						if int64(i)*int64(blockSize)+chunkLenAt(req.FileSize, blockSize, i) > st.Size() {
							clearBit(bitmap, i)
						}
					}
					matchedHistory = true
				}
			}
		}
	}

	var pf *os.File
	var err error
	var externalPart string
	if strict {
		pf, err = os.CreateTemp(r.box.rollback.stagingDir(), "upload-*")
		if err == nil {
			externalPart = pf.Name()
		}
	} else {
		if fi, lErr := root.Lstat(relPart); r.leaseOnly && !matchedHistory && lErr == nil && fi.Size() > 0 {
			return TransferInitReply{}, errors.New("已有不同任务的同名断点，已保留，请另选接收目录")
		} else if lErr == nil && !fi.Mode().IsRegular() {
			return TransferInitReply{}, errors.New("临时分块文件路径存在异常非普通文件")
		}
		openFlags := os.O_CREATE | os.O_RDWR
		if req.TargetSHA != "" {
			openFlags |= os.O_EXCL
		} else if !matchedHistory {
			openFlags |= os.O_TRUNC
		}
		pf, err = root.OpenFile(relPart, openFlags, 0600)
	}
	if err != nil {
		return TransferInitReply{}, fmt.Errorf("无法打开临时接收文件：%w", err)
	}
	if req.FileSize == 0 {
		_ = pf.Truncate(0)
	}

	doneCount := countBitmapOnes(bitmap, totalChunks)
	perm := os.FileMode(0644)
	if req.FileMode != 0 {
		perm = os.FileMode(req.FileMode) & 0777
	}

	now := time.Now()
	initStep := 0
	if totalChunks > 0 {
		initStep = int((uint64(doneCount) * 5) / uint64(totalChunks))
	}
	job := &activeReceiveJob{
		tid:            req.TransferID,
		ownerSess:      sess,
		root:           root,
		ownRoot:        ownRoot,
		destVirtPath:   destVirtPath,
		relFinal:       nativeFinal,
		relPart:        relPart,
		relMeta:        relMeta,
		externalPart:   externalPart,
		finalDisplay:   finalDisplay,
		partFile:       pf,
		fileSize:       req.FileSize,
		blockSize:      blockSize,
		totalChunks:    totalChunks,
		fileMode:       perm,
		fingerprint:    req.Fingerprint,
		targetSHA:      req.TargetSHA,
		syncID:         req.SyncID,
		conflictPolicy: req.ConflictPolicy,
		bitmap:         bitmap,
		doneChunks:     doneCount,
		lastSave:       now,
		lastActive:     now,
		lastEventLog:   now,
		lastEventStep:  initStep,
		abortCh:        make(chan struct{}),
	}
	job.lastEventBytes = job.receivedBytes()
	job.writeCond = sync.NewCond(&job.mu)
	if err := job.saveMetaLocked(); err != nil {
		_ = pf.Close()
		return TransferInitReply{}, fmt.Errorf("无法建立传输断点：%w", err)
	}
	r.jobs[req.TransferID] = job

	return TransferInitReply{
		TransferID:  req.TransferID,
		BlockSize:   blockSize,
		TotalChunks: totalChunks,
		DoneBitmap:  append([]byte(nil), bitmap...),
		DoneChunks:  doneCount,
		TargetPath:  finalDisplay,
	}, nil
}

func (r *TransferReceiver) reportInit(req TransferInitReq, reply TransferInitReply, safeBase string) {
	if r.onEvent != nil {
		if reply.DoneChunks > 0 {
			r.onEvent(fmt.Sprintf("断点续传接入：%s（已恢复 %d/%d 块）", safeBase, reply.DoneChunks, reply.TotalChunks))
		} else {
			r.onEvent(fmt.Sprintf("开始接收文件：%s（总计 %s）", safeBase, FormatBytes(req.FileSize)))
		}
	}
	if r.audit != nil {
		r.audit.Record("B", "transfer_init", reply.TargetPath, fmt.Sprintf("size=%d resumed_chunks=%d/%d", req.FileSize, reply.DoneChunks, reply.TotalChunks), true, nil)
	}
}

func (r *TransferReceiver) HandleChunk(cf ChunkFrame) ChunkAck {
	r.mu.Lock()
	job := r.jobs[cf.TransferID]
	r.mu.Unlock()
	if job == nil {
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "未找到对应的传输任务，请重新初始化"}
	}

	if cf.Index >= job.totalChunks {
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "分块序号越界"}
	}
	wantOff := int64(cf.Index) * int64(job.blockSize)
	wantLen := chunkLenAt(job.fileSize, job.blockSize, cf.Index)
	if cf.Offset != wantOff || int64(cf.RawLen) != wantLen {
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "分块偏移或长度与传输任务元数据不一致"}
	}

	var raw []byte
	if cf.Compressed {
		var fr io.ReadCloser
		if pooled := flateReaderPool.Get(); pooled != nil {
			if resetter, ok := pooled.(flate.Resetter); ok && resetter.Reset(bytes.NewReader(cf.Data), nil) == nil {
				fr = pooled.(io.ReadCloser)
			}
		}
		if fr == nil {
			fr = flate.NewReader(bytes.NewReader(cf.Data))
		}
		dec, err := io.ReadAll(io.LimitReader(fr, wantLen+1))
		_ = fr.Close()
		if resetter, ok := fr.(flate.Resetter); ok {
			_ = resetter.Reset(bytes.NewReader(nil), nil)
			flateReaderPool.Put(fr)
		}
		if err != nil || int64(len(dec)) != wantLen {
			return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "分块解压校验失败"}
		}
		raw = dec
	} else {
		if int64(len(cf.Data)) != wantLen {
			return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "未压缩分块载荷长度不符"}
		}
		raw = cf.Data
	}

	sum := sha256.Sum256(raw)
	if sum != cf.SHA256 {
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "分块 SHA-256 哈希不匹配"}
	}

	job.mu.Lock()
	if job.aborted || job.partFile == nil {
		job.mu.Unlock()
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "临时文件已关闭或任务已取消"}
	}
	job.lastActive = time.Now()
	if hasBit(job.bitmap, cf.Index) {
		job.mu.Unlock()
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: true}
	}
	job.inFlightWrites++
	pf := job.partFile
	job.mu.Unlock()

	// 在 job.mu 之外执行分块 WriteAt，通过 inFlightWrites 保证回收/关闭严格等待在途写归零
	_, writeErr := pf.WriteAt(raw, wantOff)

	var milestoneMsg string
	job.mu.Lock()
	job.inFlightWrites--
	job.writeCond.Broadcast()
	if writeErr != nil {
		job.mu.Unlock()
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "磁盘写入失败: " + writeErr.Error()}
	}
	if job.aborted || job.partFile == nil {
		job.mu.Unlock()
		return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "传输任务已取消"}
	}
	markedNew := false
	if !hasBit(job.bitmap, cf.Index) {
		setBit(job.bitmap, cf.Index)
		job.doneChunks++
		job.chunksSinceS++
		markedNew = true
	}
	now := time.Now()
	job.lastActive = now

	if r.consoleProgress && r.onEvent != nil {
		elapsed := now.Sub(job.lastEventLog)
		if job.doneChunks == job.totalChunks && job.lastEventBytes != job.fileSize {
			milestoneMsg = "分块收齐，等待整文件校验：" + sanitizeSingleLine(filepath.Base(job.relFinal))
			job.lastEventBytes = job.fileSize
		} else if elapsed >= 3*time.Second && job.doneChunks < job.totalChunks {
			n := job.receivedBytes()
			milestoneMsg = transferLine("接收 "+filepath.Base(job.relFinal), n, job.fileSize, float64(n-job.lastEventBytes)/elapsed.Seconds())
			job.lastEventLog, job.lastEventBytes = now, n
		}
	} else if r.onEvent != nil && job.fileSize >= 8<<20 && job.totalChunks > 0 && job.doneChunks < job.totalChunks {
		step := int((uint64(job.doneChunks) * 5) / uint64(job.totalChunks))
		if step > job.lastEventStep && now.Sub(job.lastEventLog) >= 3*time.Second {
			job.lastEventStep = step
			job.lastEventLog = now
			pct := float64(job.doneChunks) * 100.0 / float64(job.totalChunks)
			milestoneMsg = fmt.Sprintf("接收进度：%s  %.0f%%（%d/%d 块）", filepath.Base(job.relFinal), pct, job.doneChunks, job.totalChunks)
		}
	}

	if job.chunksSinceS >= 16 || now.Sub(job.lastSave) >= 1500*time.Millisecond || job.doneChunks == job.totalChunks {
		if job.partFile != nil {
			if syncErr := job.partFile.Sync(); syncErr != nil {
				if markedNew {
					clearBit(job.bitmap, cf.Index)
					job.doneChunks--
					if job.chunksSinceS > 0 {
						job.chunksSinceS--
					}
				}
				job.mu.Unlock()
				return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "磁盘同步失败，请重试该分块：" + syncErr.Error()}
			}
		}
		if err := job.saveMetaLocked(); err != nil {
			if markedNew {
				clearBit(job.bitmap, cf.Index)
				job.doneChunks--
				if job.chunksSinceS > 0 {
					job.chunksSinceS--
				}
			}
			job.mu.Unlock()
			return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, Error: "无法保存续传进度：" + err.Error()}
		}
		job.chunksSinceS = 0
		job.lastSave = now
	}
	job.mu.Unlock()

	if milestoneMsg != "" && r.onEvent != nil {
		r.onEvent(milestoneMsg)
	}
	return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: true}
}

func (r *TransferReceiver) withBoxPathLock(job *activeReceiveJob, fn func() error) error {
	if r.box != nil {
		key := r.box.commitLockKey(job.root, job.destVirtPath, job.relFinal)
		r.box.treeMu.RLock()
		unlockPath := r.box.lockPath(key)
		defer func() {
			unlockPath()
			r.box.treeMu.RUnlock()
		}()
	}
	return fn()
}

func (r *TransferReceiver) HandleCommitWithContext(ctx context.Context, sess *MuxSession, req TransferCommitReq) (TransferCommitReply, error) {
	r.mu.Lock()
	job := r.jobs[req.TransferID]
	bakKey := ""
	preserveExistingBak := false
	beforeHook := r.beforeSyncCommit
	afterHook := r.afterSyncCommit
	if job != nil {
		bakKey = normTransferBackupKey(job.finalDisplay)
		preserveExistingBak = r.backedUp[bakKey]
	}
	r.mu.Unlock()
	if job == nil {
		return TransferCommitReply{}, errors.New("传输会话不存在")
	}

	job.mu.Lock()
	if job.committed != nil {
		reply := *job.committed
		job.mu.Unlock()
		if !stringsEqualFoldHex(reply.VerifiedSHA, req.TotalSHA256) {
			return TransferCommitReply{}, errors.New("已提交文件的 SHA-256 与本次请求不一致")
		}
		return reply, nil
	}
	if job.committing {
		job.mu.Unlock()
		return TransferCommitReply{}, errors.New("文件正在进行后台整文件校验，请稍后重试")
	}
	if job.aborted || job.partFile == nil || job.root == nil {
		job.mu.Unlock()
		return TransferCommitReply{}, errors.New("临时接收文件已关闭，请重新发起传输")
	}
	for job.inFlightWrites > 0 {
		job.writeCond.Wait()
	}
	if job.aborted || job.partFile == nil || job.root == nil {
		job.mu.Unlock()
		return TransferCommitReply{}, errors.New("临时接收文件已关闭，请重新发起传输")
	}
	if job.doneChunks < job.totalChunks {
		missing := job.totalChunks - job.doneChunks
		job.mu.Unlock()
		return TransferCommitReply{}, fmt.Errorf("仍有 %d 个分块未确认落盘", missing)
	}

	job.committing = true
	job.lastActive = time.Now()
	partFile := job.partFile
	fileSize := job.fileSize
	abortCh := job.abortCh
	job.mu.Unlock()

	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	var emit func(string)
	if r.consoleProgress {
		emit = r.onEvent
	}
	actualHex, verifyErr := hashPartFileInterruptible(ctx, sessDone, abortCh, r.closeCh, partFile, fileSize, emit)

	job.mu.Lock()
	job.committing = false
	job.writeCond.Broadcast()
	if job.aborted || job.partFile != partFile {
		job.mu.Unlock()
		if verifyErr != nil {
			return TransferCommitReply{}, verifyErr
		}
		return TransferCommitReply{}, errors.New("传输会话已被关闭，提交已取消")
	}
	if verifyErr != nil {
		job.mu.Unlock()
		return TransferCommitReply{}, verifyErr
	}
	if !stringsEqualFoldHex(actualHex, req.TotalSHA256) {
		clear(job.bitmap)
		job.doneChunks = 0
		job.chunksSinceS = 0
		verifyErr := fmt.Errorf("整文件 SHA-256 校验不一致（期望 %s，实际 %s），请重新发送", req.TotalSHA256, actualHex)
		if err := job.saveMetaLocked(); err != nil {
			if rmErr := job.root.Remove(job.relMeta); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				verifyErr = errors.Join(verifyErr, fmt.Errorf("无法清除无效的断点记录：%w", rmErr))
			}
		}
		job.mu.Unlock()
		return TransferCommitReply{}, verifyErr
	}

	closeErr := job.partFile.Close()
	job.partFile = nil
	var backupDisplay string
	var handledByHook bool
	var info os.FileInfo
	if closeErr == nil {
		var relBak string
		var hookBackupPath string
		if job.externalPart != "" {
			info, closeErr = r.box.commitStagedRollbackUpload(ctx, sessDone, job, actualHex)
		} else if r.leaseOnly && job.syncID == "" && job.conflictPolicy == "" {
			info, closeErr = commitProjectFile(ctx, sessDone, job.root, job.relPart, job.relFinal, 0600, transferTargetMissing, actualHex)
		} else if job.targetSHA != "" {
			// 通过 FSBox 两级路径协调锁原子替换落盘，防止与并发 Edit/Delete/Move 踩踏
			relBak, info, closeErr = r.box.commitReceivedPart(ctx, sessDone, job.root, job.destVirtPath, job.relPart, job.relFinal, job.fileMode, job.targetSHA, actualHex, preserveExistingBak)
		} else if job.syncID != "" || job.conflictPolicy != "" {
			if r.box != nil && r.box.fullBackup != nil && beforeHook == nil && job.conflictPolicy != "create_only" {
				relBak, info, closeErr = r.box.commitReceivedPart(ctx, sessDone, job.root, job.destVirtPath, job.relPart, job.relFinal, job.fileMode, "", actualHex, preserveExistingBak)
			} else {
				closeErr = r.withBoxPathLock(job, func() error {
					var cErr error
					hookBackupPath, handledByHook, relBak, info, cErr = replaceReceivedFileWithSyncPolicy(
						job.root, job.relPart, job.relFinal, job.fileMode,
						job.conflictPolicy, job.syncID, actualHex, preserveExistingBak,
						beforeHook, afterHook,
					)
					return cErr
				})
			}
		} else if r.box != nil {
			// 通过 FSBox 两级路径协调锁原子替换落盘，防止与并发 Edit/Delete/Move 踩踏
			relBak, info, closeErr = r.box.commitReceivedPart(ctx, sessDone, job.root, job.destVirtPath, job.relPart, job.relFinal, job.fileMode, job.targetSHA, actualHex, preserveExistingBak)
		} else {
			relBak, closeErr = replaceReceivedFileInRootOpt(job.root, job.relPart, job.relFinal, preserveExistingBak)
			if closeErr == nil {
				_ = job.root.Chmod(job.relFinal, job.fileMode)
				if saved, oErr := job.root.Open(job.relFinal); oErr == nil {
					info, _ = saved.Stat()
					_ = saved.Close()
				}
			}
		}
		if handledByHook {
			backupDisplay = hookBackupPath
		} else if relBak != "" {
			backupDisplay = job.finalDisplay + ".assist.bak"
		}
	}
	if closeErr != nil {
		locked := isTargetFileLockedError(job.root, job.relFinal, closeErr)
		if locked {
			if !isFileLockedError(closeErr) {
				closeErr = wrapCommitLockedOrFail(job.root, "提交目标文件失败", job.relFinal, closeErr)
			}
			_ = job.saveMetaLocked()
		}
		var reopenErr error
		if job.externalPart != "" {
			job.partFile, reopenErr = os.OpenFile(job.externalPart, os.O_RDWR, 0)
		} else {
			job.partFile, reopenErr = job.root.OpenFile(job.relPart, os.O_RDWR, 0)
		}
		if reopenErr != nil {
			if !locked {
				job.removeGuardedPart()
			}
			job.closeRootIfOwned()
			job.mu.Unlock()
			r.mu.Lock()
			if r.jobs != nil {
				delete(r.jobs, job.tid)
			}
			r.mu.Unlock()
			return TransferCommitReply{}, errors.Join(closeErr, fmt.Errorf("重新打开临时接收文件失败：%w", reopenErr))
		}
		job.mu.Unlock()
		return TransferCommitReply{}, closeErr
	}

	if job.relMeta != "" {
		_ = job.root.Remove(job.relMeta)
	}
	if job.externalPart != "" {
		job.removeGuardedPart()
	}
	job.closeRootIfOwned()

	reply := TransferCommitReply{
		SavedPath:   job.finalDisplay,
		BackupPath:  backupDisplay,
		VerifiedSHA: actualHex,
		Size:        job.fileSize,
	}
	job.committed = &reply
	job.mu.Unlock()

	// 注册表更新严格置于 job.mu 之外，彻底杜绝 job.mu -> r.mu 锁逆序。
	r.mu.Lock()
	if r.jobs != nil {
		delete(r.jobs, job.tid)
	}
	if !handledByHook && backupDisplay != "" && r.backedUp != nil {
		r.backedUp[bakKey] = true
	}
	if !r.closed {
		r.recent = slices.DeleteFunc(r.recent, func(previous completedReceiveJob) bool {
			return sameTransferPath(previous.reply.SavedPath, job.finalDisplay)
		})
		if info != nil {
			const recentCommitLimit = 32
			if len(r.recent) == recentCommitLimit {
				copy(r.recent, r.recent[1:])
				r.recent = r.recent[:recentCommitLimit-1]
			}
			r.recent = append(r.recent, completedReceiveJob{job.tid, reply, info, job.targetSHA})
		}
	}
	r.mu.Unlock()

	if r.onEvent != nil {
		r.onEvent(fmt.Sprintf("文件接收完成并校验通过：%s（SHA256=%s...）", reply.SavedPath, reply.VerifiedSHA[:12]))
	}
	if r.audit != nil {
		r.audit.Record("B", "transfer_commit", reply.SavedPath, fmt.Sprintf("size=%d sha256=%s", reply.Size, reply.VerifiedSHA), true, nil)
	}
	return reply, nil
}

// hashPartFileInterruptible 在不持有会话锁的前提下完成截断、落盘与可中断整文件哈希。
func hashPartFileInterruptible(
	ctx context.Context,
	sessDone <-chan struct{},
	abortCh <-chan struct{},
	closeCh <-chan struct{},
	pf *os.File,
	size int64, emit func(string),
) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := pf.Truncate(size); err != nil {
		return "", err
	}
	if err := pf.Sync(); err != nil {
		return "", err
	}
	if _, err := pf.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hashCtx, cancel := context.WithTimeout(ctx, downloadHashTimeout(size))
	defer cancel()

	h := sha256.New()
	if _, err := io.Copy(h, downloadHashReader{
		ctx:         hashCtx,
		sessionDone: sessDone,
		abortCh:     abortCh,
		closeCh:     closeCh,
		source:      withHashProgress(io.LimitReader(pf, size), size, "接收校验 SHA-256", emit),
	}); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkProjectParents 确保项目路径没有通过符号链接或目录联接重定向。
func checkProjectParents(root *os.Root, rel string, create bool) error {
	parent := filepath.Dir(rel)
	if parent == "." {
		return nil
	}
	current := ""
	for _, component := range strings.Split(filepath.ToSlash(parent), "/") {
		current = filepath.Join(current, component)
		info, err := root.Lstat(current)
		if create && errors.Is(err, os.ErrNotExist) {
			if err := root.Mkdir(current, 0755); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			info, err = root.Lstat(current)
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrRemoteFileConflict
		}
	}
	return nil
}

// checkProjectTarget 核对项目基线与当前目标，并在读完后重新检查文件身份。
func checkProjectTarget(ctx context.Context, sessDone <-chan struct{}, root *os.Root, rel, expectedSHA, newSHA string) (os.FileInfo, bool, error) {
	if err := checkProjectParents(root, rel, false); err != nil {
		return nil, false, err
	}
	info, err := root.Lstat(rel)
	if expectedSHA == transferTargetMissing && errors.Is(err, os.ErrNotExist) {
		return nil, false, ctx.Err()
	}
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, ErrRemoteFileConflict
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !os.SameFile(info, opened) {
		return nil, false, ErrRemoteFileConflict
	}
	actualSHA, err := hashDownloadFile(ctx, sessDone, io.LimitReader(f, info.Size()))
	if err != nil {
		return nil, false, err
	}
	if err := checkProjectParents(root, rel, false); err != nil {
		return nil, false, err
	}
	current, err := root.Lstat(rel)
	if err != nil {
		return nil, false, err
	}
	if !os.SameFile(info, current) || info.Size() != current.Size() || !info.ModTime().Equal(current.ModTime()) {
		return nil, false, ErrRemoteFileConflict
	}
	alreadyApplied := stringsEqualFoldHex(actualSHA, newSHA)
	if !alreadyApplied && !stringsEqualFoldHex(actualSHA, expectedSHA) {
		return nil, false, ErrRemoteFileConflict
	}
	return current, alreadyApplied, ctx.Err()
}

func commitProjectFile(ctx context.Context, sessDone <-chan struct{}, root *os.Root, part, final string, mode os.FileMode, targetSHA, newSHA string) (os.FileInfo, error) {
	previous, alreadyApplied, err := checkProjectTarget(ctx, sessDone, root, final, targetSHA, newSHA)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrRemoteFileConflict
	}
	if err != nil {
		return nil, err
	}
	if alreadyApplied {
		_ = root.Remove(part)
		return previous, nil
	}
	if previous != nil {
		mode = previous.Mode().Perm()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := root.Chmod(part, mode); err != nil {
		return nil, err
	}
	if previous == nil {
		// Link 原子地要求目标仍不存在，避免和本机新建文件互相覆盖。
		if err := root.Link(part, final); err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil, ErrRemoteFileConflict
			}
			if !isHardLinkUnsupported(err) {
				return nil, err
			}
			if _, lErr := root.Lstat(final); lErr == nil {
				return nil, ErrRemoteFileConflict
			} else if !errors.Is(lErr, os.ErrNotExist) {
				return nil, lErr
			}
			if rErr := root.Rename(part, final); rErr != nil {
				return nil, rErr
			}
		} else {
			_ = root.Remove(part)
		}
	} else {
		restoreRO := clearReadOnlyInRoot(root, final)
		if err := root.Rename(part, final); err != nil {
			restoreRO()
			return nil, err
		}
	}
	info, _ := root.Stat(final)
	return info, nil
}

func wrapCommitLockedOrFail(root *os.Root, op, relFinal string, err error) error {
	if isTargetFileLockedError(root, relFinal, err) {
		return fmt.Errorf("%s目标文件正在被其他程序占用（%s）：%w", fileLockedErrPrefix, relFinal, err)
	}
	return fmt.Errorf("%s：%w", op, err)
}

func statFinalInRoot(root *os.Root, relFinal string) os.FileInfo {
	if saved, oErr := root.Open(relFinal); oErr == nil {
		info, _ := saved.Stat()
		_ = saved.Close()
		return info
	}
	info, _ := root.Stat(relFinal)
	return info
}

func publishOverwriteInRoot(root *os.Root, relPart, relFinal string, targetExists bool) error {
	if !targetExists {
		return root.Rename(relPart, relFinal)
	}
	err := root.Rename(relPart, relFinal)
	if err == nil {
		return nil
	}
	if !isFileLockedError(err) && !(runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)) {
		return err
	}
	var suffix [4]byte
	_, _ = rand.Read(suffix[:])
	oldTmp := filepath.Join(filepath.Dir(relFinal), ".assist-sync-old-"+hex.EncodeToString(suffix[:]))
	if mvErr := root.Rename(relFinal, oldTmp); mvErr != nil {
		return err
	}
	if putErr := root.Rename(relPart, relFinal); putErr != nil {
		_ = root.Rename(oldTmp, relFinal)
		return putErr
	}
	_ = root.Remove(oldTmp)
	return nil
}

func replaceReceivedFileWithSyncPolicy(
	root *os.Root,
	relPart, relFinal string,
	mode os.FileMode,
	policy, syncID, finalSHA string,
	preserveExistingBak bool,
	beforeHook func(root *os.Root, syncID, relFinal, policy string) (string, bool, error),
	afterHook func(syncID, relFinal, finalSHA string),
) (hookBak string, handled bool, relBak string, info os.FileInfo, err error) {
	if policy == "create_only" {
		if _, lErr := root.Lstat(relFinal); lErr == nil {
			return "", false, "", nil, errors.New("目标文件已存在，已按不覆盖策略跳过")
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return "", false, "", nil, fmt.Errorf("检查目标文件失败：%w", lErr)
		}
		if beforeHook != nil && syncID != "" {
			hookBak, handled, err = beforeHook(root, syncID, relFinal, policy)
			if err != nil {
				return "", false, "", nil, err
			}
		}
		if mode != 0 {
			_ = root.Chmod(relPart, mode)
		}
		if lErr := root.Link(relPart, relFinal); lErr != nil {
			if errors.Is(lErr, os.ErrExist) {
				return "", false, "", nil, errors.New("目标文件已存在，已按不覆盖策略跳过")
			}
			if !isHardLinkUnsupported(lErr) {
				return "", false, "", nil, wrapCommitLockedOrFail(root, "提交目标文件失败", relFinal, lErr)
			}
			if _, sErr := root.Lstat(relFinal); sErr == nil {
				return "", false, "", nil, errors.New("目标文件已存在，已按不覆盖策略跳过")
			} else if !errors.Is(sErr, os.ErrNotExist) {
				return "", false, "", nil, fmt.Errorf("检查目标文件失败：%w", sErr)
			}
			if rErr := root.Rename(relPart, relFinal); rErr != nil {
				return "", false, "", nil, wrapCommitLockedOrFail(root, "提交目标文件失败", relFinal, rErr)
			}
		} else {
			_ = root.Remove(relPart)
		}
		if handled && afterHook != nil && syncID != "" {
			afterHook(syncID, relFinal, finalSHA)
		}
		return hookBak, handled, "", statFinalInRoot(root, relFinal), nil
	}

	st, lErr := root.Lstat(relFinal)
	if lErr == nil && st.IsDir() {
		return "", false, "", nil, errors.New("提交目标已是目录")
	}
	if lErr != nil && !errors.Is(lErr, os.ErrNotExist) {
		return "", false, "", nil, fmt.Errorf("检查提交目标失败：%w", lErr)
	}
	targetExists := lErr == nil

	if beforeHook != nil && syncID != "" {
		hookBak, handled, err = beforeHook(root, syncID, relFinal, policy)
		if err != nil {
			return "", false, "", nil, err
		}
	}
	if handled {
		restoreRO := func() {}
		if targetExists {
			restoreRO = clearReadOnlyInRoot(root, relFinal)
		}
		if rErr := publishOverwriteInRoot(root, relPart, relFinal, targetExists); rErr != nil {
			restoreRO()
			return "", false, "", nil, wrapCommitLockedOrFail(root, "提交目标文件失败", relFinal, rErr)
		}
		if mode != 0 {
			_ = root.Chmod(relFinal, mode)
		}
		if afterHook != nil && syncID != "" {
			afterHook(syncID, relFinal, finalSHA)
		}
		return hookBak, true, "", statFinalInRoot(root, relFinal), nil
	}

	if policy == "overwrite" {
		restoreRO := func() {}
		if targetExists {
			restoreRO = clearReadOnlyInRoot(root, relFinal)
		}
		if rErr := publishOverwriteInRoot(root, relPart, relFinal, targetExists); rErr != nil {
			restoreRO()
			return "", false, "", nil, wrapCommitLockedOrFail(root, "提交目标文件失败", relFinal, rErr)
		}
	} else {
		relBak, err = replaceReceivedFileInRootOpt(root, relPart, relFinal, preserveExistingBak)
		if err != nil {
			return "", false, "", nil, err
		}
	}
	if mode != 0 {
		_ = root.Chmod(relFinal, mode)
	}
	return "", false, relBak, statFinalInRoot(root, relFinal), nil
}

func replaceReceivedFileInRoot(root *os.Root, relPart, relFinal string) (string, error) {
	return replaceReceivedFileInRootOpt(root, relPart, relFinal, false)
}

func replaceReceivedFileInRootOpt(root *os.Root, relPart, relFinal string, preserveExistingBak bool) (string, error) {
	relBackup := ""
	keptInitialBak := false
	restoreRO := func() {}
	st, err := root.Lstat(relFinal)
	switch {
	case err == nil:
		if st.IsDir() {
			return "", errors.New("提交目标已是目录")
		}
		relBackup = relFinal + ".assist.bak"
		bSt, bErr := root.Lstat(relBackup)
		if bErr == nil {
			if bSt.IsDir() {
				return "", fmt.Errorf("备份路径 %s 已是目录，无法覆盖", relBackup)
			}
			if preserveExistingBak && bSt.Mode().IsRegular() {
				// 同会话内二次上传覆盖：保留本场会话首次改动前的最初原版 .assist.bak，不冲掉用户真原件。
				keptInitialBak = true
			} else {
				restoreBakRO := clearReadOnlyInRoot(root, relBackup)
				if rmErr := root.Remove(relBackup); rmErr != nil {
					restoreBakRO()
					if isTargetFileLockedError(root, relBackup, rmErr) {
						return "", fmt.Errorf("%s目标文件正在被其他程序占用（%s）：%w", fileLockedErrPrefix, relFinal, rmErr)
					}
				}
			}
		}
		restoreRO = clearReadOnlyInRoot(root, relFinal)
		if !keptInitialBak {
			if err := root.Rename(relFinal, relBackup); err != nil {
				restoreRO()
				return "", wrapCommitLockedOrFail(root, "备份原目标文件失败", relFinal, err)
			}
		}
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("检查提交目标失败：%w", err)
	}

	if err := root.Rename(relPart, relFinal); err != nil {
		commitErr := wrapCommitLockedOrFail(root, "提交目标文件失败", relFinal, err)
		if relBackup != "" && !keptInitialBak {
			if _, err := root.Lstat(relFinal); !errors.Is(err, os.ErrNotExist) {
				return "", errors.Join(commitErr, fmt.Errorf("无法安全恢复原目标，原文件仍在 %s", relBackup))
			}
			if err := root.Rename(relBackup, relFinal); err != nil {
				return "", errors.Join(commitErr, fmt.Errorf("恢复原目标文件失败，备份文件位于 %s：%w", relBackup, err))
			}
		}
		restoreRO()
		return "", commitErr
	}
	return relBackup, nil
}

func (j *activeReceiveJob) saveMetaLocked() error {
	if j.relMeta == "" {
		return nil
	}
	if j.root == nil {
		return errors.New("目标根句柄已关闭")
	}
	pm := persistedTransferMeta{
		TransferID:  hex.EncodeToString(j.tid[:]),
		FileName:    filepath.Base(j.relFinal),
		FileSize:    j.fileSize,
		BlockSize:   j.blockSize,
		TotalChunks: j.totalChunks,
		Fingerprint: j.fingerprint,
		Bitmap:      j.bitmap,
	}
	raw, err := json.Marshal(pm)
	if err != nil {
		return err
	}
	tmp := j.relMeta + ".tmp"
	file, err := j.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if e := file.Close(); err == nil {
		err = e
	}
	if err != nil {
		_ = j.root.Remove(tmp)
		return err
	}
	if err = j.root.Rename(tmp, j.relMeta); err != nil {
		_ = j.root.Remove(tmp)
		return err
	}
	return nil
}

func (j *activeReceiveJob) removeGuardedPart() {
	if j.externalPart != "" {
		_ = os.Remove(j.externalPart)
	} else if j.targetSHA != "" && j.root != nil {
		_ = jobRemoveQuiet(j.root, j.relPart)
	}
}

func jobRemoveQuiet(root *os.Root, rel string) error {
	if root == nil || rel == "" {
		return nil
	}
	return root.Remove(rel)
}

func MaxFrameChunkCap() int { return 2 << 20 }

func hasBit(bm []byte, idx uint32) bool {
	byteIdx := int(idx / 8)
	if byteIdx >= len(bm) {
		return false
	}
	return (bm[byteIdx] & (1 << (idx % 8))) != 0
}

func setBit(bm []byte, idx uint32) {
	byteIdx := int(idx / 8)
	if byteIdx < len(bm) {
		bm[byteIdx] |= 1 << (idx % 8)
	}
}

func clearBit(bm []byte, idx uint32) {
	byteIdx := int(idx / 8)
	if byteIdx < len(bm) {
		bm[byteIdx] &^= 1 << (idx % 8)
	}
}

func countBitmapOnes(bm []byte, total uint32) uint32 {
	var n uint32
	for i := uint32(0); i < total; i++ {
		if hasBit(bm, i) {
			n++
		}
	}
	return n
}

func stringsEqualFoldHex(a, b string) bool {
	return a != "" && len(a) == len(b) && strings.EqualFold(a, b)
}

// 持有 job.mu 或尚未发布任务时调用。最后一块可能先到，不能按整块计算。
func (j *activeReceiveJob) receivedBytes() int64 {
	b := int64(j.blockSize)
	n := int64(j.doneChunks) * b
	if j.totalChunks > 0 && hasBit(j.bitmap, j.totalChunks-1) {
		n -= int64(j.totalChunks)*b - j.fileSize
	}
	return n
}

func transferLine(label string, n, total int64, bps float64) string {
	pct := 0.0
	if total > 0 {
		pct = float64(n) * 100 / float64(total)
	}
	eta := "--:--"
	if bps >= 1 {
		eta = formatETA(int(float64(total-n) / bps))
	}
	return fmt.Sprintf("%s  %.2f%%  %s / %s  %s/s  剩余约 %s", sanitizeSingleLine(label), pct, FormatBytes(n), FormatBytes(total), FormatBytes(int64(bps)), eta)
}

type hashProgressReader struct {
	io.Reader
	total, n, last int64
	at             time.Time
	label          string
	emit           func(string)
}

func withHashProgress(r io.Reader, size int64, label string, emit func(string)) io.Reader {
	if emit == nil || size < 8<<20 {
		return r
	}
	emit(label + " · " + FormatBytes(size))
	return &hashProgressReader{Reader: r, total: size, at: time.Now(), label: label, emit: emit}
}
func (p *hashProgressReader) Read(buf []byte) (int, error) {
	n, err := p.Reader.Read(buf)
	p.n += int64(n)
	if n > 0 && (p.n == p.total || time.Since(p.at) >= 3*time.Second) {
		now := time.Now()
		speed := float64(p.n-p.last) / max(now.Sub(p.at).Seconds(), 0.001)
		p.emit(transferLine(p.label, p.n, p.total, speed))
		p.at, p.last = now, p.n
	}
	return n, err
}
