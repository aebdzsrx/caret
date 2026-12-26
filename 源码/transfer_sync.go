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
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	CapSyncManifestV1         = "sync_manifest_v1"
	SessionSourceTransferSync = "transfer_sync"

	syncPlanBatchLimit     = 500
	syncSmallBatchMaxCount = 16
	syncSmallFileMaxBytes  = 256 * 1024 // 256 KiB
	syncSmallBatchMaxBytes = 1 << 20    // 1 MiB
	syncMaxTotalRecommend  = 5 << 30    // 5 GiB
	syncLongPathWarnThresh = 240        // 接近 Windows 260 字符阈值提醒

	SyncPolicyCreateOnly      = "create_only"
	SyncPolicyOverwriteBackup = "overwrite_backup"
	SyncPolicyOverwrite       = "overwrite"

	SyncStatusNew          = "new"
	SyncStatusTypeConflict = "type_conflict"
	SyncStatusConflictDiff = "conflict_diff"
	SyncStatusNeedHash     = "need_hash"
	SyncStatusIdentical    = "identical"
)

type SyncSimilarMatch struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	Reason  string `json:"reason"` // "case_variant" | "version_variant" | "same_stem_ext" | "fuzzy_name"
}

type SyncPlanEntryReq struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	ModTime int64  `json:"mod_time"`
	Mode    uint32 `json:"mode,omitempty"`
}

type SyncPlanReq struct {
	Items []SyncPlanEntryReq `json:"items"`
}

type SyncPlanItem struct {
	RelPath        string             `json:"rel_path"`
	Status         string             `json:"status"`
	Reason         string             `json:"reason,omitempty"`
	RemoteDiskName string             `json:"remote_disk_name,omitempty"`
	CaseMismatch   bool               `json:"case_mismatch,omitempty"`
	RemoteSize     int64              `json:"remote_size,omitempty"`
	RemoteModTime  int64              `json:"remote_mod_time,omitempty"`
	LongPathWarn   bool               `json:"long_path_warn,omitempty"`
	SimilarMatches []SyncSimilarMatch `json:"similar_matches,omitempty"`
}

type SyncPlanReply struct {
	Items []SyncPlanItem `json:"items"`
}

type SyncHashReq struct {
	RelPath          string `json:"rel_path"`
	ExpectedSize     int64  `json:"expected_size"`
	QuickFingerprint string `json:"quick_fingerprint,omitempty"`
	FullSHA256       string `json:"full_sha256,omitempty"`
}

type SyncHashReply struct {
	RelPath   string `json:"rel_path"`
	Status    string `json:"status"` // "identical" | "conflict_diff" | "need_hash" | "new" | "type_conflict"
	RemoteSHA string `json:"remote_sha256,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type SyncApproveFileItem struct {
	RelPath       string `json:"rel_path"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256,omitempty"`
	Policy        string `json:"policy"`
	RemoteSize    int64  `json:"remote_size,omitempty"`
	RemoteModTime int64  `json:"remote_mod_time,omitempty"`
	CaseMismatch  bool   `json:"case_mismatch,omitempty"`
}

type SyncApproveSimilarNote struct {
	RelPath string             `json:"rel_path"`
	Matches []SyncSimilarMatch `json:"matches"`
}

type SyncApproveReq struct {
	SyncID          string                   `json:"sync_id"`
	PolicySignature string                   `json:"policy_signature"`
	NewCount        int                      `json:"new_count"`
	NewBytes        int64                    `json:"new_bytes"`
	SkippedCount    int                      `json:"skipped_count"`
	OverwriteFiles  []SyncApproveFileItem    `json:"overwrite_files,omitempty"`
	SimilarNotes    []SyncApproveSimilarNote `json:"similar_notes,omitempty"`
}

type SyncApproveReply struct {
	Approved        bool              `json:"approved"`
	Mode            string            `json:"mode"` // "all" | "new_only" | "rejected"
	SyncID          string            `json:"sync_id"`
	RollbackID      string            `json:"rollback_id,omitempty"`
	EffectivePolicy map[string]string `json:"effective_policy,omitempty"`
	Reason          string            `json:"reason,omitempty"`
}

type SmallBatchItemReq struct {
	RelPath        string `json:"rel_path"`
	Size           int64  `json:"size"`
	Mode           uint32 `json:"mode,omitempty"`
	SHA256         string `json:"sha256"`
	ConflictPolicy string `json:"conflict_policy"`
	Compressed     bool   `json:"compressed,omitempty"`
	Data           []byte `json:"data"`
}

type SmallBatchReq struct {
	SyncID string              `json:"sync_id"`
	Items  []SmallBatchItemReq `json:"items"`
}

type SmallBatchItemResult struct {
	RelPath    string `json:"rel_path"`
	OK         bool   `json:"ok"`
	Locked     bool   `json:"locked,omitempty"`
	Skipped    bool   `json:"skipped,omitempty"`
	BackupPath string `json:"backup_path,omitempty"`
	Error      string `json:"error,omitempty"`
}

type SmallBatchReply struct {
	Results []SmallBatchItemResult `json:"results"`
}

type SyncFinishReq struct {
	SyncID       string `json:"sync_id"`
	AddedCount   int    `json:"added_count"`
	UpdatedCount int    `json:"updated_count"`
	SkippedCount int    `json:"skipped_count"`
	FailedCount  int    `json:"failed_count"`
	TotalBytes   int64  `json:"total_bytes"`
}

type SyncFinishReply struct {
	OK         bool   `json:"ok"`
	RollbackID string `json:"rollback_id,omitempty"`
}

type SyncConfirmFunc func(ctx context.Context, sess *MuxSession, req SyncApproveReq) (SyncApproveReply, error)

var (
	reSyncDateDash    = regexp.MustCompile(`(?i)(?:^|[-_.\s])20\d{2}[-_.]\d{2}[-_.]\d{2}\b`)
	reSyncDateCompact = regexp.MustCompile(`(?i)(?:^|[-_.\s])20\d{6}\b`)
	reSyncVersionDot  = regexp.MustCompile(`(?i)v?\d+(?:\.\d+)+\b`)
	reSyncVersionTag  = regexp.MustCompile(`(?i)(?:[-_\s]|^)v\d+\b`)
	reSyncCopyParen   = regexp.MustCompile(`\(\s*\d+\s*\)`)
	reSyncCopySuffix  = regexp.MustCompile(`(?i)(?:[-_.\s]|^)(?:copy|old|bak)\b`)
	syncSepStripper   = strings.NewReplacer("-", "", "_", "", " ", "")
)

func isReservedAssistTempName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".assist.part") ||
		strings.HasSuffix(lower, ".assist.meta.json") ||
		strings.HasSuffix(lower, ".assist.bak") ||
		strings.HasPrefix(lower, ".assist-tmp-") ||
		strings.HasPrefix(lower, ".assist-sync-tmp-") ||
		strings.HasPrefix(lower, ".assist-sync-old-") ||
		strings.HasPrefix(lower, ".assist-project-") ||
		strings.HasPrefix(lower, ".assist-restore-") ||
		strings.HasPrefix(lower, ".assist-edit-tmp-") ||
		strings.HasPrefix(lower, ".assist-rollback-upload-")
}

func isSyncIgnoredJunkName(name string) bool {
	lower := strings.ToLower(name)
	return lower == ".ds_store" || lower == "thumbs.db" || isReservedAssistTempName(lower)
}

func validateSyncRelPath(box *FSBox, relPath string) error {
	if relPath == "" || relPath == "." {
		return errors.New("同步路径不能为空")
	}
	if err := validateProjectPath(relPath); err != nil {
		return err
	}
	for seg := range strings.SplitSeq(relPath, "/") {
		if isReservedAssistTempName(seg) {
			return fmt.Errorf("同步路径包含内部保留名称：%s", sanitizeSingleLine(relPath))
		}
	}
	if box != nil && !box.fullAccess && box.rootPath != "" {
		hostDisp := filepath.Join(box.rootPath, filepath.FromSlash(relPath))
		if box.isBlockedAssistWorkDir(hostDisp) {
			return errAssistWorkDirProtected
		}
	}
	return nil
}

func isValidSyncID(id string) bool {
	if len(id) < 8 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func isSensitiveConfigFile(relPath string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(relPath)))
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".ini", ".env", ".json", ".yaml", ".yml", ".db", ".sqlite", ".sqlite3", ".conf", ".toml":
		return true
	default:
		return false
	}
}

func splitSyncFileName(name string) (stem, ext string) {
	lower := strings.ToLower(name)
	for _, comp := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.zip"} {
		if strings.HasSuffix(lower, comp) && len(name) > len(comp) {
			cut := len(name) - len(comp)
			return name[:cut], name[cut:]
		}
	}
	ext = path.Ext(name)
	stem = strings.TrimSuffix(name, ext)
	if stem == "" && strings.HasPrefix(name, ".") {
		return name, ""
	}
	return stem, ext
}

func normalizeSyncVersionStem(stem string) string {
	s := strings.ToLower(stem)
	for range 3 {
		prev := s
		s = reSyncDateDash.ReplaceAllString(s, " ")
		s = reSyncDateCompact.ReplaceAllString(s, " ")
		s = reSyncCopyParen.ReplaceAllString(s, " ")
		s = reSyncCopySuffix.ReplaceAllString(s, " ")
		s = reSyncVersionDot.ReplaceAllString(s, " ")
		s = reSyncVersionTag.ReplaceAllString(s, " ")
		if s == prev {
			break
		}
	}
	s = syncSepStripper.Replace(s)
	s = strings.Trim(s, ".")
	return s
}

func levenshteinRunes(a, b []rune) int {
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	if len(a) < len(b) {
		a, b = b, a
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			curr[j] = min(prev[j]+1, curr[j-1]+1, prev[j-1]+cost)
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func classifySimilarSyncName(targetName, candidateName string) (reason string, rank int, dist int) {
	if targetName == candidateName {
		return "", 0, 0
	}
	if strings.EqualFold(targetName, candidateName) {
		return "case_variant", 1, 0
	}
	tStem, tExt := splitSyncFileName(targetName)
	cStem, cExt := splitSyncFileName(candidateName)

	if strings.EqualFold(tExt, cExt) {
		tNorm := normalizeSyncVersionStem(tStem)
		cNorm := normalizeSyncVersionStem(cStem)
		if tNorm != "" && cNorm != "" && tNorm == cNorm {
			return "version_variant", 2, 0
		}
	}

	if tStem != "" && cStem != "" && strings.EqualFold(tStem, cStem) && !strings.EqualFold(tExt, cExt) {
		return "same_stem_ext", 3, 0
	}

	rT := []rune(strings.ToLower(tStem))
	rC := []rune(strings.ToLower(cStem))
	if len(rT) >= 4 && len(rC) >= 4 {
		d := levenshteinRunes(rT, rC)
		maxLen := max(len(rT), len(rC))
		if d > 0 && d <= 2 && (maxLen-d)*100 >= maxLen*70 {
			sameExtPenalty := 1
			if strings.EqualFold(tExt, cExt) {
				sameExtPenalty = 0
			}
			return "fuzzy_name", 4 + sameExtPenalty, d
		}
	}
	return "", 0, 0
}

type syncCandidateFile struct {
	Name    string
	Size    int64
	ModTime int64
}

func findSimilarSyncMatches(targetName string, siblings []syncCandidateFile) []SyncSimilarMatch {
	type scoredMatch struct {
		match SyncSimilarMatch
		rank  int
		dist  int
	}
	var scored []scoredMatch
	for _, sib := range siblings {
		if isReservedAssistTempName(sib.Name) {
			continue
		}
		reason, rank, dist := classifySimilarSyncName(targetName, sib.Name)
		if reason == "" {
			continue
		}
		scored = append(scored, scoredMatch{
			match: SyncSimilarMatch{
				Name:    sib.Name,
				Size:    sib.Size,
				ModTime: sib.ModTime,
				Reason:  reason,
			},
			rank: rank,
			dist: dist,
		})
	}
	if len(scored) == 0 {
		return nil
	}
	slices.SortFunc(scored, func(a, b scoredMatch) int {
		if a.rank != b.rank {
			return a.rank - b.rank
		}
		if a.dist != b.dist {
			return a.dist - b.dist
		}
		return strings.Compare(a.match.Name, b.match.Name)
	})
	limit := min(len(scored), 3)
	out := make([]SyncSimilarMatch, limit)
	for i := 0; i < limit; i++ {
		out[i] = scored[i].match
	}
	return out
}

func formatSimilarReasonLabel(reason string) string {
	switch reason {
	case "case_variant":
		return "大小写不同"
	case "version_variant":
		return "版本/日期/副本变体"
	case "same_stem_ext":
		return "同主干不同后缀"
	case "fuzzy_name":
		return "拼写高度相似"
	default:
		return reason
	}
}

// computeSyncContentSampleHash 对文件内容做跨平台多点采样摘要（不含 mtime 与文件名），用于二阶段预检快速淘汰改动文件。
func computeSyncContentSampleHash(f *os.File, size int64) (string, error) {
	h := sha256.New()
	var numBuf [8]byte
	binary.BigEndian.PutUint64(numBuf[:], uint64(size))
	h.Write(numBuf[:])

	const sampleWindow = 64 * 1024
	sample := make([]byte, sampleWindow)
	offsets := []int64{0}
	if size > sampleWindow {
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
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type approvedSyncEntry struct {
	syncID          string
	policySignature string
	reply           SyncApproveReply
	overwriteSet    map[string]bool
	createSet       map[string]bool
	fromLease       bool
	backup          *fullBackupSession
	finalized       bool
}

func normSyncMapKey(relPath string) string {
	p := strings.TrimLeft(path.Clean(filepath.ToSlash(relPath)), "/")
	if runtime.GOOS == "windows" {
		return strings.ToLower(p)
	}
	return p
}

func (a *approvedSyncEntry) allowOverwrite(relPath string) bool {
	if a == nil || !a.reply.Approved {
		return false
	}
	return a.overwriteSet[normSyncMapKey(relPath)]
}

func (a *approvedSyncEntry) allowCreate(relPath string) bool {
	if a == nil || !a.reply.Approved {
		return false
	}
	if !a.fromLease {
		return true
	}
	return a.createSet[normSyncMapKey(relPath)] || a.overwriteSet[normSyncMapKey(relPath)]
}

type SyncManager struct {
	box       *FSBox
	receiver  *TransferReceiver
	audit     *AuditLogger
	onEvent   func(string)
	exitWatch *exitWatchController
	confirmFn SyncConfirmFunc

	confirmMu sync.Mutex
	mu        sync.RWMutex
	approved  map[string]*approvedSyncEntry
	closed    bool
	abortCh   chan struct{}
	abortOnce sync.Once
}

func NewSyncManager(box *FSBox, receiver *TransferReceiver, audit *AuditLogger, onEvent func(string)) *SyncManager {
	sm := &SyncManager{
		box:      box,
		receiver: receiver,
		audit:    audit,
		onEvent:  onEvent,
		approved: make(map[string]*approvedSyncEntry),
		abortCh:  make(chan struct{}),
	}
	if receiver != nil {
		receiver.SetSyncBackupHooks(sm.beforeSyncCommit, sm.afterSyncCommit)
	}
	return sm
}

func (s *SyncManager) SetConfirmHandler(fn SyncConfirmFunc) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.confirmFn = fn
	s.mu.Unlock()
}

func (s *SyncManager) SetExitWatch(w *exitWatchController) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.exitWatch = w
	s.mu.Unlock()
}

func (s *SyncManager) Abort() {
	if s == nil {
		return
	}
	s.abortOnce.Do(func() { close(s.abortCh) })
}

func (s *SyncManager) Close() {
	if s == nil {
		return
	}
	s.Abort()
	s.mu.Lock()
	s.closed = true
	var backups []*fullBackupSession
	for _, entry := range s.approved {
		if entry != nil && entry.backup != nil && !entry.finalized {
			entry.finalized = true
			backups = append(backups, entry.backup)
		}
	}
	s.mu.Unlock()

	for _, fb := range backups {
		fb.FinalizeSession()
	}
}

func (s *SyncManager) createSyncBackupSession() (*fullBackupSession, error) {
	if s == nil || s.box == nil || strings.TrimSpace(s.box.rollbackWorkDir) == "" {
		return nil, nil
	}
	workDir := s.box.rollbackWorkDir
	fb, err := newFullBackupSession(workDir, &FSBox{
		fullAccess:      true,
		rollbackWorkDir: workDir,
		abortCh:         s.abortCh,
	}, BackupModeDeepTx)
	if err != nil {
		return nil, err
	}
	fb.mu.Lock()
	fb.info.Source = SessionSourceTransferSync
	if strings.TrimSpace(s.box.rootPath) != "" {
		fb.info.Scope = s.box.rootPath
	}
	if fb.dir != "" {
		_ = writeRollbackJSON(filepath.Join(fb.dir, "session.json"), fb.info)
	}
	fb.mu.Unlock()
	return fb, nil
}

func (s *SyncManager) getApprovedEntry(syncID string) *approvedSyncEntry {
	if s == nil || syncID == "" {
		return nil
	}
	s.mu.RLock()
	entry := s.approved[syncID]
	s.mu.RUnlock()
	return entry
}

// RegisterLeaseSync 为 3 小时目录托管预注册受信任同步白名单与统一回滚会话。
func (s *SyncManager) RegisterLeaseSync(t fileLease) (string, error) {
	if s == nil || !t.IsDir || t.SyncID == "" {
		return "", nil
	}
	s.mu.Lock()
	if existing := s.approved[t.SyncID]; existing != nil {
		id := ""
		if existing.backup != nil {
			id = existing.backup.ID()
		}
		s.mu.Unlock()
		return id, nil
	}
	s.mu.Unlock()

	fb, err := s.createSyncBackupSession()
	if err != nil {
		return "", err
	}
	rbID := ""
	if fb != nil {
		rbID = fb.ID()
	}
	overwriteSet := make(map[string]bool)
	createSet := make(map[string]bool)
	eff := make(map[string]string, len(t.Files))
	for _, f := range t.Files {
		k := normSyncMapKey(f.RelPath)
		eff[f.RelPath] = f.Policy
		if f.Policy == SyncPolicyOverwriteBackup || f.Policy == SyncPolicyOverwrite {
			overwriteSet[k] = true
		} else {
			createSet[k] = true
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.approved[t.SyncID]; existing != nil {
		if fb != nil {
			fb.FinalizeSession()
		}
		if existing.backup != nil {
			return existing.backup.ID(), nil
		}
		return "", nil
	}
	s.approved[t.SyncID] = &approvedSyncEntry{
		syncID: t.SyncID,
		reply: SyncApproveReply{
			Approved:        true,
			Mode:            "all",
			SyncID:          t.SyncID,
			RollbackID:      rbID,
			EffectivePolicy: eff,
		},
		overwriteSet: overwriteSet,
		createSet:    createSet,
		fromLease:    true,
		backup:       fb,
	}
	return rbID, nil
}

func (s *SyncManager) ValidateInit(req TransferInitReq) error {
	if s == nil || req.SyncID == "" {
		return nil
	}
	entry := s.getApprovedEntry(req.SyncID)
	if entry == nil || !entry.reply.Approved {
		return errors.New("同步任务未经接收方批准")
	}
	s.mu.RLock()
	finalized := entry.finalized
	s.mu.RUnlock()
	if finalized {
		return errors.New("同步任务已结束")
	}
	dest := strings.TrimSpace(req.DestRelPath)
	if dest == "" {
		dest = filepath.Base(strings.ReplaceAll(req.FileName, "\\", "/"))
	}
	if err := validateSyncRelPath(s.box, dest); err != nil {
		return err
	}
	pol := req.ConflictPolicy
	if pol == "" {
		pol = SyncPolicyCreateOnly
	}
	switch pol {
	case SyncPolicyCreateOnly:
		if !entry.allowCreate(dest) {
			return errors.New("路径不在已批准同步清单中")
		}
	case SyncPolicyOverwriteBackup, SyncPolicyOverwrite:
		if !entry.allowOverwrite(dest) {
			return fmt.Errorf("未批准覆盖目标文件：%s", sanitizeSingleLine(dest))
		}
	default:
		return fmt.Errorf("不支持的冲突策略：%s", sanitizeSingleLine(pol))
	}
	if entry.backup != nil && s.box != nil && s.box.rootPath != "" {
		entry.backup.RecordMissingAncestorsBeforeMkdir(filepath.Join(s.box.rootPath, filepath.FromSlash(dest)))
	}
	return nil
}

func (s *SyncManager) beforeSyncCommit(root *os.Root, syncID, relFinal, policy string) (backupPath string, handled bool, err error) {
	if s == nil || s.box == nil || syncID == "" {
		return "", false, nil
	}
	entry := s.getApprovedEntry(syncID)
	if entry == nil || !entry.reply.Approved {
		return "", false, errors.New("同步任务未经接收方批准")
	}
	relSlash := filepath.ToSlash(relFinal)
	if policy == "" {
		policy = SyncPolicyCreateOnly
	}
	switch policy {
	case SyncPolicyCreateOnly:
		if !entry.allowCreate(relSlash) {
			return "", false, errors.New("路径不在已批准同步清单中")
		}
		if _, stErr := root.Lstat(relFinal); stErr == nil {
			return "", false, errors.New("目标文件已存在，已按不覆盖策略跳过")
		} else if !errors.Is(stErr, os.ErrNotExist) {
			return "", false, stErr
		}
	case SyncPolicyOverwriteBackup, SyncPolicyOverwrite:
		if !entry.allowOverwrite(relSlash) {
			return "", false, fmt.Errorf("未批准覆盖目标文件：%s", sanitizeSingleLine(relSlash))
		}
	default:
		return "", false, fmt.Errorf("不支持的覆盖策略：%s", sanitizeSingleLine(policy))
	}

	if entry.backup == nil {
		return "", false, nil
	}
	_, stErr := root.Lstat(relFinal)
	existed := stErr == nil
	hostTarget := filepath.Join(root.Name(), relFinal)
	if err := entry.backup.BeforeSingleHostTarget(s.abortCh, hostTarget, relSlash, true); err != nil {
		return "", false, err
	}
	if existed {
		return "rollback/" + entry.backup.ID(), true, nil
	}
	return "", true, nil
}

func (s *SyncManager) afterSyncCommit(syncID, relFinal, finalSHA string) {
	if s == nil || s.box == nil || syncID == "" {
		return
	}
	entry := s.getApprovedEntry(syncID)
	if entry == nil || entry.backup == nil {
		return
	}
	relSlash := filepath.ToSlash(relFinal)
	hostTarget := filepath.Join(s.box.rootPath, relFinal)
	entry.backup.AfterSingleHostTarget(s.abortCh, hostTarget, relSlash, finalSHA, true, true)
}

type syncDirEntryCache struct {
	err       error
	entries   []os.DirEntry
	fileInfos map[string]os.FileInfo
	siblings  []syncCandidateFile
}

func (s *SyncManager) inspectSyncDir(dirCache map[string]*syncDirEntryCache, parentSlash string) *syncDirEntryCache {
	if c, ok := dirCache[parentSlash]; ok {
		return c
	}
	c := &syncDirEntryCache{fileInfos: make(map[string]os.FileInfo)}
	dirCache[parentSlash] = c

	nativeParent := "."
	if parentSlash != "." {
		nativeParent = filepath.FromSlash(parentSlash)
	}
	f, err := s.box.lockedRoot.Open(nativeParent)
	if err != nil {
		c.err = err
		return c
	}
	entries, rErr := f.ReadDir(-1)
	_ = f.Close()
	if rErr != nil {
		c.err = rErr
		return c
	}
	c.entries = entries
	for _, de := range entries {
		name := de.Name()
		if isReservedAssistTempName(name) {
			continue
		}
		if s.box.isBlockedAssistWorkDir(filepath.Join(s.box.rootPath, filepath.FromSlash(joinRel(parentSlash, name)))) {
			continue
		}
		typ := de.Type()
		if typ&fs.ModeSymlink != 0 || de.IsDir() {
			continue
		}
		if fi, iErr := de.Info(); iErr == nil {
			c.fileInfos[name] = fi
			if fi.Mode().IsRegular() {
				c.siblings = append(c.siblings, syncCandidateFile{
					Name:    name,
					Size:    fi.Size(),
					ModTime: fi.ModTime().UTC().Unix(),
				})
			}
		}
	}
	return c
}

func (s *SyncManager) HandlePlan(req SyncPlanReq) (SyncPlanReply, error) {
	if s == nil || s.box == nil || s.box.fullAccess || s.box.lockedRoot == nil {
		return SyncPlanReply{}, errors.New("单向接收沙箱未就绪")
	}
	if len(req.Items) > syncPlanBatchLimit {
		return SyncPlanReply{}, fmt.Errorf("单批预检条目过多（上限 %d）", syncPlanBatchLimit)
	}

	s.box.treeMu.RLock()
	defer s.box.treeMu.RUnlock()

	root := s.box.lockedRoot
	dirCache := make(map[string]*syncDirEntryCache)
	out := make([]SyncPlanItem, 0, len(req.Items))

	for _, item := range req.Items {
		if err := validateSyncRelPath(s.box, item.RelPath); err != nil {
			return SyncPlanReply{}, err
		}
		if item.Size < 0 {
			return SyncPlanReply{}, fmt.Errorf("无效的文件大小：%s", sanitizeSingleLine(item.RelPath))
		}
		fullHostPath := filepath.Join(s.box.rootPath, filepath.FromSlash(item.RelPath))
		res := SyncPlanItem{
			RelPath:      item.RelPath,
			Status:       SyncStatusNew,
			LongPathWarn: len(fullHostPath) >= syncLongPathWarnThresh,
		}

		// 先核对父级路径是否存在非目录文件或符号链接（不跟随软链，不泄漏不存在路径之外的内容）
		parentSlash := path.Dir(item.RelPath)
		parentMissing := false
		if parentSlash != "." {
			prefix := ""
			for seg := range strings.SplitSeq(parentSlash, "/") {
				prefix = joinRel(prefix, seg)
				info, lErr := root.Lstat(filepath.FromSlash(prefix))
				if errors.Is(lErr, os.ErrNotExist) {
					parentMissing = true
					break
				}
				if lErr != nil {
					return SyncPlanReply{}, fmt.Errorf("检查目标路径 %s 失败：%w", sanitizeSingleLine(prefix), lErr)
				}
				if info.Mode()&os.ModeSymlink != 0 {
					res.Status = SyncStatusTypeConflict
					res.Reason = "父级路径为符号链接: " + prefix
					parentMissing = true
					break
				}
				if !info.IsDir() {
					res.Status = SyncStatusTypeConflict
					res.Reason = "父级路径已存在同名文件: " + prefix
					parentMissing = true
					break
				}
			}
		}

		if parentMissing {
			out = append(out, res)
			continue
		}

		dc := s.inspectSyncDir(dirCache, parentSlash)
		if dc.err != nil {
			return SyncPlanReply{}, fmt.Errorf("检查目标目录失败：%w", dc.err)
		}

		base := path.Base(item.RelPath)
		var exact os.DirEntry
		for _, de := range dc.entries {
			name := de.Name()
			if name == base || (runtime.GOOS == "windows" && strings.EqualFold(name, base)) {
				exact = de
				break
			}
		}

		if exact != nil {
			diskName := exact.Name()
			res.RemoteDiskName = diskName
			res.CaseMismatch = diskName != base

			typ := exact.Type()
			switch {
			case typ&fs.ModeSymlink != 0:
				res.Status = SyncStatusTypeConflict
				res.Reason = "目标已存在符号链接"
			case exact.IsDir():
				res.Status = SyncStatusTypeConflict
				res.Reason = "目标已存在同名文件夹"
			default:
				fi, ok := dc.fileInfos[diskName]
				if !ok {
					fi, _ = root.Lstat(filepath.FromSlash(item.RelPath))
				}
				if fi == nil {
					res.Status = SyncStatusTypeConflict
					res.Reason = "无法读取目标文件属性"
				} else if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
					res.Status = SyncStatusTypeConflict
					res.Reason = "目标已存在非普通文件"
				} else {
					res.RemoteSize = fi.Size()
					res.RemoteModTime = fi.ModTime().UTC().Unix()
					if fi.Size() != item.Size {
						res.Status = SyncStatusConflictDiff
						res.Reason = "文件大小不同"
					} else if item.Size == 0 {
						res.Status = SyncStatusIdentical
						res.Reason = "空文件内容一致"
					} else {
						res.Status = SyncStatusNeedHash
					}
				}
			}
		}

		// 找出同一父子目录下与待发文件名相似的兄弟文件（跳过自身精确命中项）
		filteredSibs := make([]syncCandidateFile, 0, len(dc.siblings))
		for _, sib := range dc.siblings {
			if exact != nil && sib.Name == exact.Name() {
				continue
			}
			filteredSibs = append(filteredSibs, sib)
		}
		res.SimilarMatches = findSimilarSyncMatches(base, filteredSibs)
		out = append(out, res)
	}
	return SyncPlanReply{Items: out}, nil
}

func (s *SyncManager) HandleHash(ctx context.Context, sess *MuxSession, req SyncHashReq) (SyncHashReply, error) {
	if s == nil || s.box == nil || s.box.fullAccess || s.box.lockedRoot == nil {
		return SyncHashReply{}, errors.New("单向接收沙箱未就绪")
	}
	if err := validateSyncRelPath(s.box, req.RelPath); err != nil {
		return SyncHashReply{}, err
	}
	if req.ExpectedSize < 0 {
		return SyncHashReply{}, errors.New("文件大小无效")
	}
	if req.FullSHA256 != "" && !validTransferSHA(req.FullSHA256) {
		return SyncHashReply{}, errors.New("SHA-256 格式无效")
	}
	if req.QuickFingerprint != "" && !validTransferSHA(req.QuickFingerprint) {
		return SyncHashReply{}, errors.New("抽样指纹格式无效")
	}

	s.box.treeMu.RLock()
	defer s.box.treeMu.RUnlock()

	root := s.box.lockedRoot
	nativeRel := filepath.FromSlash(req.RelPath)
	if err := checkProjectParents(root, nativeRel, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusNew}, nil
		}
		if errors.Is(err, ErrRemoteFileConflict) {
			return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusTypeConflict, Reason: "父级路径存在类型冲突"}, nil
		}
		return SyncHashReply{}, err
	}

	info, err := root.Lstat(nativeRel)
	if errors.Is(err, os.ErrNotExist) {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusNew}, nil
	}
	if err != nil {
		return SyncHashReply{}, err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusTypeConflict, Reason: "目标不是普通文件"}, nil
	}
	if info.Size() != req.ExpectedSize {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusConflictDiff, Reason: "文件大小已变化"}, nil
	}

	f, err := root.Open(nativeRel)
	if err != nil {
		return SyncHashReply{}, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusConflictDiff, Reason: "文件在核验前发生变化"}, nil
	}

	// 大于 128 KiB 优先做跨平台 5 点内容采样指纹核对，不匹配 2ms 直接淘汰
	if info.Size() > 128*1024 && req.QuickFingerprint != "" {
		sampleHex, sErr := computeSyncContentSampleHash(f, info.Size())
		if sErr != nil {
			return SyncHashReply{}, sErr
		}
		if !stringsEqualFoldHex(sampleHex, req.QuickFingerprint) {
			return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusConflictDiff, Reason: "多点抽样内容不一致"}, nil
		}
		if req.FullSHA256 == "" {
			return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusNeedHash}, nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return SyncHashReply{}, err
		}
	}

	if req.FullSHA256 == "" {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusNeedHash}, nil
	}

	var sessDone <-chan struct{}
	if sess != nil {
		sessDone = sess.Done()
	}
	hashCtx, cancel := context.WithTimeout(ctx, downloadHashTimeout(info.Size()))
	defer cancel()

	actualHex, hErr := hashInterruptible(hashCtx, sessDone, s.abortCh, io.LimitReader(f, info.Size()))
	if hErr != nil {
		return SyncHashReply{}, hErr
	}
	after, aErr := root.Lstat(nativeRel)
	if aErr != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusConflictDiff, Reason: "核验期间文件发生变化"}, nil
	}
	if stringsEqualFoldHex(actualHex, req.FullSHA256) {
		return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusIdentical, RemoteSHA: actualHex}, nil
	}
	return SyncHashReply{RelPath: req.RelPath, Status: SyncStatusConflictDiff, Reason: "整文件 SHA-256 不一致"}, nil
}

func (s *SyncManager) HandleApprove(ctx context.Context, sess *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
	if s == nil || s.box == nil || s.box.fullAccess || s.box.lockedRoot == nil {
		return SyncApproveReply{}, errors.New("单向接收沙箱未就绪")
	}
	if !isValidSyncID(req.SyncID) {
		return SyncApproveReply{}, errors.New("SyncID 格式无效")
	}
	if strings.TrimSpace(req.PolicySignature) == "" {
		return SyncApproveReply{}, errors.New("缺少策略签名")
	}
	for _, f := range req.OverwriteFiles {
		if err := validateSyncRelPath(s.box, f.RelPath); err != nil {
			return SyncApproveReply{}, err
		}
		if f.Policy != SyncPolicyOverwriteBackup && f.Policy != SyncPolicyOverwrite {
			return SyncApproveReply{}, fmt.Errorf("无效的覆盖项策略：%s", sanitizeSingleLine(f.Policy))
		}
	}
	for _, n := range req.SimilarNotes {
		if err := validateSyncRelPath(s.box, n.RelPath); err != nil {
			return SyncApproveReply{}, err
		}
	}

	s.confirmMu.Lock()
	defer s.confirmMu.Unlock()

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return SyncApproveReply{}, errors.New("接收端已关闭")
	}
	if existing, ok := s.approved[req.SyncID]; ok {
		s.mu.RUnlock()
		if existing.policySignature != req.PolicySignature {
			return SyncApproveReply{}, errors.New("SyncID 已存在但策略清单与上次批准不一致，请重新发起")
		}
		return existing.reply, nil
	}
	confirmFn := s.confirmFn
	exitWatch := s.exitWatch
	s.mu.RUnlock()

	var decision SyncApproveReply
	if len(req.OverwriteFiles) == 0 {
		// 零覆盖：免弹窗直接记录批准
		if confirmFn != nil {
			var err error
			decision, err = confirmFn(ctx, sess, req)
			if err != nil {
				return SyncApproveReply{}, err
			}
		} else {
			decision = SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}
		}
	} else {
		if confirmFn == nil {
			return SyncApproveReply{}, errors.New("接收端未配置覆盖确认处理器")
		}
		if exitWatch != nil {
			exitWatch.Pause()
			defer exitWatch.Resume()
		}
		var err error
		decision, err = confirmFn(ctx, sess, req)
		if err != nil {
			return SyncApproveReply{}, err
		}
	}

	if !decision.Approved || decision.Mode == "rejected" {
		if decision.Reason == "" {
			decision.Reason = "接收方拒绝了本次文件同步请求"
		}
		decision.Approved = false
		decision.Mode = "rejected"
		decision.SyncID = req.SyncID
		if s.audit != nil {
			s.audit.Record("B", "sync_rejected", req.SyncID, decision.Reason, false, nil)
		}
		return decision, nil
	}

	eff := make(map[string]string, len(req.OverwriteFiles))
	overwriteSet := make(map[string]bool, len(req.OverwriteFiles))
	if decision.Mode == "new_only" {
		for _, f := range req.OverwriteFiles {
			eff[f.RelPath] = "skip"
		}
	} else {
		decision.Mode = "all"
		for _, f := range req.OverwriteFiles {
			eff[f.RelPath] = SyncPolicyOverwriteBackup
			overwriteSet[normSyncMapKey(f.RelPath)] = true
		}
	}
	decision.Approved = true
	decision.SyncID = req.SyncID
	decision.EffectivePolicy = eff

	fb, fbErr := s.createSyncBackupSession()
	if fbErr != nil {
		return SyncApproveReply{}, fmt.Errorf("无法创建同步统一回滚会话：%w", fbErr)
	}
	if fb != nil {
		decision.RollbackID = fb.ID()
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if fb != nil {
			fb.FinalizeSession()
		}
		return SyncApproveReply{}, errors.New("接收端已关闭")
	}
	s.approved[req.SyncID] = &approvedSyncEntry{
		syncID:          req.SyncID,
		policySignature: req.PolicySignature,
		reply:           decision,
		overwriteSet:    overwriteSet,
		backup:          fb,
	}
	s.mu.Unlock()

	if s.audit != nil {
		s.audit.Record("B", "sync_approved", req.SyncID, fmt.Sprintf("mode=%s new=%d overwrite=%d skipped=%d rollback=%s", decision.Mode, req.NewCount, len(overwriteSet), req.SkippedCount, decision.RollbackID), true, nil)
	}
	if s.onEvent != nil && decision.RollbackID != "" {
		s.onEvent(fmt.Sprintf("已批准同步会话 %s（统一回滚点 %s）", req.SyncID, decision.RollbackID))
	}
	return decision, nil
}

func (s *SyncManager) HandleSmallBatch(ctx context.Context, sess *MuxSession, req SmallBatchReq) (SmallBatchReply, error) {
	if s == nil || s.box == nil || s.box.fullAccess || s.box.lockedRoot == nil {
		return SmallBatchReply{}, errors.New("单向接收沙箱未就绪")
	}
	entry := s.getApprovedEntry(req.SyncID)
	if entry == nil || !entry.reply.Approved {
		return SmallBatchReply{}, errors.New("同步任务未经批准，拒绝接收批量小文件")
	}
	s.mu.RLock()
	finalized := entry.finalized
	s.mu.RUnlock()
	if finalized {
		return SmallBatchReply{}, errors.New("同步任务已结束")
	}
	if len(req.Items) > syncSmallBatchMaxCount {
		return SmallBatchReply{}, fmt.Errorf("单批小文件数超过上限 %d", syncSmallBatchMaxCount)
	}

	var totalDecoded int64
	for _, it := range req.Items {
		if err := validateSyncRelPath(s.box, it.RelPath); err != nil {
			return SmallBatchReply{}, err
		}
		if it.Size < 0 || it.Size > syncSmallFileMaxBytes {
			return SmallBatchReply{}, fmt.Errorf("文件 %s 超出小文件批传上限 (256 KiB)", sanitizeSingleLine(it.RelPath))
		}
		totalDecoded += it.Size
		if totalDecoded > syncSmallBatchMaxBytes {
			return SmallBatchReply{}, errors.New("单批小文件总解码字节超出 1 MiB 上限")
		}
		if !validTransferSHA(it.SHA256) {
			return SmallBatchReply{}, fmt.Errorf("文件 %s 的 SHA-256 无效", sanitizeSingleLine(it.RelPath))
		}
		if it.ConflictPolicy != SyncPolicyCreateOnly && it.ConflictPolicy != SyncPolicyOverwriteBackup && it.ConflictPolicy != SyncPolicyOverwrite {
			return SmallBatchReply{}, fmt.Errorf("无效的冲突策略：%s", sanitizeSingleLine(it.ConflictPolicy))
		}
	}

	results := make([]SmallBatchItemResult, 0, len(req.Items))
	for _, it := range req.Items {
		if ctx.Err() != nil {
			return SmallBatchReply{}, ctx.Err()
		}
		if sess != nil && isSessionClosed(sess) {
			return SmallBatchReply{}, errors.New("会话已断开")
		}
		res := s.writeSmallBatchItem(entry, it)
		results = append(results, res)
	}
	return SmallBatchReply{Results: results}, nil
}

func (s *SyncManager) writeSmallBatchItem(entry *approvedSyncEntry, it SmallBatchItemReq) SmallBatchItemResult {
	res := SmallBatchItemResult{RelPath: it.RelPath}

	var raw []byte
	if it.Compressed {
		fr := flate.NewReader(bytes.NewReader(it.Data))
		dec, err := io.ReadAll(io.LimitReader(fr, it.Size+1))
		_ = fr.Close()
		if err != nil || int64(len(dec)) != it.Size {
			res.Error = "小文件解压长度或格式校验失败"
			return res
		}
		raw = dec
	} else {
		if int64(len(it.Data)) != it.Size {
			res.Error = "小文件载荷长度不匹配"
			return res
		}
		raw = it.Data
	}

	sum := sha256.Sum256(raw)
	if !stringsEqualFoldHex(hex.EncodeToString(sum[:]), it.SHA256) {
		res.Error = "小文件 SHA-256 校验不匹配"
		return res
	}

	if it.ConflictPolicy == SyncPolicyCreateOnly {
		if !entry.allowCreate(it.RelPath) {
			res.Error = "文件路径不在已批准同步清单中"
			return res
		}
	} else {
		if !entry.allowOverwrite(it.RelPath) {
			res.Error = "未批准覆盖该文件"
			return res
		}
	}

	unlock, lockErr := s.box.acquireFileLock(it.RelPath)
	if lockErr != nil {
		res.Error = lockErr.Error()
		return res
	}
	defer unlock()

	root := s.box.lockedRoot
	nativeRel := filepath.FromSlash(it.RelPath)
	hostTarget := filepath.Join(root.Name(), nativeRel)

	if entry.backup != nil {
		entry.backup.RecordMissingAncestorsBeforeMkdir(hostTarget)
	}
	if err := checkProjectParents(root, nativeRel, true); err != nil {
		res.Error = fmt.Sprintf("创建父目录失败：%v", err)
		return res
	}

	var existed bool
	if st, lErr := root.Lstat(nativeRel); lErr == nil {
		if st.IsDir() || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			res.Error = "目标路径存在文件夹或符号链接冲突"
			return res
		}
		existed = true
		if it.ConflictPolicy == SyncPolicyCreateOnly {
			// 幂等判定：若重连前已成功落盘且 SHA 一致，直接返回成功
			if f, oErr := root.Open(nativeRel); oErr == nil {
				existingHex, hErr := hashInterruptible(context.Background(), nil, s.abortCh, io.LimitReader(f, st.Size()))
				_ = f.Close()
				if hErr == nil && st.Size() == it.Size && stringsEqualFoldHex(existingHex, it.SHA256) {
					res.OK = true
					return res
				}
			}
			res.Skipped = true
			res.Error = "目标文件已存在，已按不覆盖策略跳过"
			return res
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		res.Error = lErr.Error()
		return res
	}

	perm := os.FileMode(0644)
	if it.Mode != 0 {
		perm = os.FileMode(it.Mode) & 0777
	}
	parentRel := filepath.Dir(nativeRel)
	tmpName := ".assist-sync-tmp-" + newRandomClientID()[:10]
	tmpRel := tmpName
	if parentRel != "." {
		tmpRel = filepath.Join(parentRel, tmpName)
	}
	tf, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		res.Error = fmt.Sprintf("创建临时文件失败：%v", err)
		return res
	}
	_, wErr := tf.Write(raw)
	sErr := tf.Sync()
	cErr := tf.Close()
	if wErr != nil || sErr != nil || cErr != nil {
		_ = root.Remove(tmpRel)
		res.Error = fmt.Sprintf("写入临时文件失败：%v", errors.Join(wErr, sErr, cErr))
		return res
	}
	_ = root.Chmod(tmpRel, perm)

	if entry.backup != nil {
		if err := entry.backup.BeforeSingleHostTarget(s.abortCh, hostTarget, it.RelPath, true); err != nil {
			_ = root.Remove(tmpRel)
			res.Error = err.Error()
			return res
		}
	}

	restoreRO := func() {}
	if existed {
		restoreRO = clearReadOnlyInRoot(root, nativeRel)
	}

	var publishErr error
	var backupPath string
	if it.ConflictPolicy == SyncPolicyCreateOnly {
		publishErr = root.Link(tmpRel, nativeRel)
		if publishErr == nil {
			_ = root.Remove(tmpRel)
		} else if errors.Is(publishErr, os.ErrExist) {
			_ = root.Remove(tmpRel)
			restoreRO()
			res.Skipped = true
			res.Error = "目标文件已存在，已按不覆盖策略跳过"
			return res
		} else if isHardLinkUnsupported(publishErr) {
			if _, lErr := root.Lstat(nativeRel); errors.Is(lErr, os.ErrNotExist) {
				publishErr = root.Rename(tmpRel, nativeRel)
			} else if lErr == nil {
				_ = root.Remove(tmpRel)
				restoreRO()
				res.Skipped = true
				res.Error = "目标文件已存在，已按不覆盖策略跳过"
				return res
			} else {
				publishErr = lErr
			}
		}
	} else if entry.backup != nil || it.ConflictPolicy == SyncPolicyOverwrite {
		publishErr = publishOverwriteInRoot(root, tmpRel, nativeRel, existed)
		if publishErr == nil && existed && entry.backup != nil {
			backupPath = "rollback/" + entry.backup.ID()
		}
	} else {
		var relBak string
		relBak, publishErr = replaceReceivedFileInRootOpt(root, tmpRel, nativeRel, true)
		if publishErr == nil {
			_ = root.Chmod(nativeRel, perm)
			if relBak != "" {
				backupPath = relBak
			}
		}
	}

	if publishErr != nil {
		restoreRO()
		_ = root.Remove(tmpRel)
		if isTargetFileLockedError(root, nativeRel, publishErr) {
			res.Locked = true
			res.Error = fileLockedErrPrefix + publishErr.Error()
			return res
		}
		res.Error = publishErr.Error()
		return res
	}

	if entry.backup != nil {
		entry.backup.AfterSingleHostTarget(s.abortCh, hostTarget, it.RelPath, it.SHA256, true, true)
	}
	res.OK = true
	res.BackupPath = backupPath
	return res
}

func (s *SyncManager) HandleFinish(req SyncFinishReq) (SyncFinishReply, error) {
	if s == nil {
		return SyncFinishReply{}, errors.New("增量同步引擎未初始化")
	}
	entry := s.getApprovedEntry(req.SyncID)
	if entry == nil {
		return SyncFinishReply{}, errors.New("未找到对应的同步会话")
	}

	var fb *fullBackupSession
	var rbID string
	s.mu.Lock()
	if entry.backup != nil {
		rbID = entry.backup.ID()
		if !entry.finalized {
			entry.finalized = true
			fb = entry.backup
		}
	}
	s.mu.Unlock()

	if fb != nil {
		fb.FinalizeSession()
	}
	if s.audit != nil {
		s.audit.Record("B", "sync_finish", req.SyncID,
			fmt.Sprintf("added=%d updated=%d skipped=%d failed=%d bytes=%d rollback=%s",
				req.AddedCount, req.UpdatedCount, req.SkippedCount, req.FailedCount, req.TotalBytes, rbID),
			req.FailedCount == 0, nil)
	}
	if s.onEvent != nil {
		msg := fmt.Sprintf("同步结束：新增 %d，覆盖 %d，跳过 %d，失败 %d（共 %s）",
			req.AddedCount, req.UpdatedCount, req.SkippedCount, req.FailedCount, FormatBytes(req.TotalBytes))
		if rbID != "" {
			msg += " · 回滚点 " + rbID
		}
		s.onEvent(msg)
	}
	return SyncFinishReply{OK: true, RollbackID: rbID}, nil
}

func renderReceiverSyncInspectCard(saveDir string, req SyncApproveReq) {
	rows := []string{
		uiKV("同步编号", sanitizeSingleLine(req.SyncID)),
		uiKV("目标目录", sanitizeSingleLine(saveDir)),
		uiKV("新增待收", fmt.Sprintf("%d 个文件（%s）", req.NewCount, FormatBytes(req.NewBytes))),
	}
	if req.SkippedCount > 0 {
		rows = append(rows, uiKV("同内容跳过", fmt.Sprintf("%d 个（免传）", req.SkippedCount)))
	}
	if len(req.OverwriteFiles) == 0 {
		rows = append(rows, uiKV("重名冲突", style(cGreen, "0 个（全是新文件，自动放行）")))
	} else {
		rows = append(rows, uiKV("重名待覆盖", style(cYellow+cBold, fmt.Sprintf("%d 个（覆盖前将自动留底至统一回滚仓）", len(req.OverwriteFiles)))))
		limit := min(len(req.OverwriteFiles), 12)
		for i := 0; i < limit; i++ {
			f := req.OverwriteFiles[i]
			tag := ""
			if isSensitiveConfigFile(f.RelPath) {
				tag = " " + style(cYellow+cBold, "[配置/数据库]")
			}
			if f.CaseMismatch {
				tag += " " + style(cCyan, "[大小写差异]")
			}
			rows = append(rows, fmt.Sprintf("  · %s  (%s → %s)%s",
				sanitizeSingleLine(f.RelPath), FormatBytes(f.RemoteSize), FormatBytes(f.Size), tag))
		}
		if len(req.OverwriteFiles) > limit {
			rows = append(rows, style(cDim, fmt.Sprintf("  … 其余 %d 个待覆盖文件已省略", len(req.OverwriteFiles)-limit)))
		}
	}
	if len(req.SimilarNotes) > 0 {
		rows = append(rows, uiKV("相似文件名", style(cCyan+cBold, fmt.Sprintf("检测到 %d 组相似兄弟文件，请核对是否版本更新或误传：", len(req.SimilarNotes)))))
		limit := min(len(req.SimilarNotes), 8)
		for i := 0; i < limit; i++ {
			n := req.SimilarNotes[i]
			var parts []string
			for _, m := range n.Matches {
				parts = append(parts, fmt.Sprintf("%s(%s,%s)", sanitizeSingleLine(m.Name), FormatBytes(m.Size), formatSimilarReasonLabel(m.Reason)))
			}
			rows = append(rows, fmt.Sprintf("  · %s ↔ %s", sanitizeSingleLine(n.RelPath), strings.Join(parts, " / ")))
		}
		if len(req.SimilarNotes) > limit {
			rows = append(rows, style(cDim, fmt.Sprintf("  … 其余 %d 组相似名已省略", len(req.SimilarNotes)-limit)))
		}
	}
	uiBlank()
	color := cGreen
	if len(req.OverwriteFiles) > 0 {
		color = cYellow
	}
	uiCard("重名文件与相似文件名检测结果", color, rows)
}

func promptReceiverSyncApproveCLI(ctx context.Context, sess *MuxSession, saveDir string, req SyncApproveReq) (SyncApproveReply, error) {
	renderReceiverSyncInspectCard(saveDir, req)
	if len(req.OverwriteFiles) == 0 {
		return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
	}

	askCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if sess != nil {
		go func() {
			select {
			case <-sess.Done():
				cancel()
			case <-askCtx.Done():
			}
		}()
	}

	uiLine(style(cYellow+cBold, "发送方请求覆盖上述重名文件，请确认接收策略（120 秒超时取消）："))
	n, err := promptChoice(askCtx, []string{
		style(cBold+cGreen, "1") + "  同意（覆盖前自动备份可回滚）",
		style(cBold+cCyan, "2") + "  仅接收新文件，跳过覆盖",
		style(cDim, "0") + "  拒绝本次同步",
	}, 2)
	if err != nil {
		return SyncApproveReply{}, err
	}
	switch n {
	case 1:
		return SyncApproveReply{Approved: true, Mode: "all", SyncID: req.SyncID}, nil
	case 2:
		return SyncApproveReply{Approved: true, Mode: "new_only", SyncID: req.SyncID}, nil
	default:
		return SyncApproveReply{Approved: false, Mode: "rejected", SyncID: req.SyncID, Reason: "接收方拒绝了覆盖同步请求"}, nil
	}
}
