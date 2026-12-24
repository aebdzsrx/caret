package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	BackupModeDeepTx     = "deep_tx"     // 选项 1：全量开放权限 · 深度备份（AI 事务协同 + 写前强保护 Fail-Closed）
	BackupModeMicro      = "micro"       // 选项 2：全量开放权限 · 微量备份（仅留存 <=2MiB 关键小文件初版 Fail-Open）
	BackupModeFolderFull = "folder_full" // 选项 3：指定目录 · 全量备份（单目录 *os.Root 内核沙箱 + 禁远程命令）
	BackupModeNone       = "none"

	deepBackupMinFreeBuffer   uint64 = 128 << 20 // 深度备份要求运行盘在容纳原件后仍至少保留 128 MiB 余量
	microBackupMaxSingleBytes int64  = 2 << 20   // 微量备份单文件体积上限 2 MiB
	microBackupMaxSessionCap  int64  = 64 << 20  // 微量备份单场会话总备份池上限 64 MiB
	microBackupMinFreeBuffer  uint64 = 64 << 20  // 微量备份运行盘最低安全剩余空间 64 MiB

	maxTxPrepareWalkFiles  = 10_000   // 单次 backup_tx 目录预扫描最大普通文件数保护阈值
	maxPostRefreshHashSize = 64 << 20 // 会话内后置快照自动计算 SHA-256 的单文件上限（超大文件按 Size+ModTime 校验）
	maxSameTickRecheckSize = 2 << 20  // 命令执行后对 <=2MiB 已声明小文件强制复核内容哈希，防粗粒度时间戳漏检
)

var txCatalogMark = [2]byte{0x22, 0x2f}

// BackupTxRequest 定义 AI 事务备份协同请求（用于 POST /v1/backup/tx、MCP backup_tx 工具与 `--ai tx` CLI）。
type BackupTxRequest struct {
	Action string   `json:"action,omitempty"` // "prepare"（默认，当 paths 非空）或 "status"
	Paths  []string `json:"paths,omitempty"`  // 即将通过文件接口或远程命令修改/删除/创建的远端路径列表
	Note   string   `json:"note,omitempty"`   // 可选事务意图备注
}

// BackupTxRecord 记录单次 AI 预声明事务元数据。
type BackupTxRecord struct {
	TxID           string   `json:"tx_id"`
	Time           string   `json:"time"`
	Source         string   `json:"source"`
	Note           string   `json:"note,omitempty"`
	Paths          []string `json:"paths,omitempty"`
	NewlyProtected int      `json:"newly_protected"`
}

// BackupTxReply 返回 AI 事务准备或状态查询结果。
type BackupTxReply struct {
	OK                    bool             `json:"ok"`
	Action                string           `json:"action"`
	BackupMode            string           `json:"backup_mode"`
	SessionID             string           `json:"session_id,omitempty"`
	TxID                  string           `json:"tx_id,omitempty"`
	Note                  string           `json:"note,omitempty"`
	NewlyProtectedFiles   int              `json:"newly_protected_files"`
	AlreadyProtectedFiles int              `json:"already_protected_files"`
	SkippedFiles          int              `json:"skipped_files,omitempty"`
	TotalProtectedFiles   int              `json:"total_protected_files"`
	BackupBytes           int64            `json:"backup_bytes"`
	DiskFreeBytes         uint64           `json:"disk_free_bytes,omitempty"`
	Complete              *bool            `json:"complete,omitempty"`
	FilteredDirs          []string         `json:"filtered_dirs,omitempty"`
	Warnings              []string         `json:"warnings,omitempty"`
	RecentTransactions    []BackupTxRecord `json:"recent_transactions,omitempty"`
	Message               string           `json:"message"`
}

type fullFileSnap struct {
	Existed  bool        `json:"existed"`
	IsDir    bool        `json:"is_dir,omitempty"`
	Mode     os.FileMode `json:"mode,omitempty"`
	Modified time.Time   `json:"mtime,omitempty"`
	Size     int64       `json:"size,omitempty"`
	SHA      string      `json:"sha256,omitempty"`
}

type fullBackupEntry struct {
	Key           string       `json:"key"`
	HostPath      string       `json:"host_path"`
	VirtPath      string       `json:"virt_path"`
	Baseline      fullFileSnap `json:"baseline"`
	LastKnown     fullFileSnap `json:"last_known"`
	Touched       bool         `json:"touched"`
	PreserveMoved bool         `json:"preserve_moved,omitempty"`
}

type fullExecLogItem struct {
	Time     string `json:"time"`
	Command  string `json:"command"`
	WorkDir  string `json:"work_dir"`
	ExitCode int    `json:"exit_code"`
}

type fullBackupPersistedState struct {
	BackupMode       string                      `json:"backup_mode"`
	ArchiveSeq       uint64                      `json:"archive_seq,omitempty"`
	OpCount          int                         `json:"op_count"`
	TxSeq            int                         `json:"tx_seq,omitempty"`
	BackupBytes      int64                       `json:"backup_bytes"`
	SkippedFiles     int                         `json:"skipped_files,omitempty"`
	StoredDigests    map[string]int64            `json:"stored_digests,omitempty"`
	Entries          map[string]*fullBackupEntry `json:"entries"`
	Transactions     []BackupTxRecord            `json:"transactions,omitempty"`
	ExecutedCommands []fullExecLogItem           `json:"executed_commands,omitempty"`
}

// fullBackupSession 承载全盘授权模式下的选项 1（深度备份 deep_tx）与选项 2（微量备份 micro）会话级首触留底与事务回滚引擎。
type fullBackupSession struct {
	info        rollbackSessionInfo
	dir         string
	originals   string
	statePath   string
	box         *FSBox
	freeSpaceFn func(string) (uint64, uint64)

	mutationMu sync.Mutex // 同一会话内文件 API 的变更与移动后追踪不可交错
	mu         sync.Mutex
	state      fullBackupPersistedState
	archiveSeq uint64 // last intent even if not yet checkpointed
}

func effectiveSessionBackupMode(info rollbackSessionInfo) string {
	switch strings.TrimSpace(info.BackupMode) {
	case BackupModeDeepTx:
		return BackupModeDeepTx
	case BackupModeMicro:
		return BackupModeMicro
	default:
		return BackupModeFolderFull
	}
}

func backupModeBadgeLabel(mode string) string {
	switch mode {
	case BackupModeDeepTx:
		return "全盘·深度备份"
	case BackupModeMicro:
		return "全盘·微量备份"
	case BackupModeFolderFull:
		return "单目录·全量备份"
	default:
		return "无快照备份"
	}
}

func describeBackupGuide(mode string) string {
	switch mode {
	case BackupModeDeepTx:
		return "当前为『全量开放·深度备份』(deep_tx, Fail-Closed)：文件接口(write_file/edit_file/move_path/delete_path/upload_file/upload_dir)在首次改动前自动留存初版原件，同一路径重复修改零重复备份；若即将执行会修改、覆盖或删除文件的 exec_command 命令（如脚本/sed/构建清理），请先调用 backup_tx(action=\"prepare\", paths=[...]) 或在 exec_command 中传入 backup_paths=[...] 预锁事务基线！当运行盘剩余空间不足「原件体积+128MiB」时将拒绝写入以保护原数据。"
	case BackupModeMicro:
		return "当前为『全量开放·微量备份』(micro, Fail-Open)：仅对首次改动的 <=2MiB 普通小文件（配置/脚本/源码）自动留存初版原件（单会话上限 64MiB），>2MiB 大文件或配额满时自动跳过且绝不阻塞写入；执行会改动关键小配置文件的 exec_command 前建议调用 backup_tx 或传 backup_paths 优先锁定基线。"
	case BackupModeFolderFull:
		return "当前为『指定目录·全量备份』(folder_full)：已锁定单文件夹 *os.Root 内核沙箱并硬性禁用远程命令，目录内所有文件增删改与归档解包均在写入前自动完成 100% 事务级快照，无需额外预声明即可安全回滚。"
	default:
		return "当前会话未启用回滚快照。"
	}
}

func newFullBackupSession(workDir string, box *FSBox, mode string) (*fullBackupSession, error) {
	if box == nil || !box.fullAccess {
		return nil, errors.New("全盘备份会话仅适用于全量开放权限模式")
	}
	if mode != BackupModeDeepTx && mode != BackupModeMicro {
		return nil, fmt.Errorf("不支持的全盘备份模式：%s", mode)
	}
	if strings.TrimSpace(workDir) == "" {
		return nil, errors.New("缺少本地运行目录 workDir，无法初始化备份存档")
	}
	base, err := filepath.Abs(filepath.Join(workDir, "rollback"))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, "session-")
	if err != nil {
		return nil, err
	}
	origDir := filepath.Join(dir, "originals")
	if err := os.MkdirAll(origDir, 0700); err != nil {
		return nil, err
	}

	scopeDesc := "全盘开放权限（深度备份）"
	if mode == BackupModeMicro {
		scopeDesc = "全盘开放权限（微量备份 <=2MiB）"
	}
	if host, hErr := os.Hostname(); hErr == nil && strings.TrimSpace(host) != "" {
		scopeDesc += " @ " + strings.TrimSpace(host)
	}

	info := rollbackSessionInfo{
		ID:         filepath.Base(dir),
		BackupMode: mode,
		Source:     SessionSourceRemoteB,
		Scope:      scopeDesc,
		Created:    time.Now().UTC(),
		Status:     SessionStatusActive,
	}
	st := fullBackupPersistedState{
		BackupMode:    mode,
		StoredDigests: make(map[string]int64),
		Entries:       make(map[string]*fullBackupEntry),
	}
	statePath := filepath.Join(dir, "full_state.json")
	if err := writeRollbackJSON(filepath.Join(dir, "session.json"), info); err != nil {
		return nil, err
	}
	if err := writeRollbackJSON(statePath, st); err != nil {
		return nil, err
	}
	_ = syncRollbackDirectory(base)

	return &fullBackupSession{
		info:        info,
		dir:         dir,
		originals:   origDir,
		statePath:   statePath,
		box:         box,
		freeSpaceFn: readPlatformDiskSpace,
		state:       st,
	}, nil
}

func (s *fullBackupSession) ID() string   { return s.info.ID }
func (s *fullBackupSession) Mode() string { return s.info.BackupMode }

func (s *fullBackupSession) SetSource(source string) {
	if s == nil {
		return
	}
	source = strings.TrimSpace(source)
	if source == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.info.Source = source
	if s.dir != "" {
		_ = writeRollbackJSON(filepath.Join(s.dir, "session.json"), s.info)
	}
}

func (s *fullBackupSession) queryDiskSpace() (total uint64, free uint64) {
	if s == nil {
		return 0, 0
	}
	fn := s.freeSpaceFn
	if fn == nil {
		fn = readPlatformDiskSpace
	}
	return fn(s.dir)
}

func (s *fullBackupSession) Stats() (protectedFiles int, backupBytes int64, opCount int, execCount int) {
	if s == nil {
		return 0, 0, 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.countProtectedFilesLocked(), s.state.BackupBytes, s.state.OpCount, len(s.state.ExecutedCommands)
}

func (s *fullBackupSession) countProtectedFilesLocked() int {
	cnt := 0
	for _, e := range s.state.Entries {
		if e != nil && !e.Baseline.IsDir {
			cnt++
		}
	}
	return cnt
}

func (s *fullBackupSession) persistLocked() error {
	if s == nil || s.statePath == "" {
		return nil
	}
	return writeRollbackJSON(s.statePath, s.state)
}

func canonicalFullBackupKey(hostPath string) string {
	return rollbackPathKey(filepath.ToSlash(filepath.Clean(hostPath)))
}

func (s *fullBackupSession) isSkipProtectedHost(actualHost string) bool {
	if s == nil || s.box == nil || actualHost == "" {
		return false
	}
	return s.box.isProtectedRollbackTarget(actualHost) || s.box.isWorkDirRoot(actualHost)
}

func shouldSkipHeavyDirInTxPrepare(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case ".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", ".gradle", ".next", "dist", "target":
		return true
	default:
		return false
	}
}

type baselineStats struct {
	newlyProtected   int
	alreadyProtected int
	skippedFiles     int
	warnings         []string
	incomplete       bool
	filteredDirs     []string
}

// resolveVirtualToHost 将虚拟路径解析为真实规范化宿主机路径与友好展示路径。
func (s *fullBackupSession) resolveVirtualToHost(rawPath string, forbidDriveRoot bool) (actualHost string, dispVirt string, isDriveRoot bool, err error) {
	if s == nil || s.box == nil {
		return "", "", false, errors.New("备份会话未绑定文件沙箱")
	}
	root, closeRoot, rel, disp, hostDisp, isWinRoot, rErr := s.box.resolveRoot(rawPath)
	if closeRoot && root != nil {
		_ = root.Close()
	}
	if rErr != nil {
		return "", "", false, rErr
	}
	if isWinRoot {
		return "", "", true, errors.New("请选择具体的磁盘盘符下的目录或文件路径（如 C:/project/app.yaml）")
	}
	driveRoot := rel == "."
	if forbidDriveRoot && driveRoot {
		return "", "", true, fmt.Errorf("禁止直接对整个磁盘根目录 (%s) 执行全盘递归预备份，请指定具体项目目录或待改动文件路径", disp)
	}
	resolved, resErr := resolveRollbackPath(hostDisp)
	if resErr != nil {
		return "", "", driveRoot, resErr
	}
	if s.box.isProtectedRollbackTarget(resolved) {
		return "", "", driveRoot, errors.New("该操作会影响 B 端的回滚存档")
	}
	return resolved, disp, driveRoot, nil
}

// baselineMissingAncestorsLocked 自底向上登记当前尚不存在的父级目录（Baseline.Existed=false, IsDir=true），
// 以便回滚时能按逆序干净移除会话期间顺带新建的空目录层级。
func (s *fullBackupSession) baselineMissingAncestorsLocked(actualHost string) {
	cur := filepath.Dir(actualHost)
	var missing []string
	for cur != "" {
		parent := filepath.Dir(cur)
		if parent == cur {
			break // 已达盘符根或 "/"
		}
		if _, err := os.Lstat(cur); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			break
		}
		missing = append(missing, cur)
		cur = parent
	}
	// 自顶向下写入缺失祖先目录基线
	for i := len(missing) - 1; i >= 0; i-- {
		dirPath := missing[i]
		if s.isSkipProtectedHost(dirPath) {
			continue
		}
		key := canonicalFullBackupKey(dirPath)
		if _, exists := s.state.Entries[key]; exists {
			continue
		}
		snap := fullFileSnap{Existed: false, IsDir: true}
		s.state.Entries[key] = &fullBackupEntry{
			Key:       key,
			HostPath:  dirPath,
			VirtPath:  filepath.ToSlash(dirPath),
			Baseline:  snap,
			LastKnown: snap,
		}
	}
}

// baselineHostPathLocked 对单个宿主机路径执行首触基线锁定（已锁定过的路径 O(1) 直接跳过，绝不重复拷贝原件）。
func (s *fullBackupSession) baselineHostPathLocked(
	abortCh <-chan struct{},
	actualHost string,
	virtDisp string,
	recursive bool,
	forTxPrepare bool,
	walkCounter *int,
	stats *baselineStats,
) error {
	select {
	case <-abortCh:
		return errTransferAborted
	default:
	}

	if s.isSkipProtectedHost(actualHost) {
		return nil
	}
	if virtDisp == "" {
		virtDisp = filepath.ToSlash(actualHost)
	}
	key := canonicalFullBackupKey(actualHost)

	info, err := os.Lstat(actualHost)
	if errors.Is(err, os.ErrNotExist) {
		s.baselineMissingAncestorsLocked(actualHost)
		if existing, ok := s.state.Entries[key]; ok {
			if !existing.Baseline.IsDir && stats != nil {
				stats.alreadyProtected++
			}
			return nil
		}
		snap := fullFileSnap{Existed: false}
		s.state.Entries[key] = &fullBackupEntry{
			Key:       key,
			HostPath:  actualHost,
			VirtPath:  virtDisp,
			Baseline:  snap,
			LastKnown: snap,
		}
		if stats != nil {
			stats.newlyProtected++
		}
		return nil
	}
	if err != nil {
		if s.Mode() == BackupModeMicro {
			if stats != nil {
				stats.skippedFiles++
			}
			return nil
		}
		return fmt.Errorf("无法读取待备份目标 %s：%w", virtDisp, err)
	}

	// 跳过符号链接与特殊设备文件（不跟随软链递归，防越界死循环）
	if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
		if stats != nil {
			stats.skippedFiles++
			stats.incomplete = true
			stats.warnings = append(stats.warnings, fmt.Sprintf("不能留底链接或特殊文件：%s", virtDisp))
		}
		return nil
	}

	if info.IsDir() {
		if _, exists := s.state.Entries[key]; !exists {
			snap := fullFileSnap{
				Existed:  true,
				IsDir:    true,
				Mode:     info.Mode(),
				Modified: info.ModTime().UTC(),
			}
			s.state.Entries[key] = &fullBackupEntry{
				Key:       key,
				HostPath:  actualHost,
				VirtPath:  virtDisp,
				Baseline:  snap,
				LastKnown: snap,
			}
		}
		if !recursive {
			return nil
		}
		entries, rErr := os.ReadDir(actualHost)
		if rErr != nil {
			if s.Mode() == BackupModeMicro || forTxPrepare {
				if stats != nil {
					stats.incomplete = true
					stats.warnings = append(stats.warnings, fmt.Sprintf("未能读取目录 %s: %v", virtDisp, rErr))
				}
				return nil
			}
			return fmt.Errorf("无法遍历待备份目录 %s：%w", virtDisp, rErr)
		}
		for _, child := range entries {
			name := child.Name()
			childVirt := strings.TrimRight(virtDisp, "/") + "/" + name
			if forTxPrepare && child.IsDir() && shouldSkipHeavyDirInTxPrepare(name) {
				stats.filteredDirs = append(stats.filteredDirs, childVirt)
				continue
			}
			if child.Type()&fs.ModeSymlink != 0 && !forTxPrepare {
				continue
			}
			childHost := filepath.Join(actualHost, name)
			if s.isSkipProtectedHost(childHost) {
				continue
			}
			if walkCounter != nil {
				if *walkCounter >= maxTxPrepareWalkFiles {
					if *walkCounter == maxTxPrepareWalkFiles {
						stats.incomplete = true
						stats.warnings = append(stats.warnings, fmt.Sprintf("目录预扫描达到 %d 项上限（%s），请缩小范围或声明具体待改文件", maxTxPrepareWalkFiles, childVirt))
						*walkCounter++
					}
					return nil
				}
				*walkCounter++
			}
			if err := s.baselineHostPathLocked(abortCh, childHost, childVirt, true, forTxPrepare, walkCounter, stats); err != nil {
				return err
			}
		}
		return nil
	}

	// 普通文件：若已在当前会话留存过初版基线，直接 0 拷贝命中返回！
	if _, already := s.state.Entries[key]; already {
		if stats != nil {
			stats.alreadyProtected++
		}
		return nil
	}

	fSize := info.Size()
	if s.Mode() == BackupModeMicro {
		// 微量备份（Fail-Open）：仅备份 <= 2 MiB 且未超 64 MiB 会话总池的小文件，超限直接跳过绝不阻塞业务写入
		if fSize > microBackupMaxSingleBytes || s.state.BackupBytes+fSize > microBackupMaxSessionCap {
			s.state.SkippedFiles++
			if stats != nil {
				stats.skippedFiles++
			}
			return nil
		}
		diskTot, diskFree := s.queryDiskSpace()
		if diskTot > 0 && diskFree < uint64(fSize)+microBackupMinFreeBuffer {
			s.state.SkippedFiles++
			if stats != nil {
				stats.skippedFiles++
			}
			return nil
		}
	} else {
		// 深度备份（Fail-Closed）：严格执行写前剩余空间预检，不够存备份原件时坚决拒绝修改原文件！
		diskTot, diskFree := s.queryDiskSpace()
		required := uint64(max(int64(0), fSize)) + deepBackupMinFreeBuffer
		if diskTot > 0 && diskFree < required {
			return fmt.Errorf(
				"深度备份写前空间预检未通过（Fail-Closed）：备份 %s 原件需 %s + %s 安全余量，当前运行盘仅剩 %s，已拒绝执行修改以保护原文件完整性",
				virtDisp, FormatBytes(fSize), FormatBytes(int64(deepBackupMinFreeBuffer)), FormatBytes(int64(diskFree)),
			)
		}
	}

	f, oErr := os.Open(actualHost)
	if oErr != nil {
		if s.Mode() == BackupModeMicro {
			s.state.SkippedFiles++
			if stats != nil {
				stats.skippedFiles++
			}
			return nil
		}
		return fmt.Errorf("深度备份无法打开原文件 %s：%w", virtDisp, oErr)
	}
	openedInfo, sErr := f.Stat()
	if sErr != nil || !openedInfo.Mode().IsRegular() {
		_ = f.Close()
		if s.Mode() == BackupModeMicro {
			return nil
		}
		return fmt.Errorf("深度备份目标状态异常 %s", virtDisp)
	}

	var reader io.Reader = f
	if abortCh != nil {
		reader = downloadHashReader{ctx: context.Background(), closeCh: abortCh, source: f}
	}
	digest, saveErr := saveRollbackContents(reader, s.originals)
	closeErr := f.Close()
	if err := errors.Join(saveErr, closeErr); err != nil {
		if s.Mode() == BackupModeMicro {
			s.state.SkippedFiles++
			if stats != nil {
				stats.skippedFiles++
			}
			return nil
		}
		return fmt.Errorf("深度备份落盘原文件 %s 失败（已中止修改）：%w", virtDisp, err)
	}

	if s.state.StoredDigests == nil {
		s.state.StoredDigests = make(map[string]int64)
	}
	if _, existedDigest := s.state.StoredDigests[digest]; !existedDigest {
		s.state.StoredDigests[digest] = openedInfo.Size()
		s.state.BackupBytes += openedInfo.Size()
	}

	snap := fullFileSnap{
		Existed:  true,
		IsDir:    false,
		Mode:     openedInfo.Mode(),
		Modified: openedInfo.ModTime().UTC(),
		Size:     openedInfo.Size(),
		SHA:      digest,
	}
	s.state.Entries[key] = &fullBackupEntry{
		Key:       key,
		HostPath:  actualHost,
		VirtPath:  virtDisp,
		Baseline:  snap,
		LastKnown: snap,
	}
	if stats != nil {
		stats.newlyProtected++
	}
	return nil
}

// inspectCurrentHostSnap 采集目标宿主机路径的最新磁盘快照（用于刷新会话内 LastKnown 及回滚前外部冲突校验）。
func inspectCurrentHostSnap(abortCh <-chan struct{}, hostPath, knownSHA string, forceHashMax int64) (fullFileSnap, error) {
	info, err := os.Lstat(hostPath)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return fullFileSnap{Existed: false}, nil
	}
	if err != nil {
		return fullFileSnap{}, err
	}
	if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return fullFileSnap{
			Existed:  true,
			IsDir:    true,
			Mode:     info.Mode(),
			Modified: info.ModTime().UTC(),
		}, nil
	}
	if !info.Mode().IsRegular() {
		return fullFileSnap{
			Existed:  true,
			Mode:     info.Mode(),
			Modified: info.ModTime().UTC(),
			Size:     info.Size(),
		}, nil
	}

	digest := strings.ToLower(strings.TrimSpace(knownSHA))
	if digest == "" && info.Size() <= forceHashMax {
		f, oErr := os.Open(hostPath)
		if oErr == nil {
			var src io.Reader = f
			if abortCh != nil {
				src = downloadHashReader{ctx: context.Background(), closeCh: abortCh, source: f}
			}
			if sum, hErr := saveRollbackContents(src, ""); hErr == nil {
				digest = sum
			}
			_ = f.Close()
		}
	}
	return fullFileSnap{
		Existed:  true,
		IsDir:    false,
		Mode:     info.Mode(),
		Modified: info.ModTime().UTC(),
		Size:     info.Size(),
		SHA:      digest,
	}, nil
}

func (s *fullBackupSession) refreshTrackedSubtreeLocked(abortCh <-chan struct{}, rootHost string) {
	for _, entry := range s.state.Entries {
		if !containsRollbackPath(rootHost, entry.HostPath) {
			continue
		}
		if snap, err := inspectCurrentHostSnap(abortCh, entry.HostPath, "", maxPostRefreshHashSize); err == nil {
			entry.LastKnown = snap
			entry.Touched = true
		}
	}
}

// recordMovedTargetsLocked tracks only the children that can safely be undone, and
// attaches an explicit hold to skipped content (even on a previously tracked target).
func (s *fullBackupSession) recordMovedTargetsLocked(abortCh <-chan struct{}, src, dst string) {
	if canonicalFullBackupKey(src) == canonicalFullBackupKey(dst) {
		return
	}
	_ = filepath.WalkDir(dst, func(curPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if s.isSkipProtectedHost(curPath) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dst, curPath)
		if err != nil {
			return err
		}
		srcEntry := s.state.Entries[canonicalFullBackupKey(filepath.Join(src, rel))]
		preserve := !d.IsDir() && (s.Mode() == BackupModeMicro || d.Type()&fs.ModeType != 0) &&
			(srcEntry == nil || srcEntry.PreserveMoved || (srcEntry.Baseline.Existed && !validTransferSHA(srcEntry.Baseline.SHA)))
		if srcEntry != nil {
			srcEntry.PreserveMoved = false
		} // the content is no longer at src
		snap, err := inspectCurrentHostSnap(abortCh, curPath, "", maxPostRefreshHashSize)
		if err != nil {
			return nil
		}
		k := canonicalFullBackupKey(curPath)
		e := s.state.Entries[k]
		if e == nil {
			e = &fullBackupEntry{Key: k, HostPath: curPath, VirtPath: filepath.ToSlash(curPath), Baseline: fullFileSnap{IsDir: d.IsDir()}}
			s.state.Entries[k] = e
		}
		e.PreserveMoved, e.LastKnown, e.Touched = preserve, snap, true
		return nil
	})
}

// ApplyMutation 包装 FSBox 文件增删改移操作：先加锁留存首次基线，再无锁执行底层写盘，最后刷新会话内最新状态。
func (s *fullBackupSession) ApplyMutation(abortCh <-chan struct{}, action string, rawPaths []string, mutate func() error) error {
	if s == nil {
		return mutate()
	}
	s.mutationMu.Lock()
	defer s.mutationMu.Unlock()
	type resolvedItem struct {
		host string
		virt string
	}
	resolved := make([]resolvedItem, 0, len(rawPaths))
	for _, rp := range rawPaths {
		h, v, _, err := s.resolveVirtualToHost(rp, action == "fs.delete" || action == "fs.move")
		if err != nil {
			return err
		}
		resolved = append(resolved, resolvedItem{host: h, virt: v})
	}

	recursive := action == "fs.delete" || action == "fs.move"

	s.mu.Lock()
	for _, item := range resolved {
		if err := s.baselineHostPathLocked(abortCh, item.host, item.virt, recursive, false, nil, nil); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	if err := s.persistLocked(); err != nil && s.Mode() == BackupModeDeepTx {
		s.mu.Unlock()
		return fmt.Errorf("保存深度备份元数据失败（已中止修改）：%w", err)
	}
	s.mu.Unlock()

	mutErr := mutate()

	s.mu.Lock()
	if mutErr == nil && action == "fs.move" && len(resolved) == 2 {
		s.recordMovedTargetsLocked(abortCh, resolved[0].host, resolved[1].host)
	}
	for _, item := range resolved {
		s.refreshTrackedSubtreeLocked(abortCh, item.host)
		// 同时刷新会话内顺带创建的缺失父目录当前状态
		for cur := filepath.Dir(item.host); cur != "" && filepath.Dir(cur) != cur; cur = filepath.Dir(cur) {
			k := canonicalFullBackupKey(cur)
			e, ok := s.state.Entries[k]
			if !ok || (e.Baseline.Existed && e.Baseline.IsDir) {
				break
			}
			if snap, sErr := inspectCurrentHostSnap(abortCh, cur, "", 0); sErr == nil {
				e.LastKnown = snap
				e.Touched = true
			}
		}
	}
	if mutErr == nil {
		s.state.OpCount++
	}
	_ = s.persistLocked()
	s.mu.Unlock()

	return mutErr
}

// RecordMissingAncestorsBeforeMkdir 在分块上传准备接收目录前预登记尚不存在的父目录，防止回滚后残留新建空目录。
func (s *fullBackupSession) RecordMissingAncestorsBeforeMkdir(hostTargetFile string) {
	if s == nil || strings.TrimSpace(hostTargetFile) == "" {
		return
	}
	resolved, err := resolveRollbackPath(hostTargetFile)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.baselineMissingAncestorsLocked(resolved)
	s.mu.Unlock()
}

// BeforeSingleHostTarget 在大文件提交替换或归档逐项解包覆盖前对单个宿主机目标执行写前留底。
func (s *fullBackupSession) BeforeSingleHostTarget(abortCh <-chan struct{}, hostTarget, virtDisp string, persistNow bool) error {
	if s == nil {
		return nil
	}
	resolved, err := resolveRollbackPath(hostTarget)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.baselineHostPathLocked(abortCh, resolved, virtDisp, false, false, nil, nil); err != nil {
		return err
	}
	if persistNow {
		if pErr := s.persistLocked(); pErr != nil && s.Mode() == BackupModeDeepTx {
			return fmt.Errorf("保存深度备份元数据失败（已中止提交）：%w", pErr)
		}
	}
	return nil
}

// AfterSingleHostTarget 在大文件提交完成或归档条目落盘后更新该路径的 LastKnown 快照。
func (s *fullBackupSession) AfterSingleHostTarget(abortCh <-chan struct{}, hostTarget, virtDisp, knownSHA string, countAsOp, persistNow bool) {
	if s == nil {
		return
	}
	resolved, err := resolveRollbackPath(hostTarget)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	key := canonicalFullBackupKey(resolved)
	if entry, ok := s.state.Entries[key]; ok {
		if snap, sErr := inspectCurrentHostSnap(abortCh, resolved, knownSHA, maxPostRefreshHashSize); sErr == nil {
			entry.LastKnown = snap
			entry.Touched = true
		}
	}
	for cur := filepath.Dir(resolved); cur != "" && filepath.Dir(cur) != cur; cur = filepath.Dir(cur) {
		k := canonicalFullBackupKey(cur)
		e, ok := s.state.Entries[k]
		if !ok || (e.Baseline.Existed && e.Baseline.IsDir) {
			break
		}
		if snap, sErr := inspectCurrentHostSnap(abortCh, cur, "", 0); sErr == nil {
			e.LastKnown = snap
			e.Touched = true
		}
	}
	if countAsOp {
		s.state.OpCount++
	}
	if persistNow {
		_ = s.persistLocked()
	}
}

func (s *fullBackupSession) finishArchive(changedCount int, pending *archiveIntent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pending != nil {
		if err := applyArchiveIntent(&s.state, *pending); err != nil {
			return err
		}
	}
	if changedCount > 0 {
		s.state.OpCount++
	}
	if err := s.persistLocked(); err != nil && s.Mode() == BackupModeDeepTx {
		return fmt.Errorf("归档部分或全部已落盘，但保存恢复索引失败；保留了写前日志：%w", err)
	}
	if s.Mode() == BackupModeDeepTx {
		// If removal fails, ArchiveSeq makes replay of this checkpoint harmless.
		_ = os.Remove(filepath.Join(s.dir, archiveWALName))
	}
	return nil
}

// HandleBackupTx 处理 AI 发起的 backup_tx 预声明事务与备份池状态查询。
func (s *fullBackupSession) HandleBackupTx(abortCh <-chan struct{}, req BackupTxRequest, source string) (BackupTxReply, error) {
	if s == nil {
		return BackupTxReply{}, errors.New("当前未启用全盘备份会话")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		if len(req.Paths) > 0 {
			action = "prepare"
		} else {
			action = "status"
		}
	}
	if action != "prepare" && action != "status" {
		return BackupTxReply{}, fmt.Errorf("不支持的 backup_tx action %q（仅支持 \"prepare\" 或 \"status\"）", req.Action)
	}

	_, diskFree := s.queryDiskSpace()

	if action == "status" {
		s.mu.Lock()
		totalProt := s.countProtectedFilesLocked()
		bBytes := s.state.BackupBytes
		skipped := s.state.SkippedFiles
		recent := tailTransactions(s.state.Transactions, 10)
		s.mu.Unlock()

		return BackupTxReply{
			OK:                  true,
			Action:              "status",
			BackupMode:          s.Mode(),
			SessionID:           s.ID(),
			SkippedFiles:        skipped,
			TotalProtectedFiles: totalProt,
			BackupBytes:         bBytes,
			DiskFreeBytes:       diskFree,
			RecentTransactions:  recent,
			Message:             describeBackupGuide(s.Mode()),
		}, nil
	}

	if len(req.Paths) == 0 {
		return BackupTxReply{}, errors.New("backup_tx action=\"prepare\" 必须提供非空的 paths 数组（填入即将修改或命令将波及的文件/目录路径）")
	}

	type resolvedTarget struct {
		host string
		virt string
	}
	targets := make([]resolvedTarget, 0, len(req.Paths))
	cleanVirtList := make([]string, 0, len(req.Paths))
	for _, rawP := range req.Paths {
		if strings.TrimSpace(rawP) == "" {
			continue
		}
		h, v, _, err := s.resolveVirtualToHost(rawP, true)
		if err != nil {
			return BackupTxReply{}, err
		}
		targets = append(targets, resolvedTarget{host: h, virt: v})
		cleanVirtList = append(cleanVirtList, v)
	}
	if len(targets) == 0 {
		return BackupTxReply{}, errors.New("paths 不能为空")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var st baselineStats
	walkCount := 0
	for _, t := range targets {
		if err := s.baselineHostPathLocked(abortCh, t.host, t.virt, true, true, &walkCount, &st); err != nil {
			_ = s.persistLocked()
			return BackupTxReply{}, err
		}
	}

	s.state.TxSeq++
	txID := fmt.Sprintf("tx-%04d", s.state.TxSeq)
	if source == "" {
		source = "ai_tx"
	}
	rec := BackupTxRecord{
		TxID:           txID,
		Time:           time.Now().Format("2006-01-02 15:04:05"),
		Source:         source,
		Note:           sanitizeSingleLine(req.Note),
		Paths:          cleanVirtList,
		NewlyProtected: st.newlyProtected,
	}
	s.state.Transactions = append(s.state.Transactions, rec)
	if len(s.state.Transactions) > 100 {
		s.state.Transactions = append([]BackupTxRecord(nil), s.state.Transactions[len(s.state.Transactions)-100:]...)
	}
	if err := s.persistLocked(); err != nil && s.Mode() == BackupModeDeepTx {
		return BackupTxReply{}, fmt.Errorf("持久化事务备份索引失败：%w", err)
	}

	_, diskFreeAfter := s.queryDiskSpace()
	totalProt := s.countProtectedFilesLocked()
	complete := !st.incomplete && st.skippedFiles == 0
	msg := fmt.Sprintf("事务 %s：新增保护 %d 项，复用已有初版 %d 项（当前会话累计保护 %d 个文件，占用 %s）。仅保护已登记路径；Shell 新建的未声明路径与策略过滤目录不在本次保护范围。",
		txID, st.newlyProtected, st.alreadyProtected, totalProt, FormatBytes(s.state.BackupBytes))
	if !complete {
		msg += " 本次准备不完整，请核对 warnings 与 skipped_files，缩小路径范围或明确声明待改文件。"
	}
	if s.Mode() == BackupModeMicro && st.skippedFiles > 0 {
		msg += fmt.Sprintf("（微量备份已按策略自动跳过 %d 个 >2MiB 或超额文件）", st.skippedFiles)
	}

	return BackupTxReply{
		OK:                    true,
		Action:                "prepare",
		BackupMode:            s.Mode(),
		SessionID:             s.ID(),
		TxID:                  txID,
		Note:                  rec.Note,
		NewlyProtectedFiles:   st.newlyProtected,
		AlreadyProtectedFiles: st.alreadyProtected,
		SkippedFiles:          st.skippedFiles,
		TotalProtectedFiles:   totalProt,
		BackupBytes:           s.state.BackupBytes,
		DiskFreeBytes:         diskFreeAfter,
		Complete:              &complete,
		FilteredDirs:          st.filteredDirs,
		Warnings:              st.warnings,
		RecentTransactions:    tailTransactions(s.state.Transactions, 5),
		Message:               msg,
	}, nil
}

func tailTransactions(all []BackupTxRecord, maxItems int) []BackupTxRecord {
	if len(all) == 0 || maxItems <= 0 {
		return nil
	}
	if len(all) <= maxItems {
		return append([]BackupTxRecord(nil), all...)
	}
	return append([]BackupTxRecord(nil), all[len(all)-maxItems:]...)
}

// AfterCommandExec 在 cmd.exec 执行完毕后记录命令审计并刷新所有已纳入基线保护路径的 LastKnown 状态，
// 确保 AI 先通过 backup_tx 预锁文件、再通过 Shell 命令修改文件时，回滚引擎能准确识别命令改动且不误报外部冲突。
func (s *fullBackupSession) AfterCommandExec(abortCh <-chan struct{}, cmdText, workDir string, exitCode int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.state.ExecutedCommands = append(s.state.ExecutedCommands, fullExecLogItem{
		Time:     time.Now().Format("2006-01-02 15:04:05"),
		Command:  sanitizeSingleLine(cmdText),
		WorkDir:  workDir,
		ExitCode: exitCode,
	})
	if len(s.state.ExecutedCommands) > 100 {
		s.state.ExecutedCommands = append([]fullExecLogItem(nil), s.state.ExecutedCommands[len(s.state.ExecutedCommands)-100:]...)
	}

	changedAny := s.refreshModifiedBaselinesLocked(abortCh)
	if changedAny {
		s.state.OpCount++
	}
	_ = s.persistLocked()
}

// FinalizeSession 在会话关闭前执行一次轻量收尾状态同步，落盘最终 LastKnown 快照与关闭时间。
func (s *fullBackupSession) FinalizeSession() {
	s.FinalizeSessionWithStatus(SessionStatusClosed)
}

// FinalizeSessionWithStatus 在会话结束或中止时更新终态快照与 session.json 关闭时间及状态。
func (s *fullBackupSession) FinalizeSessionWithStatus(status string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshModifiedBaselinesLocked(nil) {
		s.state.OpCount++
	}
	_ = s.persistLocked()
	if s.info.Status != SessionStatusRolledBack {
		now := time.Now().UTC()
		if strings.TrimSpace(status) == "" {
			status = SessionStatusClosed
		}
		s.info.ClosedAt = &now
		s.info.Status = status
		if s.dir != "" {
			_ = writeRollbackJSON(filepath.Join(s.dir, "session.json"), s.info)
		}
	}
}

func (s *fullBackupSession) refreshModifiedBaselinesLocked(abortCh <-chan struct{}) bool {
	changedAny := false
	for _, entry := range s.state.Entries {
		if entry == nil {
			continue
		}
		prev := entry.LastKnown
		info, err := os.Lstat(entry.HostPath)
		if errors.Is(err, os.ErrNotExist) {
			if prev.Existed {
				entry.LastKnown = fullFileSnap{Existed: false}
				entry.Touched = true
				changedAny = true
			}
			continue
		}
		if err != nil {
			continue
		}
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			if !prev.Existed || !prev.IsDir {
				entry.LastKnown = fullFileSnap{
					Existed:  true,
					IsDir:    true,
					Mode:     info.Mode(),
					Modified: info.ModTime().UTC(),
				}
				entry.Touched = true
				changedAny = true
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		statChanged := !prev.Existed || prev.IsDir || prev.Size != info.Size() || !prev.Modified.Equal(info.ModTime().UTC())
		if !statChanged && info.Size() > maxSameTickRecheckSize {
			continue
		}
		snap, sErr := inspectCurrentHostSnap(abortCh, entry.HostPath, "", maxPostRefreshHashSize)
		if sErr != nil {
			continue
		}
		if snap.Existed != prev.Existed || snap.IsDir != prev.IsDir || snap.Size != prev.Size ||
			(snap.SHA != "" && prev.SHA != "" && snap.SHA != prev.SHA) ||
			((snap.SHA == "" || prev.SHA == "") && !snap.Modified.Equal(prev.Modified)) {
			entry.LastKnown = snap
			entry.Touched = true
			changedAny = true
		}
	}
	return changedAny
}

func snapsContentMatch(cur, expected fullFileSnap) bool {
	if cur.Existed != expected.Existed {
		return false
	}
	if !cur.Existed {
		return true
	}
	if cur.IsDir != expected.IsDir {
		return false
	}
	if cur.IsDir {
		return true
	}
	if cur.Size != expected.Size {
		return false
	}
	if cur.SHA != "" && expected.SHA != "" {
		return strings.EqualFold(cur.SHA, expected.SHA)
	}
	return cur.Modified.Equal(expected.Modified)
}

func checkFullRollbackTarget(e *fullBackupEntry, expected fullFileSnap) error {
	cur, err := inspectCurrentHostSnap(nil, e.HostPath, "", -1)
	if err != nil {
		return fmt.Errorf("恢复前无法复核 %q：%w", e.VirtPath, err)
	}
	if expected.SHA != "" {
		pathInfo, statErr := os.Lstat(e.HostPath)
		if statErr != nil || pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() {
			return fmt.Errorf("恢复期间目标 %q 已变化，已停止后续恢复", e.VirtPath)
		}
		f, openErr := os.Open(e.HostPath)
		if openErr != nil {
			return fmt.Errorf("恢复期间无法复核 %q：%w", e.VirtPath, openErr)
		}
		opened, statErr := f.Stat()
		if statErr != nil || !os.SameFile(pathInfo, opened) {
			_ = f.Close()
			return fmt.Errorf("恢复期间目标 %q 已被替换，已停止后续恢复", e.VirtPath)
		}
		h := sha256.New()
		_, hashErr := io.Copy(h, f)
		after, afterErr := f.Stat()
		closeErr := f.Close()
		pathAfter, pathErr := os.Lstat(e.HostPath)
		if err := errors.Join(hashErr, afterErr, closeErr, pathErr); err != nil ||
			!os.SameFile(opened, after) || !os.SameFile(opened, pathAfter) ||
			opened.Size() != after.Size() || !opened.ModTime().Equal(after.ModTime()) ||
			opened.Size() != pathAfter.Size() || !opened.ModTime().Equal(pathAfter.ModTime()) {
			return fmt.Errorf("恢复期间目标 %q 已变化，已停止后续恢复", e.VirtPath)
		}
		cur.Size = after.Size()
		cur.Modified = after.ModTime().UTC()
		cur.SHA = hex.EncodeToString(h.Sum(nil))
	}
	// Restoring a child can change the parent directory's modification time.
	if cur.Existed != expected.Existed || (cur.Existed && (cur.Mode != expected.Mode ||
		(!cur.IsDir && (cur.Size != expected.Size || !cur.Modified.Equal(expected.Modified) || cur.SHA != expected.SHA)))) {
		return fmt.Errorf("恢复期间目标 %q 已变化，已停止后续恢复", e.VirtPath)
	}
	return nil
}

// restoreFullBackupSession 执行全盘深度备份（deep_tx）或微量备份（micro）的原子还原。
// 当 force=false 时严格核验会话结束后是否有外部第三方二次修改；当 force=true 时强制覆盖恢复至会话前初版原件。
func restoreFullBackupSession(workDir, id string, force bool) error {
	if !strings.HasPrefix(id, "session-") || filepath.Base(id) != id || !filepath.IsLocal(id) {
		return errors.New("恢复点编号无效")
	}
	sessionDir := filepath.Join(workDir, "rollback", id)
	if _, err := os.Lstat(filepath.Join(sessionDir, "restored.json")); err == nil {
		return nil
	}
	st, err := readFullBackupState(sessionDir)
	if err != nil {
		return fmt.Errorf("读取全盘备份状态索引失败：%w", err)
	}
	originalsDir := filepath.Join(sessionDir, "originals")
	replacedDir := filepath.Join(sessionDir, "replaced")

	entries := make([]*fullBackupEntry, 0, len(st.Entries))
	for _, e := range st.Entries {
		if e != nil && strings.TrimSpace(e.HostPath) != "" {
			entries = append(entries, e)
		}
	}

	// 第一阶段：全量预检（校验原件 SHA-256 完好性 + 会话后外部修改冲突检测，预检不过绝不改动磁盘一字节）
	curSnaps := make(map[string]fullFileSnap, len(entries))
	verifiedDigests := make(map[string]bool)
	var retained []string

	for _, e := range entries {
		cur, sErr := inspectCurrentHostSnap(nil, e.HostPath, "", maxPostRefreshHashSize)
		if sErr != nil {
			return fmt.Errorf("恢复预检无法访问路径 %s：%w", e.VirtPath, sErr)
		}
		// 若文件超过自动哈希阈值但需要精确比对基线/会话末哈希，按需补算全文件 SHA-256
		if cur.Existed && !cur.IsDir && cur.SHA == "" && (e.LastKnown.SHA != "" || e.Baseline.SHA != "") {
			if f, oErr := os.Open(e.HostPath); oErr == nil {
				if sum, hErr := saveRollbackContents(f, ""); hErr == nil {
					cur.SHA = sum
				}
				_ = f.Close()
			}
		}
		curSnaps[e.Key] = cur
		if e.PreserveMoved && cur.Existed {
			retained = append(retained, e.VirtPath)
			continue
		}

		if e.Baseline.Existed && !e.Baseline.IsDir {
			if !validTransferSHA(e.Baseline.SHA) {
				return fmt.Errorf("备份记录中 %s 的原件哈希无效", e.VirtPath)
			}
			if !verifiedDigests[e.Baseline.SHA] {
				if vErr := verifyRollbackOriginal(originalsDir, e.Baseline.SHA); vErr != nil {
					return fmt.Errorf("校验备份原件 %s (%s) 失败：%w", e.VirtPath, e.Baseline.SHA[:12], vErr)
				}
				verifiedDigests[e.Baseline.SHA] = true
			}
		}

		if !force {
			if snapsContentMatch(cur, e.Baseline) || snapsContentMatch(cur, e.LastKnown) ||
				(!cur.Existed && e.Baseline.Existed && e.LastKnown.Existed && e.Baseline.IsDir != e.LastKnown.IsDir) {
				continue
			}
			return fmt.Errorf("文件或目录 %q 在协助会话结束后已被外部二次修改，为防冲掉你的最新本地改动已停止自动恢复（原件仍安全保存在 %s；如确认强行回退初版可在恢复菜单输入 FORCE）", e.VirtPath, originalsDir)
		}
	}

	// 第二阶段：正式执行还原
	// 1. 将即将删除的会话内新建普通文件先归档留底至 replaced/，防误删后悔
	var dirsToCreate []*fullBackupEntry
	var filesToRestore []*fullBackupEntry
	var newFilesToRemove []*fullBackupEntry
	var newDirsToRemove []*fullBackupEntry
	var typeConflictDirs []*fullBackupEntry
	blockedAncestors := make(map[string]bool)
	for _, e := range entries {
		if !e.PreserveMoved || !curSnaps[e.Key].Existed {
			continue
		}
		for p := filepath.Dir(e.HostPath); p != filepath.Dir(p); p = filepath.Dir(p) {
			blockedAncestors[canonicalFullBackupKey(p)] = true
		}
	}

	for _, e := range entries {
		cur := curSnaps[e.Key]
		if e.PreserveMoved && cur.Existed {
			continue
		}
		if e.Baseline.Existed {
			if e.Baseline.IsDir {
				dirsToCreate = append(dirsToCreate, e)
			} else {
				if !force && snapsContentMatch(cur, e.Baseline) && cur.Mode.Perm() == e.Baseline.Mode.Perm() && cur.Modified.Equal(e.Baseline.Modified) {
					continue
				}
				if cur.IsDir {
					if blockedAncestors[e.Key] {
						retained = append(retained, e.VirtPath)
						continue
					}
					typeConflictDirs = append(typeConflictDirs, e)
				}
				filesToRestore = append(filesToRestore, e)
			}
		} else {
			if !cur.Existed {
				continue
			}
			if cur.IsDir {
				newDirsToRemove = append(newDirsToRemove, e)
			} else {
				newFilesToRemove = append(newFilesToRemove, e)
			}
		}
	}

	archiveCurrent := func(e *fullBackupEntry) error {
		if err := archiveRollbackReplacement(replacedDir, curSnaps[e.Key].SHA, func() (*os.File, error) {
			return os.Open(e.HostPath)
		}); err != nil {
			return fmt.Errorf("保留当前文件 %q 失败，未继续恢复：%w", e.VirtPath, err)
		}
		return nil
	}
	for _, e := range newFilesToRemove {
		if err := archiveCurrent(e); err != nil {
			return err
		}
	}
	for _, e := range dirsToCreate {
		if cur := curSnaps[e.Key]; cur.Existed && !cur.IsDir {
			if err := archiveCurrent(e); err != nil {
				return err
			}
		}
	}
	// Type-conflict folders need their known new descendants removed first.
	// Unknown children are never deleted; the subsequent non-recursive remove reports that conflict.
	isTypeConflictChild := func(e *fullBackupEntry) bool {
		for _, dir := range typeConflictDirs {
			if containsRollbackPath(dir.HostPath, e.HostPath) {
				return true
			}
		}
		return false
	}
	removeNode := func(e *fullBackupEntry) error {
		if err := checkFullRollbackTarget(e, curSnaps[e.Key]); err != nil {
			return err
		}
		if runtime.GOOS == "windows" && !curSnaps[e.Key].IsDir && curSnaps[e.Key].Mode.Perm()&0200 == 0 {
			mode := curSnaps[e.Key].Mode.Perm()
			if err := os.Chmod(e.HostPath, 0600); err != nil {
				return err
			}
			if err := os.Remove(e.HostPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return errors.Join(err, os.Chmod(e.HostPath, mode))
			}
			return nil
		}
		if err := os.Remove(e.HostPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	slices.SortFunc(newDirsToRemove, func(a, b *fullBackupEntry) int { return len(b.HostPath) - len(a.HostPath) })
	for _, items := range [][]*fullBackupEntry{newFilesToRemove, newDirsToRemove} {
		for _, e := range items {
			if isTypeConflictChild(e) {
				if err := removeNode(e); err != nil {
					return fmt.Errorf("清理类型转换的子项 %q 失败：%w", e.VirtPath, err)
				}
			}
		}
	}

	// 2. 先自顶向下恢复原本存在的目录层级
	slices.SortFunc(dirsToCreate, func(a, b *fullBackupEntry) int {
		return len(a.HostPath) - len(b.HostPath)
	})
	for _, e := range dirsToCreate {
		cur := curSnaps[e.Key]
		if cur.Existed && !cur.IsDir {
			if err := removeNode(e); err != nil {
				return fmt.Errorf("移除同名冲突文件 %s 失败：%w", e.VirtPath, err)
			}
			cur = fullFileSnap{}
		}
		if err := checkFullRollbackTarget(e, cur); err != nil {
			return err
		}
		perm := e.Baseline.Mode.Perm()
		if perm == 0 {
			perm = 0755
		}
		if err := os.MkdirAll(e.HostPath, perm); err != nil {
			return fmt.Errorf("恢复目录 %s 失败：%w", e.VirtPath, err)
		}
	}

	// 3. 原子写回所有原本存在的普通文件（同目录临时文件落盘 + SHA-256 复核 + 原子替换）
	for _, e := range filesToRestore {
		if err := writeFullBackupOriginalHostFile(e, originalsDir, func() error {
			cur := curSnaps[e.Key]
			if err := checkFullRollbackTarget(e, cur); err != nil {
				return err
			}
			if cur.Existed && cur.IsDir {
				return os.Remove(e.HostPath)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("恢复原文件 %s 失败：%w", e.VirtPath, err)
		}
	}

	// 4. 移除会话期间新建的普通文件
	for _, e := range newFilesToRemove {
		if isTypeConflictChild(e) {
			continue
		}
		if err := removeNode(e); err != nil {
			return fmt.Errorf("清理会话新建文件 %s 失败：%w", e.VirtPath, err)
		}
	}

	// 5. 新建目录只允许非递归清理；留有未知文件的目录不碰。
	for _, e := range newDirsToRemove {
		if isTypeConflictChild(e) || blockedAncestors[e.Key] {
			continue
		}
		if err := checkFullRollbackTarget(e, curSnaps[e.Key]); err != nil {
			return err
		}
		if err := os.Remove(e.HostPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			children, readErr := os.ReadDir(e.HostPath)
			if readErr != nil || len(children) == 0 {
				return fmt.Errorf("清理会话新建目录 %s 失败：%w", e.VirtPath, err)
			}
		}
	}

	// 6. 自底向上恢复原目录时间戳
	for i := len(dirsToCreate) - 1; i >= 0; i-- {
		e := dirsToCreate[i]
		if !e.Baseline.Modified.IsZero() {
			_ = os.Chtimes(e.HostPath, e.Baseline.Modified, e.Baseline.Modified)
		}
	}

	if len(retained) != 0 {
		slices.Sort(retained)
		more := ""
		if len(retained) > 8 {
			more = fmt.Sprintf(" 等共 %d 项", len(retained))
			retained = retained[:8]
		}
		return fmt.Errorf("部分恢复：未留底的移动内容或其上级路径已保留，未标记为全部恢复：%s%s", strings.Join(retained, "、"), more)
	}
	if err := writeRollbackJSON(filepath.Join(sessionDir, "restored.json"), time.Now().UTC()); err != nil {
		return err
	}
	_ = updateRollbackSessionMeta(sessionDir, func(info *rollbackSessionInfo) {
		now := time.Now().UTC()
		if info.ClosedAt == nil {
			info.ClosedAt = &now
		}
		info.Status = SessionStatusRolledBack
	})
	return nil
}

func writeFullBackupOriginalHostFile(e *fullBackupEntry, originalsDir string, beforePublish func() error) error {
	parentDir := filepath.Dir(e.HostPath)
	if err := os.MkdirAll(parentDir, 0755); err != nil {
		return err
	}
	src, err := os.Open(filepath.Join(originalsDir, e.Baseline.SHA))
	if err != nil {
		return err
	}
	defer src.Close()

	tf, err := os.CreateTemp(parentDir, ".assist-restore-*")
	if err != nil {
		return err
	}
	tmpName := tf.Name()
	defer os.Remove(tmpName)

	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(tf, h), src)
	if copyErr == nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), e.Baseline.SHA) {
		copyErr = errors.New("备份原件内容哈希不一致")
	}
	var syncErr error
	if copyErr == nil {
		syncErr = tf.Sync()
	}
	closeErr := tf.Close()
	if err := errors.Join(copyErr, syncErr, closeErr); err != nil {
		return err
	}

	if !e.Baseline.Modified.IsZero() {
		_ = os.Chtimes(tmpName, e.Baseline.Modified, e.Baseline.Modified)
	}
	perm := e.Baseline.Mode.Perm()
	if perm == 0 {
		perm = 0644
	}
	_ = os.Chmod(tmpName, perm)

	if err := beforePublish(); err != nil {
		return err
	}
	var restoreMode func() error
	if runtime.GOOS == "windows" {
		if previous, err := os.Lstat(e.HostPath); err == nil && previous.Mode().Perm()&0200 == 0 {
			if err := os.Chmod(e.HostPath, 0600); err != nil {
				return err
			}
			restoreMode = func() error { return os.Chmod(e.HostPath, previous.Mode().Perm()) }
		}
	}
	if err := publishRollbackFile(tmpName, e.HostPath); err != nil {
		if restoreMode != nil {
			return errors.Join(err, restoreMode())
		}
		return err
	}
	if !e.Baseline.Modified.IsZero() {
		_ = os.Chtimes(e.HostPath, e.Baseline.Modified, e.Baseline.Modified)
	}
	return nil
}
