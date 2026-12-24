package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const (
	DefaultReadChunk  = 256 * 1024 // 默认单次读取块 256 KiB
	MaxReadChunk      = 2 << 20    // 单次 RPC 最大读取块 2 MiB
	MaxSingleWrite    = 4 << 20    // 单次 RPC 分片最大写入 4 MiB
	MaxStreamEditSize = 64 << 20   // 流式 Edit/EditEx 支持最大 64 MiB 文本文件（峰值内存仅百 KiB 级）
	maxEditTargetLen  = 1 << 20    // Edit 单次匹配目标串上限 1 MiB
)

var tempWriteSeq atomic.Uint64

type pathLockEntry struct {
	mu   sync.Mutex
	refs int
}

// FSBox 提供受 B 端所选权限范围严格约束的文件系统全套增删改查操作。
// - 当 fullAccess=true（「全部可查」）：Linux 映射 "/"；Windows 构建跨盘符虚拟根，同时允许远程命令执行。
// - 当 fullAccess=false（「限制在一个文件夹中」）：全程强制通过内核级 *os.Root 访问，硬性禁止远程命令执行，杜绝软链、Junction 与 TOCTOU 逃逸。
// 并发协调锁序：treeMu（单文件 RLock / 目录结构变更 Lock） -> pathLocks[normKey]（仅在 treeMu.RLock 下获取单文件互斥）。
type FSBox struct {
	fullAccess      bool
	rootPath        string
	lockedRoot      *os.Root
	rollbackWorkDir string
	rollback        *rollbackSession
	fullBackup      *fullBackupSession

	abortCh   chan struct{}
	abortOnce sync.Once

	treeMu    sync.RWMutex
	pathMu    sync.Mutex
	pathLocks map[string]*pathLockEntry
}

type FileItem struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Kind       string `json:"kind"` // "dir", "file", "drive", "symlink", "special"
	Size       int64  `json:"size"`
	FreeBytes  int64  `json:"free_bytes,omitempty"`
	TotalBytes int64  `json:"total_bytes,omitempty"`
	ModTime    string `json:"mod_time,omitempty"`
	Mode       string `json:"mode,omitempty"`
}

type ListReply struct {
	CurrentPath string     `json:"path"`
	ScopeDesc   string     `json:"scope"`
	Total       int        `json:"total"`
	Offset      int        `json:"offset"`
	HasMore     bool       `json:"has_more"`
	Items       []FileItem `json:"items"`
}

type ReadReply struct {
	Path     string  `json:"path"`
	Offset   int64   `json:"offset"`
	NextOff  int64   `json:"next_offset"`
	Size     int64   `json:"size"`
	Done     bool    `json:"done"`
	IsBinary bool    `json:"is_binary"`
	Text     *string `json:"text,omitempty"`
	Data     []byte  `json:"data,omitempty"`
}

type EditRequest struct {
	Path           string `json:"path"`
	Target         string `json:"target"`
	Replacement    string `json:"replacement"`
	ReplaceAll     bool   `json:"replace_all"`
	ExpectUnique   bool   `json:"expect_unique,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
}

type EditReply struct {
	Replaced     int    `json:"replaced"`
	TotalMatches int    `json:"total_matches"`
	SHA256       string `json:"sha256,omitempty"`
}

func OpenFSBox(fullAccess bool, folder string) (*FSBox, error) {
	if fullAccess {
		return &FSBox{
			fullAccess: true,
			rootPath:   "/",
			abortCh:    make(chan struct{}),
			pathLocks:  make(map[string]*pathLockEntry),
		}, nil
	}
	cleaned := CleanUserPath(folder)
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, fmt.Errorf("无效的文件夹路径：%w", err)
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("指定的共享文件夹不存在或不可访问：%s", abs)
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("无法锁定共享文件夹：%w", err)
	}
	return &FSBox{
		fullAccess: false,
		rootPath:   abs,
		lockedRoot: r,
		abortCh:    make(chan struct{}),
		pathLocks:  make(map[string]*pathLockEntry),
	}, nil
}

func (b *FSBox) abortDone() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.abortCh
}

// Abort 广播会话关闭中断信号，立即打断正在进行的回滚原件拷贝与大文件哈希。
func (b *FSBox) Abort() {
	if b != nil && b.abortCh != nil {
		b.abortOnce.Do(func() {
			close(b.abortCh)
		})
	}
}

func (b *FSBox) IsFullAccess() bool {
	return b != nil && b.fullAccess
}

func (b *FSBox) ExecAllowed() bool {
	return b != nil && b.fullAccess && b.rollback == nil
}

func (b *FSBox) BackupMode() string {
	if b == nil {
		return BackupModeNone
	}
	if b.rollback != nil {
		return BackupModeFolderFull
	}
	if b.fullBackup != nil {
		return b.fullBackup.Mode()
	}
	return BackupModeNone
}

func (b *FSBox) BackupSessionID() string {
	if b == nil {
		return ""
	}
	if b.rollback != nil {
		return b.rollback.ID()
	}
	if b.fullBackup != nil {
		return b.fullBackup.ID()
	}
	return ""
}

func (b *FSBox) ScopeSummary() string {
	if b.rollback != nil {
		if b.fullAccess {
			return "全部可查（完整回滚模式，远程命令已禁用）"
		}
		return "指定目录 · 全量备份（完整事务回滚，远程命令已禁用）：" + b.rootPath
	}
	if b.fullBackup != nil {
		switch b.fullBackup.Mode() {
		case BackupModeDeepTx:
			if runtime.GOOS == "windows" {
				return "全量开放 · 深度备份（全部磁盘驱动器 + 允许远程命令 + AI 事务写前强保护回滚）"
			}
			return "全量开放 · 深度备份（整机根目录 / + 允许远程命令 + AI 事务写前强保护回滚）"
		case BackupModeMicro:
			if runtime.GOOS == "windows" {
				return "全量开放 · 微量备份（全部磁盘驱动器 + 允许远程命令 + <=2MiB 关键小文件留底）"
			}
			return "全量开放 · 微量备份（整机根目录 / + 允许远程命令 + <=2MiB 关键小文件留底）"
		}
	}
	if b.fullAccess {
		if runtime.GOOS == "windows" {
			return "全部可查（本机全部磁盘驱动器 + 允许远程命令）"
		}
		return "全部可查（整机根目录 / + 允许远程命令）"
	}
	return "仅限指定文件夹读写（已禁用远程命令）：" + b.rootPath
}

func (b *FSBox) DefaultWorkDir() string {
	if !b.fullAccess {
		return b.rootPath
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if runtime.GOOS != "windows" || (len(home) >= 2 && home[1] == ':') {
			return home
		}
	}
	if runtime.GOOS == "windows" {
		return `C:\`
	}
	return "/"
}

func (b *FSBox) Close() error {
	if b == nil {
		return nil
	}
	if b.fullBackup != nil {
		b.fullBackup.FinalizeSession()
	}
	if b.rollback != nil {
		b.rollback.FinalizeSession(SessionStatusClosed)
	}
	b.Abort()
	b.treeMu.Lock()
	r := b.lockedRoot
	b.lockedRoot = nil
	b.treeMu.Unlock()
	if r != nil {
		return r.Close()
	}
	return nil
}

// normLockKey 将虚拟路径规整为标准锁键；Windows 下统一折叠为小写并剥离尾随空格与点以保证变体命中同一把锁。
func (b *FSBox) normLockKey(rawPath string) (string, error) {
	vp, err := normalizeVirtPath(rawPath)
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		vp = strings.ToLower(vp)
		if vp != "." {
			parts := strings.Split(vp, "/")
			for i, p := range parts {
				if trimmed := strings.TrimRight(p, ". "); trimmed != "" {
					parts[i] = trimmed
				}
			}
			vp = strings.Join(parts, "/")
		}
	}
	return vp, nil
}

// lockPath 获取指定归一化键的引用计数互斥锁；调用者必须已持有 b.treeMu.RLock()。
func (b *FSBox) lockPath(key string) func() {
	if b == nil {
		return func() {}
	}
	b.pathMu.Lock()
	if b.pathLocks == nil {
		b.pathLocks = make(map[string]*pathLockEntry)
	}
	entry := b.pathLocks[key]
	if entry == nil {
		entry = &pathLockEntry{}
		b.pathLocks[key] = entry
	}
	entry.refs++
	b.pathMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		b.pathMu.Lock()
		entry.refs--
		if entry.refs <= 0 {
			delete(b.pathLocks, key)
		}
		b.pathMu.Unlock()
	}
}

// acquireFileLock 按固定锁序获取 treeMu.RLock() 与目标路径单文件互斥锁。
func (b *FSBox) acquireFileLock(rawPath string) (func(), error) {
	if b == nil {
		return nil, errors.New("文件沙箱未初始化")
	}
	key, err := b.normLockKey(rawPath)
	if err != nil {
		return nil, err
	}
	b.treeMu.RLock()
	unlockPath := b.lockPath(key)
	return func() {
		unlockPath()
		b.treeMu.RUnlock()
	}, nil
}

func (b *FSBox) commitLockKey(jobRoot *os.Root, destVirtPath, relFinal string) string {
	relSlash := strings.TrimLeft(filepath.ToSlash(relFinal), "/")
	if b != nil && !b.fullAccess {
		if b.lockedRoot != nil && jobRoot == b.lockedRoot && relSlash != "" && relSlash != "." {
			if key, err := b.normLockKey(relSlash); err == nil {
				return key
			}
		}
		if trimmed := strings.TrimSpace(destVirtPath); trimmed != "" {
			if absDest, err := filepath.Abs(trimmed); err == nil {
				if rel, rErr := filepath.Rel(b.rootPath, absDest); rErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					if key, kErr := b.normLockKey(rel); kErr == nil && key != "." {
						return key
					}
				}
			}
		}
	}
	if trimmed := strings.TrimSpace(destVirtPath); trimmed != "" {
		if key, err := b.normLockKey(trimmed); err == nil && key != "." {
			if relSlash != "" && relSlash != "." {
				normRel := relSlash
				if runtime.GOOS == "windows" {
					normRel = strings.ToLower(normRel)
				}
				if b != nil && b.fullAccess && runtime.GOOS == "windows" {
					if drive, _, hasSlash := strings.Cut(key, "/"); len(drive) == 2 && drive[1] == ':' {
						if !hasSlash || !strings.HasSuffix(key, normRel) {
							return drive + "/" + normRel
						}
					} else if len(key) == 2 && key[1] == ':' {
						return key + "/" + normRel
					}
				}
			}
			return key
		}
	}
	if key, err := b.normLockKey(relSlash); err == nil {
		return key
	}
	if runtime.GOOS == "windows" {
		return strings.ToLower(relSlash)
	}
	return relSlash
}

func (b *FSBox) commitReceivedPart(ctx context.Context, sessionDone <-chan struct{}, jobRoot *os.Root, destVirtPath, relPart, relFinal string, mode os.FileMode, targetSHA, newSHA string, preserveExistingBak bool) (backupRel string, finalInfo os.FileInfo, err error) {
	if jobRoot == nil {
		return "", nil, errors.New("目标根句柄为空")
	}
	if b != nil {
		key := b.commitLockKey(jobRoot, destVirtPath, relFinal)
		b.treeMu.RLock()
		unlockPath := b.lockPath(key)
		defer func() {
			unlockPath()
			b.treeMu.RUnlock()
		}()
	}

	if targetSHA != "" {
		if b != nil && b.fullBackup != nil {
			hostTarget := filepath.Join(jobRoot.Name(), relFinal)
			if err := b.fullBackup.BeforeSingleHostTarget(b.abortDone(), hostTarget, destVirtPath, true); err != nil {
				return "", nil, err
			}
			info, err := commitProjectFile(ctx, sessionDone, jobRoot, relPart, relFinal, mode, targetSHA, newSHA)
			if err == nil {
				b.fullBackup.AfterSingleHostTarget(b.abortDone(), hostTarget, destVirtPath, newSHA, true, true)
			}
			return "", info, err
		}
		info, err := commitProjectFile(ctx, sessionDone, jobRoot, relPart, relFinal, mode, targetSHA, newSHA)
		return "", info, err
	}
	if b != nil && b.fullBackup != nil {
		hostTarget := filepath.Join(jobRoot.Name(), relFinal)
		if st, sErr := jobRoot.Lstat(relFinal); sErr == nil && st.IsDir() {
			return "", nil, errors.New("提交目标已是目录")
		}
		if err := b.fullBackup.BeforeSingleHostTarget(b.abortDone(), hostTarget, destVirtPath, true); err != nil {
			return "", nil, err
		}
		if runtime.GOOS == "windows" {
			_ = jobRoot.Chmod(relFinal, 0600)
		}
		if err := jobRoot.Rename(relPart, relFinal); err != nil {
			return "", nil, fmt.Errorf("提交目标文件失败：%w", err)
		}
		if mode != 0 {
			_ = jobRoot.Chmod(relFinal, mode)
		}
		if saved, oErr := jobRoot.Open(relFinal); oErr == nil {
			finalInfo, _ = saved.Stat()
			_ = saved.Close()
		} else {
			finalInfo, _ = jobRoot.Stat(relFinal)
		}
		b.fullBackup.AfterSingleHostTarget(b.abortDone(), hostTarget, destVirtPath, newSHA, true, true)
		return "", finalInfo, nil
	}
	backupRel, err = replaceReceivedFileInRootOpt(jobRoot, relPart, relFinal, preserveExistingBak)
	if err != nil {
		return "", nil, err
	}
	if mode != 0 {
		_ = jobRoot.Chmod(relFinal, mode)
	}
	if saved, oErr := jobRoot.Open(relFinal); oErr == nil {
		finalInfo, _ = saved.Stat()
		_ = saved.Close()
	} else {
		finalInfo, _ = jobRoot.Stat(relFinal)
	}
	return backupRel, finalInfo, nil
}

// CleanUserPath 自动清理用户在终端粘贴或拖拽文件时附带的首尾引号与空白。
func CleanUserPath(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
		}
	}
	return s
}

// normalizeVirtPath 将调用方传入的路径规整为以 "." 或相对斜杠表示的逻辑路径（兼容多重前导/中间重复斜杠）。
func normalizeVirtPath(p string) (string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if strings.ContainsAny(s, "\x00\r\n") {
		return "", errors.New("路径包含非法控制字符")
	}
	s = strings.TrimLeft(s, "/")
	if s == "" || s == "." {
		return ".", nil
	}
	cleaned := path.Clean(s)
	cleaned = strings.TrimLeft(cleaned, "/")
	if cleaned == "" || cleaned == "." {
		return ".", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New("禁止越出授权根目录访问上级路径")
	}
	return cleaned, nil
}

func formatTargetAccessError(label, disp string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s不存在：%s", label, disp)
	}
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("无权限访问%s：%s", label, disp)
	}
	return fmt.Errorf("无法打开%s %s：%w", label, disp, err)
}

func (b *FSBox) detectHostPrefixInSandbox(rawPath string) (string, bool) {
	if b == nil || b.fullAccess || b.rootPath == "" {
		return "", false
	}
	cleanedRaw := strings.TrimSpace(strings.ReplaceAll(CleanUserPath(rawPath), "\\", "/"))
	rootSlash := strings.TrimSuffix(strings.ReplaceAll(b.rootPath, "\\", "/"), "/")
	if cleanedRaw == "" || rootSlash == "" || rootSlash == "." || rootSlash == "/" {
		return "", false
	}
	cmpRaw := cleanedRaw
	cmpRoot := rootSlash
	if runtime.GOOS == "windows" {
		cmpRaw = strings.ToLower(cmpRaw)
		cmpRoot = strings.ToLower(cmpRoot)
	}
	if cmpRaw == cmpRoot || cmpRaw == cmpRoot+"/" {
		return ".", true
	}
	if strings.HasPrefix(cmpRaw, cmpRoot+"/") {
		rel := strings.TrimLeft(cleanedRaw[len(rootSlash)+1:], "/")
		if rel == "" {
			rel = "."
		}
		return rel, true
	}
	return "", false
}

// resolveRoot 根据虚拟路径定位底层 *os.Root 与其内部相对路径。
// 返回值：root, shouldCloseRoot, relSlashPath, displayPath, hostDisplayPath, isWindowsVirtualDriveList, error
func (b *FSBox) resolveRoot(rawPath string) (*os.Root, bool, string, string, string, bool, error) {
	if b == nil {
		return nil, false, "", "", "", false, errors.New("文件沙箱未初始化")
	}
	if !b.fullAccess {
		if suggested, ok := b.detectHostPrefixInSandbox(rawPath); ok {
			return nil, false, "", "", "", false, fmt.Errorf("当前为单文件夹沙箱模式，path 禁止携带宿主机绝对路径前缀（请将 %q 改为沙箱相对路径 %q）", CleanUserPath(rawPath), suggested)
		}
	}
	vp, err := normalizeVirtPath(rawPath)
	if err != nil {
		return nil, false, "", "", "", false, err
	}
	if !b.fullAccess {
		if b.lockedRoot == nil {
			return nil, false, "", "", "", false, errors.New("文件沙箱已关闭")
		}
		if !fs.ValidPath(vp) {
			return nil, false, "", "", "", false, errors.New("无效的目录内相对路径")
		}
		hostDisp := b.rootPath
		if vp != "." {
			hostDisp = filepath.Join(b.rootPath, filepath.FromSlash(vp))
		}
		if b.isBlockedAssistWorkDir(hostDisp) {
			return nil, false, "", "", "", false, errAssistWorkDirProtected
		}
		return b.lockedRoot, false, vp, vp, hostDisp, false, nil
	}

	if runtime.GOOS == "windows" {
		if vp == "." {
			return nil, false, ".", "/", b.DefaultWorkDir(), true, nil
		}
		first, rest, hasRest := strings.Cut(vp, "/")
		driveLetter := strings.TrimSuffix(strings.ToUpper(first), ":")
		if len(driveLetter) != 1 || driveLetter[0] < 'A' || driveLetter[0] > 'Z' {
			return nil, false, "", "", "", false, fmt.Errorf("Windows 全盘模式下请以盘符开头（如 C:/Users 或 D:/），当前路径：%s", rawPath)
		}
		driveRoot := driveLetter + `:\`
		r, err := os.OpenRoot(driveRoot)
		if err != nil {
			return nil, false, "", "", "", false, fmt.Errorf("无法访问磁盘 %s：%w", driveRoot, err)
		}
		rel := "."
		disp := driveLetter + ":"
		hostDisp := driveRoot
		if hasRest && rest != "" && rest != "." {
			if !fs.ValidPath(rest) {
				_ = r.Close()
				return nil, false, "", "", "", false, errors.New("路径格式无效")
			}
			rel = rest
			disp = driveLetter + ":/" + rest
			hostDisp = filepath.Join(driveRoot, filepath.FromSlash(rest))
		}
		return r, true, rel, disp, hostDisp, false, nil
	}

	r, err := os.OpenRoot("/")
	if err != nil {
		return nil, false, "", "", "", false, fmt.Errorf("无法打开系统根目录：%w", err)
	}
	disp := "/"
	if vp != "." {
		if !fs.ValidPath(vp) {
			_ = r.Close()
			return nil, false, "", "", "", false, errors.New("路径格式无效")
		}
		disp = "/" + vp
	}
	return r, true, vp, disp, disp, false, nil
}

// ResolveExecWorkDir 仅供已授权执行命令的全盘模式解析并校验命令工作目录。
func (b *FSBox) ResolveExecWorkDir(rawPath string) (string, error) {
	if !b.ExecAllowed() {
		return "", errors.New("单文件夹受限模式禁止执行远程命令")
	}
	if strings.TrimSpace(rawPath) == "" {
		return b.DefaultWorkDir(), nil
	}
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	root, closeRoot, rel, _, hostDisp, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return "", err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot {
		return b.DefaultWorkDir(), nil
	}
	st, err := root.Stat(filepath.FromSlash(rel))
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("命令工作目录不存在：%s", hostDisp)
	}
	return hostDisp, nil
}

// OpenRegularRead 通过 *os.Root 内核级句柄安全打开普通文件供分块下载和哈希校验，拒绝目录、软链与设备文件。
func (b *FSBox) OpenRegularRead(rawPath string) (*os.File, os.FileInfo, string, error) {
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return nil, nil, "", err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return nil, nil, "", errors.New("目标是目录，无法作为普通文件读取")
	}
	native := filepath.FromSlash(rel)
	fi, err := root.Lstat(native)
	if err != nil {
		return nil, nil, "", formatTargetAccessError("目标文件", disp, err)
	}
	if fi.IsDir() || !fi.Mode().IsRegular() {
		return nil, nil, "", errors.New("目标不是普通文件（禁止直接读取目录、符号链接或特殊设备）")
	}
	f, err := root.Open(native)
	if err != nil {
		return nil, nil, "", err
	}
	openedInfo, sErr := f.Stat()
	if sErr != nil || !openedInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, "", errors.New("打开的目标不是普通文件")
	}
	return f, openedInfo, filepath.Base(native), nil
}

func (b *FSBox) prepareReceiveTarget(destRelPath, safeBaseName, targetSHA string) (*os.Root, bool, string, string, error) {
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	exact := targetSHA != ""
	destRel := strings.TrimSpace(destRelPath)
	if !exact && (destRel == "" || destRel == ".") {
		if b.fullAccess {
			// 全盘模式下若未指定远端路径，落入默认主目录
			destRel = filepath.ToSlash(filepath.Join(b.DefaultWorkDir(), safeBaseName))
		} else {
			destRel = safeBaseName
		}
	}
	root, closeRoot, rel, _, hostDisp, isWinRoot, err := b.resolveRoot(destRel)
	if err != nil {
		return nil, false, "", "", err
	}
	if isWinRoot {
		return nil, false, "", "", errors.New("Windows 全盘模式下请指定具体盘符路径保存文件")
	}

	if exact && rel == "." {
		if closeRoot {
			_ = root.Close()
		}
		return nil, false, "", "", ErrRemoteFileConflict
	}
	if rel == "." {
		rel = safeBaseName
		hostDisp = filepath.Join(hostDisp, safeBaseName)
	} else if !exact {
		if st, sErr := root.Stat(filepath.FromSlash(rel)); sErr == nil && st.IsDir() {
			rel = rel + "/" + safeBaseName
			hostDisp = filepath.Join(hostDisp, safeBaseName)
		}
	}

	if !fs.ValidPath(rel) {
		if closeRoot {
			_ = root.Close()
		}
		return nil, false, "", "", errors.New("接收目标相对路径无效")
	}
	if !b.fullAccess && b.isBlockedAssistWorkDir(hostDisp) {
		if closeRoot {
			_ = root.Close()
		}
		return nil, false, "", "", errAssistWorkDirProtected
	}
	target := rel
	if b.fullAccess {
		target = filepath.ToSlash(hostDisp)
	}
	if err = b.checkRollbackPathsForAction("transfer.init", []string{target}); err != nil {
		if closeRoot {
			_ = root.Close()
		}
		return nil, false, "", "", err
	}
	if b.rollback != nil {
		// 完整模式在提交时记录并创建父目录。开始接收时只准备存档目录中的暂存文件。
		err = checkProjectParents(root, filepath.FromSlash(rel), false)
		if errors.Is(err, os.ErrNotExist) && (!exact || targetSHA == transferTargetMissing) {
			err = nil
		}
	} else if exact {
		err = checkProjectParents(root, filepath.FromSlash(rel), targetSHA == transferTargetMissing)
	} else {
		if b.fullBackup != nil {
			b.fullBackup.RecordMissingAncestorsBeforeMkdir(hostDisp)
		}
		err = mkdirAllInRoot(root, path.Dir(rel))
	}
	if err != nil {
		if closeRoot {
			_ = root.Close()
		}
		if exact && (errors.Is(err, ErrRemoteFileConflict) || errors.Is(err, os.ErrNotExist)) {
			return nil, false, "", "", ErrRemoteFileConflict
		}
		return nil, false, "", "", fmt.Errorf("无法创建接收目录：%w", err)
	}
	nativeFinal := filepath.FromSlash(rel)
	if fi, lErr := root.Lstat(nativeFinal); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		if closeRoot {
			_ = root.Close()
		}
		if exact {
			return nil, false, "", "", ErrRemoteFileConflict
		}
		return nil, false, "", "", errors.New("目标路径为符号链接，拒绝直接覆盖")
	}
	return root, closeRoot, nativeFinal, hostDisp, nil
}

func (b *FSBox) List(rawPath string, offset, limit int) (ListReply, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return ListReply{}, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot {
		drives := listWindowsDrives()
		return ListReply{
			CurrentPath: "/",
			ScopeDesc:   b.ScopeSummary(),
			Total:       len(drives),
			Offset:      0,
			HasMore:     false,
			Items:       drives,
		}, nil
	}

	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return ListReply{}, formatTargetAccessError("目录", disp, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return ListReply{}, err
	}
	if !info.IsDir() {
		item := toFileItem(filepath.Base(rel), disp, info)
		return ListReply{
			CurrentPath: disp,
			ScopeDesc:   b.ScopeSummary(),
			Total:       1,
			Items:       []FileItem{item},
		}, nil
	}

	entries, err := f.ReadDir(-1)
	if err != nil {
		return ListReply{}, fmt.Errorf("读取目录内容失败：%w", err)
	}

	type sortableEntry struct {
		entry os.DirEntry
		name  string
		lower string
		isDir bool
		stat  os.FileInfo
	}

	sorted := make([]sortableEntry, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if !b.fullAccess && b.isBlockedAssistWorkDir(filepath.Join(b.rootPath, filepath.FromSlash(joinRel(rel, name)))) {
			continue
		}
		typ := e.Type()
		var isDir bool
		var cachedStat os.FileInfo
		switch {
		case typ&fs.ModeSymlink != 0:
			isDir = false
		case typ.IsDir():
			isDir = true
		case typ == ^fs.FileMode(0):
			if fi, sErr := root.Lstat(filepath.FromSlash(joinRel(rel, name))); sErr == nil {
				cachedStat = fi
				isDir = fi.Mode()&os.ModeSymlink == 0 && fi.IsDir()
			}
		default:
			isDir = false
		}
		sorted = append(sorted, sortableEntry{
			entry: e,
			name:  name,
			lower: strings.ToLower(name),
			isDir: isDir,
			stat:  cachedStat,
		})
	}

	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].isDir != sorted[j].isDir {
			return sorted[i].isDir
		}
		if sorted[i].lower != sorted[j].lower {
			return sorted[i].lower < sorted[j].lower
		}
		return sorted[i].name < sorted[j].name
	})

	total := len(sorted)
	if offset >= total {
		return ListReply{
			CurrentPath: disp,
			ScopeDesc:   b.ScopeSummary(),
			Total:       total,
			Offset:      offset,
			Items:       []FileItem{},
		}, nil
	}
	end := offset + limit
	hasMore := false
	if end < total {
		hasMore = true
	} else {
		end = total
	}

	prefix := strings.TrimSuffix(disp, "/")
	if prefix == "." {
		prefix = ""
	}
	page := sorted[offset:end]
	items := make([]FileItem, 0, len(page))
	for _, se := range page {
		childPath := se.name
		if prefix != "" {
			if prefix == "/" {
				childPath = "/" + se.name
			} else {
				childPath = prefix + "/" + se.name
			}
		}
		fi := se.stat
		if fi == nil {
			var statErr error
			fi, statErr = root.Lstat(filepath.FromSlash(joinRel(rel, se.name)))
			if statErr != nil {
				items = append(items, FileItem{Name: se.name, Path: childPath, Kind: "special"})
				continue
			}
		}
		items = append(items, toFileItem(se.name, childPath, fi))
	}

	return ListReply{
		CurrentPath: disp,
		ScopeDesc:   b.ScopeSummary(),
		Total:       total,
		Offset:      offset,
		HasMore:     hasMore,
		Items:       items,
	}, nil
}

func toFileItem(name, fullPath string, fi os.FileInfo) FileItem {
	kind := "special"
	var size int64
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		kind = "symlink"
	case fi.IsDir():
		kind = "dir"
	case fi.Mode().IsRegular():
		kind = "file"
		size = fi.Size()
	}
	return FileItem{
		Name:    name,
		Path:    fullPath,
		Kind:    kind,
		Size:    size,
		ModTime: fi.ModTime().Format("2006-01-02 15:04:05"),
		Mode:    fi.Mode().String(),
	}
}

func joinRel(base, name string) string {
	if base == "" || base == "." {
		return name
	}
	return base + "/" + name
}

// Read 分块读取文件，并在 utf8Safe=true 时自动回退块尾未闭合的 UTF-8 多字节字符。
func (b *FSBox) Read(rawPath string, offset int64, length int, utf8Safe bool) (ReadReply, error) {
	if offset < 0 {
		return ReadReply{}, errors.New("读取偏移量不能为负数")
	}
	if length <= 0 {
		length = DefaultReadChunk
	}
	if length > MaxReadChunk {
		length = MaxReadChunk
	}
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return ReadReply{}, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return ReadReply{}, errors.New("目标是目录，无法作为文件读取")
	}

	fi, err := root.Lstat(filepath.FromSlash(rel))
	if err != nil {
		return ReadReply{}, formatTargetAccessError("文件", disp, err)
	}
	if fi.IsDir() {
		return ReadReply{}, errors.New("目标是文件夹，请使用列目录指令")
	}
	if !fi.Mode().IsRegular() {
		return ReadReply{}, errors.New("不支持直接读取符号链接或特殊设备文件")
	}

	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return ReadReply{}, err
	}
	defer f.Close()

	openedFi, sErr := f.Stat()
	if sErr != nil || !openedFi.Mode().IsRegular() {
		return ReadReply{}, errors.New("不支持直接读取符号链接或特殊设备文件")
	}

	size := openedFi.Size()
	var buf []byte
	var eof bool

	if size == 0 {
		if offset > 0 {
			skipped, sErr := io.CopyN(io.Discard, f, offset)
			if sErr == io.EOF {
				empty := ""
				return ReadReply{Path: disp, Offset: offset, NextOff: skipped, Size: skipped, Done: true, Text: &empty}, nil
			}
			if sErr != nil {
				return ReadReply{}, sErr
			}
		}
		probe, rErr := io.ReadAll(io.LimitReader(f, int64(length)+1))
		if rErr != nil {
			return ReadReply{}, rErr
		}
		if len(probe) > length {
			buf = probe[:length]
			eof = false
			size = offset + int64(length) + 1
		} else {
			buf = probe
			eof = true
			size = offset + int64(len(probe))
		}
	} else {
		if offset >= size {
			empty := ""
			return ReadReply{Path: disp, Offset: offset, NextOff: size, Size: size, Done: true, Text: &empty}, nil
		}
		toRead := length
		if rem := size - offset; int64(toRead) > rem {
			toRead = int(rem)
		}
		buf = make([]byte, toRead)
		n, rErr := f.ReadAt(buf, offset)
		if rErr != nil && rErr != io.EOF {
			return ReadReply{}, rErr
		}
		buf = buf[:n]
		eof = (offset + int64(len(buf))) >= size
	}

	if len(buf) == 0 {
		empty := ""
		return ReadReply{
			Path:    disp,
			Offset:  offset,
			NextOff: offset,
			Size:    size,
			Done:    true,
			Text:    &empty,
		}, nil
	}

	if utf8Safe && !eof && !bytes.ContainsRune(buf, 0) && len(buf) > 4 {
		trim := trimIncompleteUTF8Tail(buf)
		if len(trim) > 0 && utf8.Valid(trim) {
			buf = trim
		}
	}

	nextOff := offset + int64(len(buf))
	done := eof && (nextOff >= size)

	if utf8.Valid(buf) && !bytes.ContainsRune(buf, 0) {
		txt := string(buf)
		return ReadReply{
			Path:     disp,
			Offset:   offset,
			NextOff:  nextOff,
			Size:     size,
			Done:     done,
			IsBinary: false,
			Text:     &txt,
		}, nil
	}
	return ReadReply{
		Path:     disp,
		Offset:   offset,
		NextOff:  nextOff,
		Size:     size,
		Done:     done,
		IsBinary: true,
		Data:     buf,
	}, nil
}

func trimIncompleteUTF8Tail(b []byte) []byte {
	if utf8.Valid(b) {
		return b
	}
	for cut := 1; cut <= 3 && cut < len(b); cut++ {
		if utf8.Valid(b[:len(b)-cut]) && !utf8.FullRune(b[len(b)-cut:]) {
			return b[:len(b)-cut]
		}
	}
	return b
}

func mkdirAllInRoot(root *os.Root, relSlash string) error {
	if relSlash == "" || relSlash == "." {
		return nil
	}
	return root.MkdirAll(filepath.FromSlash(relSlash), 0755)
}

// Write 支持 0 字节空文件创建、自动递归创建父目录、保留原文件可执行权限，并在两级路径协调锁下防止并发踩踏。
func (b *FSBox) Write(rawPath string, data []byte, offset int64, truncate bool) (int64, error) {
	if len(data) > MaxSingleWrite {
		return 0, errors.New("单次写入分片超出 4 MiB 上限")
	}
	if offset < 0 {
		return 0, errors.New("写入偏移量不能为负数")
	}
	unlock, err := b.acquireFileLock(rawPath)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return b.writeUnlocked(rawPath, data, offset, truncate)
}

// writeUnlocked 在调用方已持有 treeMu.RLock() + pathLock 的前提下执行无锁写入，供 Write 与 EditEx 共同复用防止自锁。
func (b *FSBox) writeUnlocked(rawPath string, data []byte, offset int64, truncate bool) (int64, error) {
	if len(data) > MaxSingleWrite {
		return 0, errors.New("单次写入分片超出 4 MiB 上限")
	}
	if offset < 0 {
		return 0, errors.New("写入偏移量不能为负数")
	}
	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return 0, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return 0, errors.New("不能直接覆盖根目录")
	}

	parent := path.Dir(rel)
	if err := mkdirAllInRoot(root, parent); err != nil {
		return 0, fmt.Errorf("创建父目录失败：%w", err)
	}

	native := filepath.FromSlash(rel)
	perm := os.FileMode(0644)
	existingSize := int64(-1)
	if oldInfo, statErr := root.Lstat(native); statErr == nil {
		if oldInfo.IsDir() {
			return 0, fmt.Errorf("目标 %s 是一个已存在的文件夹，无法作为文件写入", disp)
		}
		if !oldInfo.Mode().IsRegular() {
			return 0, errors.New("目标为符号链接或特殊文件，拒绝覆盖")
		}
		perm = oldInfo.Mode().Perm() & 0777
		existingSize = oldInfo.Size()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return 0, statErr
	}
	// 非零偏移只允许落在现有文件长度之内：既满足断点续写，又杜绝用超大 offset 制造稀疏巨洞。
	if offset > 0 {
		if existingSize < 0 {
			return 0, errors.New("目标文件不存在时不允许使用非零偏移写入")
		}
		if offset > existingSize {
			return 0, fmt.Errorf("写入偏移 %d 超出当前文件大小 %d，已拒绝", offset, existingSize)
		}
	}

	if offset == 0 && truncate {
		seq := tempWriteSeq.Add(1)
		tmpName := fmt.Sprintf(".assist-tmp-%d-%d", os.Getpid(), seq)
		if parent != "." {
			tmpName = parent + "/" + tmpName
		}
		nativeTmp := filepath.FromSlash(tmpName)
		tf, oErr := root.OpenFile(nativeTmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
		if oErr != nil {
			return 0, fmt.Errorf("无法创建临时写入文件：%w", oErr)
		}
		wErr := writeFullBytes(tf, data)
		sErr := tf.Sync()
		cErr := tf.Close()
		if wErr != nil || sErr != nil || cErr != nil {
			_ = root.Remove(nativeTmp)
			return 0, errors.New("文件落盘失败")
		}
		if rErr := root.Rename(nativeTmp, native); rErr != nil {
			_ = root.Remove(nativeTmp)
			return 0, fmt.Errorf("原子替换目标文件失败：%w", rErr)
		}
		return int64(len(data)), nil
	}

	flags := os.O_CREATE | os.O_WRONLY
	if truncate && offset == 0 {
		flags |= os.O_TRUNC
	}
	f, err := root.OpenFile(native, flags, perm)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if openedInfo, sErr := f.Stat(); sErr != nil || !openedInfo.Mode().IsRegular() {
		return 0, errors.New("目标不是普通文件，拒绝写入")
	}
	if len(data) > 0 {
		if _, err := f.WriteAt(data, offset); err != nil {
			return 0, err
		}
	}
	info, err := f.Stat()
	if err != nil {
		return offset + int64(len(data)), nil
	}
	return info.Size(), nil
}

// Edit 精确修改文本文件中的指定片段（保留薄兼容包装）。
func (b *FSBox) Edit(rawPath, target, replacement string, replaceAll bool) (int, error) {
	rep, err := b.EditEx(EditRequest{
		Path:        rawPath,
		Target:      target,
		Replacement: replacement,
		ReplaceAll:  replaceAll,
	})
	return rep.Replaced, err
}

// EditEx 在单文件协调锁保护下提供带 SHA-256 乐观锁校验与唯一匹配约束的原子文件编辑。
// <= 4 MiB 小文件走内存快速路径；4 MiB ~ 64 MiB 大文件自动切换为双遍滑动窗口流式落盘替换，消除内存峰值。
func (b *FSBox) EditEx(req EditRequest) (EditReply, error) {
	if req.Target == "" {
		return EditReply{}, errors.New("待替换的目标文本 target 不能为空")
	}
	if len(req.Target) > maxEditTargetLen {
		return EditReply{}, errors.New("待替换的 target 长度超过 1 MiB 上限")
	}
	unlock, err := b.acquireFileLock(req.Path)
	if err != nil {
		return EditReply{}, err
	}
	defer unlock()

	root, closeRoot, rel, _, _, isWinRoot, err := b.resolveRoot(req.Path)
	if err != nil {
		return EditReply{}, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return EditReply{}, errors.New("无效的文件路径")
	}
	native := filepath.FromSlash(rel)
	fi, err := root.Lstat(native)
	if err != nil || !fi.Mode().IsRegular() {
		return EditReply{}, errors.New("目标普通文件不存在")
	}
	if fi.Size() > MaxStreamEditSize {
		return EditReply{}, fmt.Errorf("文件超过 %d MiB 编辑上限", MaxStreamEditSize>>20)
	}

	// 大文件或替换后可能超过 4 MiB 的场景统一走流式滑动窗口原子替换
	if fi.Size() > MaxSingleWrite {
		return b.streamEditUnlocked(root, rel, native, fi, req)
	}

	raw, err := root.ReadFile(native)
	if err != nil {
		return EditReply{}, err
	}

	curSum := sha256.Sum256(raw)
	curHex := hex.EncodeToString(curSum[:])
	if wantHex := strings.TrimSpace(req.ExpectedSHA256); wantHex != "" && !strings.EqualFold(curHex, wantHex) {
		return EditReply{SHA256: curHex}, fmt.Errorf("文件内容已发生变化（期望 SHA-256=%s，当前=%s），已拒绝覆盖", wantHex, curHex)
	}

	content := string(raw)
	totalMatches := strings.Count(content, req.Target)
	if totalMatches == 0 {
		return EditReply{TotalMatches: 0, SHA256: curHex}, errors.New("未在文件中找到匹配的 target 文本")
	}
	if !req.ReplaceAll && req.ExpectUnique && totalMatches > 1 {
		return EditReply{
			Replaced:     0,
			TotalMatches: totalMatches,
			SHA256:       curHex,
		}, fmt.Errorf("target 在文件中匹配到 %d 处（expect_unique 要求唯一匹配），请补充上下文或指定 replace_all", totalMatches)
	}

	// 若替换导致小文件膨胀超过 4 MiB，自动无缝转交流式落盘引擎处理
	growthDiff := len(req.Replacement) - len(req.Target)
	expectedReplaced := 1
	if req.ReplaceAll {
		expectedReplaced = totalMatches
	}
	if growthDiff > 0 && len(raw)+expectedReplaced*growthDiff > MaxSingleWrite {
		return b.streamEditUnlocked(root, rel, native, fi, req)
	}

	var updated string
	replaced := totalMatches
	if req.ReplaceAll {
		updated = strings.ReplaceAll(content, req.Target, req.Replacement)
	} else {
		updated = strings.Replace(content, req.Target, req.Replacement, 1)
		replaced = 1
	}

	updatedBytes := []byte(updated)
	if _, err := b.writeUnlocked(req.Path, updatedBytes, 0, true); err != nil {
		return EditReply{}, err
	}
	newSum := sha256.Sum256(updatedBytes)
	return EditReply{
		Replaced:     replaced,
		TotalMatches: totalMatches,
		SHA256:       hex.EncodeToString(newSum[:]),
	}, nil
}

// streamEditUnlocked 使用固定大小滑动窗口执行两遍流式扫描与临时文件原子替换（调用方已持单文件锁）。
func (b *FSBox) streamEditUnlocked(root *os.Root, relSlash, native string, fi os.FileInfo, req EditRequest) (EditReply, error) {
	f, err := root.Open(native)
	if err != nil {
		return EditReply{}, err
	}
	defer f.Close()
	if openedInfo, sErr := f.Stat(); sErr != nil || !openedInfo.Mode().IsRegular() {
		return EditReply{}, errors.New("目标普通文件不存在")
	}

	targetBytes := []byte(req.Target)
	replBytes := []byte(req.Replacement)
	tLen := len(targetBytes)
	chunkSize := max(64*1024, tLen*2)
	readBuf := make([]byte, chunkSize)
	workBuf := make([]byte, 0, chunkSize+tLen)

	// 第一遍：流式计算当前 SHA-256 并精确统计贪心非重叠匹配总数
	origHash := sha256.New()
	totalMatches := 0
	for {
		n, rErr := f.Read(readBuf)
		if n > 0 {
			_, _ = origHash.Write(readBuf[:n])
			workBuf = append(workBuf, readBuf[:n]...)
			pos := 0
			for {
				idx := bytes.Index(workBuf[pos:], targetBytes)
				if idx < 0 {
					break
				}
				totalMatches++
				pos += idx + tLen
			}
			rem := len(workBuf) - pos
			keep := min(rem, tLen-1)
			if keep > 0 {
				copy(workBuf[:keep], workBuf[len(workBuf)-keep:])
			}
			workBuf = workBuf[:keep]
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return EditReply{}, rErr
		}
	}

	curHex := hex.EncodeToString(origHash.Sum(nil))
	if wantHex := strings.TrimSpace(req.ExpectedSHA256); wantHex != "" && !strings.EqualFold(curHex, wantHex) {
		return EditReply{SHA256: curHex}, fmt.Errorf("文件内容已发生变化（期望 SHA-256=%s，当前=%s），已拒绝覆盖", wantHex, curHex)
	}
	if totalMatches == 0 {
		return EditReply{TotalMatches: 0, SHA256: curHex}, errors.New("未在文件中找到匹配的 target 文本")
	}
	if !req.ReplaceAll && req.ExpectUnique && totalMatches > 1 {
		return EditReply{
			Replaced:     0,
			TotalMatches: totalMatches,
			SHA256:       curHex,
		}, fmt.Errorf("target 在文件中匹配到 %d 处（expect_unique 要求唯一匹配），请补充上下文或指定 replace_all", totalMatches)
	}

	// 第二遍：复位的源文件流式替换写出至同目录唯一临时文件，Sync 后原子 Rename
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return EditReply{}, err
	}
	parent := path.Dir(relSlash)
	perm := fi.Mode().Perm() & 0777
	if perm == 0 {
		perm = 0644
	}
	seq := tempWriteSeq.Add(1)
	tmpSlash := fmt.Sprintf(".assist-edit-tmp-%d-%d", os.Getpid(), seq)
	if parent != "." {
		tmpSlash = parent + "/" + tmpSlash
	}
	nativeTmp := filepath.FromSlash(tmpSlash)

	tf, err := root.OpenFile(nativeTmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return EditReply{}, fmt.Errorf("无法创建流式编辑临时文件：%w", err)
	}

	newHash := sha256.New()
	outWriter := io.MultiWriter(tf, newHash)
	workBuf = workBuf[:0]
	replaced := 0
	var writeErr error

	writeAll := func(p []byte) bool {
		if len(p) == 0 || writeErr != nil {
			return writeErr == nil
		}
		if _, wErr := outWriter.Write(p); wErr != nil {
			writeErr = wErr
			return false
		}
		return true
	}

	for writeErr == nil {
		n, rErr := f.Read(readBuf)
		if n > 0 {
			if !req.ReplaceAll && replaced >= 1 {
				if len(workBuf) > 0 {
					writeAll(workBuf)
					workBuf = workBuf[:0]
				}
				writeAll(readBuf[:n])
			} else {
				workBuf = append(workBuf, readBuf[:n]...)
				pos := 0
				for req.ReplaceAll || replaced < 1 {
					idx := bytes.Index(workBuf[pos:], targetBytes)
					if idx < 0 {
						break
					}
					if !writeAll(workBuf[pos : pos+idx]) {
						break
					}
					if !writeAll(replBytes) {
						break
					}
					replaced++
					pos += idx + tLen
				}
				if writeErr == nil {
					if !req.ReplaceAll && replaced >= 1 {
						writeAll(workBuf[pos:])
						workBuf = workBuf[:0]
					} else {
						rem := len(workBuf) - pos
						keep := min(rem, tLen-1)
						flushEnd := len(workBuf) - keep
						if flushEnd > pos {
							writeAll(workBuf[pos:flushEnd])
						}
						if keep > 0 {
							copy(workBuf[:keep], workBuf[flushEnd:])
						}
						workBuf = workBuf[:keep]
					}
				}
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			writeErr = rErr
			break
		}
	}
	if writeErr == nil && len(workBuf) > 0 {
		writeAll(workBuf)
	}

	syncErr := tf.Sync()
	closeErr := tf.Close()
	// Windows 下 Rename 覆盖目标前需先关闭正在读取目标文件的句柄 f
	_ = f.Close()

	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = root.Remove(nativeTmp)
		if writeErr != nil {
			return EditReply{}, writeErr
		}
		return EditReply{}, errors.New("流式编辑文件落盘失败")
	}
	if rErr := root.Rename(nativeTmp, native); rErr != nil {
		_ = root.Remove(nativeTmp)
		return EditReply{}, fmt.Errorf("流式编辑原子替换失败：%w", rErr)
	}

	return EditReply{
		Replaced:     replaced,
		TotalMatches: totalMatches,
		SHA256:       hex.EncodeToString(newHash.Sum(nil)),
	}, nil
}

func (b *FSBox) Mkdir(rawPath string) error {
	if b == nil {
		return errors.New("文件沙箱未初始化")
	}
	b.treeMu.Lock()
	defer b.treeMu.Unlock()

	root, closeRoot, rel, _, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return nil
	}
	return mkdirAllInRoot(root, rel)
}

func (b *FSBox) Move(srcPath, dstPath string) error {
	if b == nil {
		return errors.New("文件沙箱未初始化")
	}
	b.treeMu.Lock()
	defer b.treeMu.Unlock()

	if !b.fullAccess {
		_, _, relSrc, _, _, _, err := b.resolveRoot(srcPath)
		if err != nil {
			return err
		}
		_, _, relDst, _, _, _, err := b.resolveRoot(dstPath)
		if err != nil {
			return err
		}
		if relSrc == "." || relDst == "." {
			return errors.New("禁止移动共享根目录本身")
		}
		if b.isAncestorOfAssistWorkDir(filepath.Join(b.rootPath, filepath.FromSlash(relSrc))) ||
			b.isAncestorOfAssistWorkDir(filepath.Join(b.rootPath, filepath.FromSlash(relDst))) {
			return errAssistWorkDirProtected
		}
		if err := mkdirAllInRoot(b.lockedRoot, path.Dir(relDst)); err != nil {
			return err
		}
		return b.lockedRoot.Rename(filepath.FromSlash(relSrc), filepath.FromSlash(relDst))
	}

	srcRoot, closeSrc, relSrc, dispSrc, hostSrc, isWinSrc, err := b.resolveRoot(srcPath)
	if err != nil {
		return err
	}
	if closeSrc {
		defer srcRoot.Close()
	}
	dstRoot, closeDst, relDst, dispDst, hostDst, isWinDst, err := b.resolveRoot(dstPath)
	if err != nil {
		return err
	}
	if closeDst {
		defer dstRoot.Close()
	}
	if isWinSrc || isWinDst || relSrc == "." || relDst == "." {
		return errors.New("禁止直接移动根目录或磁盘驱动器")
	}

	if runtime.GOOS == "windows" {
		srcDrive, _, _ := strings.Cut(dispSrc, ":")
		dstDrive, _, _ := strings.Cut(dispDst, ":")
		if !strings.EqualFold(srcDrive, dstDrive) {
			return errors.New("不支持跨磁盘驱动器直接重命名移动，请使用复制/上传后删除")
		}
		if err := mkdirAllInRoot(srcRoot, path.Dir(relDst)); err != nil {
			return err
		}
		return srcRoot.Rename(filepath.FromSlash(relSrc), filepath.FromSlash(relDst))
	}

	_ = hostSrc
	_ = hostDst
	if err := mkdirAllInRoot(srcRoot, path.Dir(relDst)); err != nil {
		return err
	}
	return srcRoot.Rename(filepath.FromSlash(relSrc), filepath.FromSlash(relDst))
}

func (b *FSBox) Delete(rawPath string, recursive bool) error {
	if b == nil {
		return errors.New("文件沙箱未初始化")
	}
	if recursive {
		b.treeMu.Lock()
		defer b.treeMu.Unlock()
		return b.deleteInTreeLock(rawPath, true)
	}

	// 非递归删除：优先按单文件操作获取 treeMu.RLock() + pathLock；若探测发现目标是目录，先释放单文件锁再切换为独占 treeMu.Lock()。
	unlock, err := b.acquireFileLock(rawPath)
	if err != nil {
		return err
	}
	isDir, delErr := func() (bool, error) {
		root, closeRoot, rel, _, _, isWinRoot, rErr := b.resolveRoot(rawPath)
		if rErr != nil {
			return false, rErr
		}
		if closeRoot {
			defer root.Close()
		}
		if isWinRoot || rel == "." {
			return false, errors.New("禁止删除授权根目录或磁盘驱动器根目录本身")
		}
		native := filepath.FromSlash(rel)
		info, sErr := root.Lstat(native)
		if sErr != nil {
			return false, sErr
		}
		if info.IsDir() {
			return true, nil
		}
		return false, root.Remove(native)
	}()
	unlock()
	if !isDir {
		return delErr
	}

	b.treeMu.Lock()
	defer b.treeMu.Unlock()
	return b.deleteInTreeLock(rawPath, false)
}

func (b *FSBox) deleteProjectFile(ctx context.Context, sessionDone <-chan struct{}, req ProjectDeleteReq) error {
	if !validTransferSHA(req.ExpectedSHA256) {
		return errors.New("远端基线 SHA-256 无效")
	}
	unlock, err := b.acquireFileLock(req.Path)
	if err != nil {
		return err
	}
	defer unlock()
	root, closeRoot, rel, _, _, isWinRoot, err := b.resolveRoot(req.Path)
	if err != nil {
		return err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return ErrRemoteFileConflict
	}
	native := filepath.FromSlash(rel)
	if _, _, err = checkProjectTarget(ctx, sessionDone, root, native, req.ExpectedSHA256, ""); err == nil {
		err = root.Remove(native)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (b *FSBox) deleteInTreeLock(rawPath string, recursive bool) error {
	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(rawPath)
	if err != nil {
		return err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return errors.New("禁止删除授权根目录或磁盘驱动器根目录本身")
	}
	if !b.fullAccess && b.isAncestorOfAssistWorkDir(filepath.Join(b.rootPath, filepath.FromSlash(rel))) {
		return errAssistWorkDirProtected
	}
	native := filepath.FromSlash(rel)
	info, err := root.Lstat(native)
	if err != nil {
		return formatTargetAccessError("路径", disp, err)
	}
	if info.IsDir() && recursive {
		return root.RemoveAll(native)
	}
	return root.Remove(native)
}
