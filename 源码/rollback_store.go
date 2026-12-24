package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	SessionSourceRemoteB = "remote_b"
	SessionSourceLocalAI = "local_ai"

	SessionStatusActive     = "active"
	SessionStatusClosed     = "closed"
	SessionStatusAborted    = "aborted"
	SessionStatusRolledBack = "rolled_back"
)

type rollbackSessionInfo struct {
	ID             string     `json:"id"`
	BackupMode     string     `json:"backup_mode,omitempty"`
	Source         string     `json:"source,omitempty"`
	Scope          string     `json:"scope"`
	Created        time.Time  `json:"created"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	Status         string     `json:"status,omitempty"`
	RootID         string     `json:"root_id,omitempty"`
	OpCount        int        `json:"op_count,omitempty"`
	ProtectedFiles int        `json:"protected_files,omitempty"`
	BackupBytes    int64      `json:"backup_bytes,omitempty"`
	ExecCount      int        `json:"exec_count,omitempty"`
}

type rollbackSession struct {
	info    rollbackSessionInfo
	dir     string
	box     *FSBox
	mu      sync.Mutex
	seq     uint64
	blocked bool
}

func (s *rollbackSession) ID() string         { return s.info.ID }
func (s *rollbackSession) stagingDir() string { return s.dir }

type rollbackNode struct {
	Mode     os.FileMode `json:"mode"`
	Modified time.Time   `json:"mtime"`
	SHA      string      `json:"sha256,omitempty"`
	Metadata string      `json:"metadata,omitempty"`
}

type rollbackBefore struct {
	Action string                  `json:"action"`
	Paths  []string                `json:"paths"`
	Nodes  map[string]rollbackNode `json:"nodes"`
}

type rollbackRestorePlan struct {
	Targets         []string                `json:"targets"`
	ExpectedCurrent map[string]rollbackNode `json:"expected_current"`
	Desired         map[string]rollbackNode `json:"desired"`
}

func rollbackPathKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

func pathInRollbackTree(name, root string) bool {
	name, root = rollbackPathKey(name), rollbackPathKey(root)
	return name == root || strings.HasPrefix(name, strings.TrimSuffix(root, "/")+"/")
}

func checkedRollbackScope(workDir, scope string) (string, string, error) {
	base, err := filepath.Abs(filepath.Join(workDir, "rollback"))
	if err != nil {
		return "", "", err
	}
	if err = os.MkdirAll(base, 0700); err != nil {
		return "", "", err
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return "", "", err
	}
	scope, err = filepath.EvalSymlinks(scope)
	if err != nil {
		return "", "", err
	}
	storeName, scopeName := filepath.ToSlash(base), filepath.ToSlash(scope)
	if pathInRollbackTree(storeName, scopeName) || pathInRollbackTree(scopeName, storeName) {
		return "", "", errors.New("完整保护要求共享文件夹和恢复数据分开存放")
	}
	return base, scope, nil
}

func newRollbackSession(workDir string, box *FSBox) (*rollbackSession, error) {
	if box == nil || box.fullAccess || box.lockedRoot == nil {
		return nil, errors.New("完整保护需要指定共享文件夹")
	}
	base, scope, err := checkedRollbackScope(workDir, box.rootPath)
	if err != nil {
		return nil, err
	}
	rootID, err := identityOfRollbackRoot(box.lockedRoot)
	if err != nil {
		return nil, err
	}
	opened, err := os.OpenRoot(scope)
	if err != nil {
		return nil, err
	}
	realID, identifyErr := identityOfRollbackRoot(opened)
	_ = opened.Close()
	if identifyErr != nil || realID != rootID {
		return nil, errors.New("共享文件夹在授权时被替换")
	}
	dir, err := os.MkdirTemp(base, "session-")
	if err != nil {
		return nil, err
	}
	info := rollbackSessionInfo{
		ID:         filepath.Base(dir),
		BackupMode: BackupModeFolderFull,
		Source:     SessionSourceRemoteB,
		Scope:      scope,
		Created:    time.Now().UTC(),
		Status:     SessionStatusActive,
		RootID:     rootID,
	}
	if err = os.Mkdir(filepath.Join(dir, "originals"), 0700); err != nil {
		return nil, err
	}
	if err = writeRollbackJSON(filepath.Join(dir, "session.json"), info); err != nil {
		return nil, err
	}
	if err = syncRollbackDirectory(base); err != nil {
		return nil, err
	}
	return &rollbackSession{info: info, dir: dir, box: box}, nil
}

func (s *rollbackSession) SetSource(source string) {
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

func (s *rollbackSession) FinalizeSession(status string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.info.Status == SessionStatusRolledBack {
		return
	}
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

func updateRollbackSessionMeta(sessionDir string, mutate func(*rollbackSessionInfo)) error {
	if strings.TrimSpace(sessionDir) == "" || mutate == nil {
		return nil
	}
	metaPath := filepath.Join(sessionDir, "session.json")
	info, err := readRollbackJSON[rollbackSessionInfo](metaPath)
	if err != nil {
		return err
	}
	mutate(&info)
	return writeRollbackJSON(metaPath, info)
}

func (s *rollbackSession) apply(action string, paths []string, mutate func() error) error {
	return s.applyWithAbort(nil, action, paths, mutate)
}

func (s *rollbackSession) applyWithAbort(abortCh <-chan struct{}, action string, paths []string, mutate func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blocked {
		return errors.New("恢复记录有未完成的操作，请结束本次协助并在 B 端检查恢复点")
	}
	targets, err := s.targets(paths)
	if err != nil {
		return err
	}
	before, err := scanRollbackPathsInterruptible(s.box.lockedRoot, targets, filepath.Join(s.dir, "originals"), abortCh)
	if err != nil {
		return fmt.Errorf("保存改动前原件失败：%w", err)
	}
	s.seq++
	base := filepath.Join(s.dir, fmt.Sprintf("%020d", s.seq))
	if err = writeRollbackJSON(base+".before.json", rollbackBefore{Action: action, Paths: targets, Nodes: before}); err != nil {
		s.blocked = true
		return fmt.Errorf("保存改动前记录失败：%w", err)
	}
	// 轻量复核元数据身份（免二次全量重读哈希大文件），确认落盘期间原文件未被外部篡改。
	if err = verifyRollbackMetaUnchanged(s.box.lockedRoot, before); err != nil {
		if saveErr := writeRollbackJSON(base+".cancelled.json", true); saveErr != nil {
			s.blocked = true
			return errors.Join(err, saveErr)
		}
		return err
	}
	mutationErr := mutate()
	after, err := scanRollbackPathsInterruptible(s.box.lockedRoot, targets, "", abortCh)
	if err == nil {
		err = writeRollbackJSON(base+".after.json", after)
	}
	if err != nil {
		s.blocked = true
		return errors.Join(mutationErr, fmt.Errorf("保存操作结果失败，原件已保存在 %s：%w", s.dir, err))
	}
	return mutationErr
}

func verifyRollbackMetaUnchanged(root *os.Root, before map[string]rollbackNode) error {
	for name, node := range before {
		native, err := rollbackLocalPath(name)
		if err != nil {
			return err
		}
		info, err := root.Lstat(native)
		if err != nil {
			return fmt.Errorf("文件或目录 %q 已消失，已取消本次变更", name)
		}
		if info.Mode() != node.Mode || (!node.Mode.IsDir() && !info.ModTime().UTC().Equal(node.Modified)) {
			return fmt.Errorf("文件或目录 %q 在备份期间发生变化，已取消本次变更", name)
		}
	}
	return nil
}

func (s *rollbackSession) targets(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, errors.New("完整保护需要明确的改动目标")
	}
	targets := make([]string, 0, len(paths))
	seen := make(map[string]string)
	for _, requested := range paths {
		_, _, rel, _, _, _, err := s.box.resolveRoot(requested)
		if err != nil {
			return nil, err
		}
		if _, err = rollbackLocalPath(rel); err != nil {
			return nil, err
		}
		key := rollbackPathKey(rel)
		if other, exists := seen[key]; exists && other != rel {
			return nil, errors.New("完整保护模式无法记录仅大小写变化的重命名")
		}
		seen[key] = rel
		// 从顶向下核对父目录，选择最先不存在的那一层，以便恢复隐式创建的目录。
		prefix := ""
		for component := range strings.SplitSeq(rel, "/") {
			prefix = joinRel(prefix, component)
			info, err := s.box.lockedRoot.Lstat(filepath.FromSlash(prefix))
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil {
				return nil, err
			}
			if prefix != rel && !info.IsDir() {
				return nil, fmt.Errorf("完整保护无法跟随非普通目录 %q", prefix)
			}
		}
		targets = append(targets, prefix)
	}
	return compactRollbackPaths(targets), nil
}

func compactRollbackPaths(paths []string) []string {
	slices.SortFunc(paths, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	kept := make(map[string]struct{}, len(paths))
	out := paths[:0]
	for _, name := range paths {
		for p := rollbackPathKey(name); p != "."; p = path.Dir(p) {
			if _, ok := kept[p]; ok {
				goto covered
			}
		}
		kept[rollbackPathKey(name)] = struct{}{}
		out = append(out, name)
	covered:
	}
	return out
}

func rollbackLocalPath(name string) (string, error) {
	if name == "." || strings.ContainsAny(name, "\x00\r\n") {
		return "", fmt.Errorf("完整保护无法记录路径 %q", name)
	}
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(name, "\\:") {
			return "", fmt.Errorf("完整保护无法记录 Windows 路径 %q", name)
		}
		for component := range strings.SplitSeq(name, "/") {
			if !validProjectPathPart(component) {
				return "", fmt.Errorf("完整保护无法记录 Windows 路径 %q", name)
			}
		}
	}
	native, err := filepath.Localize(name)
	if err != nil {
		return "", fmt.Errorf("完整保护无法记录路径 %q", name)
	}
	return native, nil
}

func rollbackNodeKey(nodes map[string]rollbackNode, name string) string {
	if _, exists := nodes[name]; exists || runtime.GOOS != "windows" {
		return name
	}
	for key := range nodes {
		if strings.EqualFold(key, name) {
			return key
		}
	}
	return name
}

func scanRollbackPaths(root *os.Root, paths []string, originals string) (map[string]rollbackNode, error) {
	return scanRollbackPathsInterruptible(root, paths, originals, nil)
}

func scanRollbackPathsInterruptible(root *os.Root, paths []string, originals string, abortCh <-chan struct{}) (map[string]rollbackNode, error) {
	result := make(map[string]rollbackNode)
	for _, name := range paths {
		select {
		case <-abortCh:
			return nil, errTransferAborted
		default:
		}
		if err := checkRollbackParents(root, name); err != nil {
			return nil, err
		}
		if err := scanRollbackNode(root, name, originals, result, abortCh); err != nil {
			return nil, fmt.Errorf("%s：%w", name, err)
		}
	}
	if originals != "" {
		if err := syncRollbackDirectory(originals); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func checkRollbackParents(root *os.Root, name string) error {
	var prefix string
	for component := range strings.SplitSeq(path.Dir(name), "/") {
		if component == "." {
			return nil
		}
		prefix = joinRel(prefix, component)
		info, err := root.Lstat(filepath.FromSlash(prefix))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("路径 %q 的父目录 %q 已改变", name, prefix)
		}
	}
	return nil
}

func scanRollbackNode(root *os.Root, name, originals string, nodes map[string]rollbackNode, abortCh <-chan struct{}) error {
	return scanRollbackNodeDepth(root, name, originals, nodes, abortCh, true)
}

func scanRollbackNodeDepth(root *os.Root, name, originals string, nodes map[string]rollbackNode, abortCh <-chan struct{}, recursive bool) error {
	select {
	case <-abortCh:
		return errTransferAborted
	default:
	}
	native, err := rollbackLocalPath(name)
	if err != nil {
		return err
	}
	info, err := root.Lstat(native)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	mode := info.Mode()
	if mode&^(os.ModeDir|os.ModePerm) != 0 {
		return fmt.Errorf("无法完整保存链接、特殊文件或特殊权限 %q", name)
	}
	file, err := root.Open(native)
	if err != nil {
		return err
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return fmt.Errorf("保存时文件或目录 %q 被替换", name)
	}
	metadata, err := snapshotRollbackMetadata(file)
	if err != nil {
		_ = file.Close()
		return err
	}
	node := rollbackNode{Mode: mode, Modified: info.ModTime().UTC(), Metadata: metadata}
	if mode.IsDir() {
		var names []string
		var readErr error
		if recursive {
			names, readErr = file.Readdirnames(-1)
		}
		closeErr := file.Close()
		if err := errors.Join(readErr, closeErr); err != nil {
			return err
		}
		for _, child := range names {
			childPath := joinRel(name, child)
			if err = scanRollbackNode(root, childPath, originals, nodes, abortCh); err != nil {
				return err
			}
			if _, exists := nodes[childPath]; !exists {
				return fmt.Errorf("保存时文件或目录 %q 已消失", childPath)
			}
		}
	} else {
		_, links, identifyErr := rollbackFileIdentity(file)
		if identifyErr != nil || links != 1 {
			_ = file.Close()
			return fmt.Errorf("无法完整保存硬链接或无法识别的文件 %q", name)
		}
		var src io.Reader = file
		if abortCh != nil {
			src = downloadHashReader{ctx: context.Background(), closeCh: abortCh, source: file}
		}
		node.SHA, err = saveRollbackContents(src, originals)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	last, err := root.Lstat(native)
	if err != nil || !os.SameFile(info, last) || info.Size() != last.Size() ||
		info.Mode() != last.Mode() || !info.ModTime().Equal(last.ModTime()) {
		return fmt.Errorf("保存时文件或目录 %q 被修改", name)
	}
	nodes[name] = node
	return nil
}

func saveRollbackContents(source io.Reader, originals string) (string, error) {
	hash := sha256.New()
	if originals == "" {
		_, err := io.Copy(hash, source)
		return hex.EncodeToString(hash.Sum(nil)), err
	}
	file, err := os.CreateTemp(originals, ".original-")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	_, copyErr := io.Copy(io.MultiWriter(file, hash), source)
	var syncErr error
	if copyErr == nil {
		syncErr = file.Sync()
	}
	if err := errors.Join(copyErr, syncErr, file.Close()); err != nil {
		return "", err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	target := filepath.Join(originals, digest)
	if info, err := os.Lstat(target); err == nil && info.Mode().IsRegular() {
		return digest, nil
	}
	return digest, publishRollbackFile(file.Name(), target)
}

func writeRollbackJSON(filename string, value any) error {
	file, err := os.CreateTemp(filepath.Dir(filename), ".record-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	encodeErr := json.NewEncoder(file).Encode(value)
	var syncErr error
	if encodeErr == nil {
		syncErr = file.Sync()
	}
	if err = errors.Join(encodeErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err = publishRollbackFile(file.Name(), filename); err != nil {
		return err
	}
	return syncRollbackDirectory(filepath.Dir(filename))
}

func readRollbackJSON[T any](filename string) (T, error) {
	var value T
	raw, err := os.ReadFile(filename)
	if err != nil {
		return value, err
	}
	err = json.Unmarshal(raw, &value)
	return value, err
}

func countRollbackSessionOps(sessionDir string) int {
	entries, err := os.ReadDir(sessionDir)
	if err != nil {
		return 0
	}
	cancelledSet := make(map[string]bool)
	var prefixes []string
	for _, e := range entries {
		name := e.Name()
		if p, ok := strings.CutSuffix(name, ".cancelled.json"); ok {
			if c, cErr := readRollbackJSON[bool](filepath.Join(sessionDir, name)); cErr == nil && c {
				cancelledSet[p] = true
			}
		} else if p, ok := strings.CutSuffix(name, ".before.json"); ok && len(p) == 20 {
			prefixes = append(prefixes, p)
		}
	}
	count := 0
	for _, p := range prefixes {
		if !cancelledSet[p] {
			count++
		}
	}
	return count
}

func listRollbackSessions(workDir string) ([]rollbackSessionInfo, error) {
	dir := filepath.Join(workDir, "rollback")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var records []rollbackSessionInfo
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "session-") {
			continue
		}
		sessionDir := filepath.Join(dir, entry.Name())
		if _, err = os.Lstat(filepath.Join(sessionDir, "restored.json")); err == nil {
			continue
		}
		info, err := readRollbackJSON[rollbackSessionInfo](filepath.Join(sessionDir, "session.json"))
		if err != nil || info.ID == "" {
			// 跳过单个损坏或未初始化完成的残留目录，避免阻断其他健康恢复点的读取与还原
			continue
		}
		info.BackupMode = effectiveSessionBackupMode(info)
		if info.BackupMode == BackupModeDeepTx || info.BackupMode == BackupModeMicro {
			if st, sErr := readFullBackupState(sessionDir); sErr == nil {
				info.OpCount = st.OpCount
				info.BackupBytes = st.BackupBytes
				info.ExecCount = len(st.ExecutedCommands)
				cnt := 0
				for _, e := range st.Entries {
					if e != nil && !e.Baseline.IsDir {
						cnt++
					}
				}
				info.ProtectedFiles = cnt
			}
		} else {
			info.OpCount = countRollbackSessionOps(sessionDir)
		}
		records = append(records, info)
	}
	slices.SortFunc(records, func(a, b rollbackSessionInfo) int { return b.Created.Compare(a.Created) })
	return records, nil
}

func restoreRollbackSession(workDir, id string) error {
	return restoreRollbackSessionWithForce(workDir, id, false)
}

func restoreRollbackSessionWithForce(workDir, id string, force bool) error {
	if !strings.HasPrefix(id, "session-") || filepath.Base(id) != id || !filepath.IsLocal(id) {
		return errors.New("恢复点编号无效")
	}
	dir := filepath.Join(workDir, "rollback", id)
	if _, err := os.Lstat(filepath.Join(dir, "restored.json")); err == nil {
		return nil
	}
	info, err := readRollbackJSON[rollbackSessionInfo](filepath.Join(dir, "session.json"))
	if err != nil {
		return err
	}
	mode := effectiveSessionBackupMode(info)
	if mode == BackupModeDeepTx || mode == BackupModeMicro {
		return restoreFullBackupSession(workDir, id, force)
	}
	if id != info.ID || !filepath.IsAbs(info.Scope) || info.RootID == "" {
		return errors.New("恢复点保存的共享文件夹无效")
	}
	_, scope, err := checkedRollbackScope(workDir, info.Scope)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(scope)
	if err != nil {
		return err
	}
	defer root.Close()
	rootID, err := identityOfRollbackRoot(root)
	if err != nil || rootID != info.RootID {
		return errors.New("共享文件夹身份已改变，恢复已停止")
	}
	if err = restoreRollbackRecords(root, dir); err != nil {
		return fmt.Errorf("%w。原件保存在 %s", err, filepath.Join(dir, "originals"))
	}
	if err := writeRollbackJSON(filepath.Join(dir, "restored.json"), time.Now().UTC()); err != nil {
		return err
	}
	_ = updateRollbackSessionMeta(dir, func(meta *rollbackSessionInfo) {
		now := time.Now().UTC()
		if meta.ClosedAt == nil {
			meta.ClosedAt = &now
		}
		meta.Status = SessionStatusRolledBack
	})
	_ = os.Remove(filepath.Join(dir, "restore-plan.json"))
	return nil
}

type rollbackRecord struct {
	path   string
	before rollbackBefore
	after  map[string]rollbackNode
}

func restoreRollbackRecords(root *os.Root, dir string) error {
	originals := filepath.Join(dir, "originals")
	planPath := filepath.Join(dir, "restore-plan.json")
	if plan, pErr := readRollbackJSON[rollbackRestorePlan](planPath); pErr == nil && len(plan.Targets) > 0 {
		current, err := scanRollbackPaths(root, plan.Targets, "")
		if err != nil {
			return err
		}
		if err := comparePartialRestoreState(current, plan.ExpectedCurrent, plan.Desired); err != nil {
			return err
		}
		return writeRollbackTree(root, dir, plan.Targets, current, plan.Desired, originals)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var allPaths []string
	var records []rollbackRecord
	for _, entry := range entries {
		prefix, beforeFile := strings.CutSuffix(entry.Name(), ".before.json")
		if !beforeFile {
			continue
		}
		if _, err := strconv.ParseUint(prefix, 10, 64); err != nil || len(prefix) != 20 {
			return errors.New("恢复记录编号无效")
		}
		before, err := readRollbackJSON[rollbackBefore](filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		cancelled, cancelErr := readRollbackJSON[bool](filepath.Join(dir, prefix+".cancelled.json"))
		if cancelErr == nil && cancelled {
			continue
		}
		after, err := readRollbackJSON[map[string]rollbackNode](filepath.Join(dir, prefix+".after.json"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err = validateRollbackRecord(before, after); err != nil {
			return err
		}
		allPaths = append(allPaths, before.Paths...)
		records = append(records, rollbackRecord{filepath.Join(dir, entry.Name()), before, after})
	}
	targets := compactRollbackPaths(allPaths)
	current, err := scanRollbackPaths(root, targets, "")
	if err != nil {
		return err
	}
	desired := maps.Clone(current)
	for idx := len(records) - 1; idx >= 0; idx-- {
		record := records[idx]
		effective := make(map[string]rollbackNode)
		for name, node := range desired {
			for _, prefix := range record.before.Paths {
				if pathInRollbackTree(name, prefix) {
					effective[name] = node
					break
				}
			}
		}
		expected := record.after
		if expected == nil {
			// 缺少操作后记录时，仅在磁盘仍为原状态时才继续恢复。
			expected = record.before.Nodes
		}
		if err := compareRollbackNodes(effective, expected); err != nil {
			if expected != nil && record.after == nil {
				return fmt.Errorf("操作 %q 中断，无法确认当前结果（记录 %s）：%w", record.before.Action, record.path, err)
			}
			return fmt.Errorf("操作 %q（记录 %s）：%w", record.before.Action, record.path, err)
		}
		for node := range effective {
			delete(desired, node)
		}
		maps.Copy(desired, record.before.Nodes)
	}
	if err := writeRollbackJSON(planPath, rollbackRestorePlan{
		Targets:         targets,
		ExpectedCurrent: current,
		Desired:         desired,
	}); err != nil {
		return err
	}
	return writeRollbackTree(root, dir, targets, current, desired, originals)
}

// comparePartialRestoreState 校验上次恢复中途受阻（如 Windows 文件被临时占用）后重试时的磁盘状态：
// 每个节点只要仍等于恢复前状态 expectedCurrent 或已等于目标恢复态 desired，即可安全幂等续恢复；若出现了第三方无关修改则立即报冲突。
func comparePartialRestoreState(got, expectedCurrent, desired map[string]rollbackNode) error {
	matchesNode := func(a, b rollbackNode) bool {
		return a.Mode == b.Mode && a.SHA == b.SHA && a.Metadata == b.Metadata &&
			(a.Mode.IsDir() || a.Modified.Equal(b.Modified))
	}
	for name, node := range got {
		curNode, inCur := expectedCurrent[rollbackNodeKey(expectedCurrent, name)]
		desNode, inDes := desired[rollbackNodeKey(desired, name)]
		// A retry can see a directory already created with staging permissions, before metadata was restored.
		stagedDir := inDes && desNode.Mode.IsDir() && (!inCur || !curNode.Mode.IsDir()) && node.Mode.IsDir() &&
			node.Metadata == "" && (node.Mode.Perm() == 0700 || runtime.GOOS == "windows" && node.Mode.Perm() == 0777)
		if (inCur && matchesNode(node, curNode)) || (inDes && matchesNode(node, desNode)) || stagedDir {
			continue
		}
		return fmt.Errorf("文件或目录 %q 已发生变化，恢复已停止", name)
	}
	for name, node := range desired {
		if _, present := got[rollbackNodeKey(got, name)]; !present {
			previous, existedBefore := expectedCurrent[rollbackNodeKey(expectedCurrent, name)]
			// Type replacement must first remove the old node; loss of an unchanged
			// file outside this transition is still treated as an external conflict.
			if existedBefore && previous.Mode.IsDir() == node.Mode.IsDir() {
				return fmt.Errorf("文件或目录 %q 已消失，恢复已停止", name)
			}
		}
	}
	return nil
}

func validateRollbackRecord(before rollbackBefore, after map[string]rollbackNode) error {
	if len(before.Paths) == 0 || before.Nodes == nil {
		return errors.New("恢复记录内容不完整")
	}
	for _, name := range before.Paths {
		if _, err := rollbackLocalPath(name); err != nil {
			return err
		}
	}
	for _, nodes := range []map[string]rollbackNode{before.Nodes, after} {
		for name, node := range nodes {
			if _, err := rollbackLocalPath(name); err != nil {
				return err
			}
			valid := slices.ContainsFunc(before.Paths, func(target string) bool { return pathInRollbackTree(name, target) })
			if !valid || (node.Mode&^(os.ModeDir|os.ModePerm)) != 0 ||
				(node.Mode.IsDir() && node.SHA != "") || (!node.Mode.IsDir() && !validTransferSHA(node.SHA)) {
				return errors.New("恢复记录含无效的文件路径或文件属性")
			}
			if err := validateRollbackMetadata(node.Metadata); err != nil {
				return err
			}
		}
	}
	return nil
}

func compareRollbackNodes(got, expected map[string]rollbackNode) error {
	for name, node := range got {
		other, present := expected[rollbackNodeKey(expected, name)]
		// 子记录修改或新建文件，本来就会更新已有父目录时间。
		if !present || node.Mode != other.Mode || node.SHA != other.SHA || node.Metadata != other.Metadata ||
			(!node.Mode.IsDir() && !node.Modified.Equal(other.Modified)) {
			return fmt.Errorf("文件或目录 %q 已发生变化，恢复已停止", name)
		}
	}
	if len(got) != len(expected) {
		for name := range expected {
			if _, present := got[rollbackNodeKey(got, name)]; !present {
				return fmt.Errorf("文件或目录 %q 已消失，恢复已停止", name)
			}
		}
	}
	return nil
}

func checkFolderRollbackTarget(root *os.Root, name string, expected rollbackNode, exists bool) error {
	if err := checkRollbackParents(root, name); err != nil {
		return err
	}
	got := make(map[string]rollbackNode, 1)
	if err := scanRollbackNodeDepth(root, name, "", got, nil, false); err != nil {
		return fmt.Errorf("恢复前无法复核 %q：%w", name, err)
	}
	cur, present := got[name]
	if present != exists || (present && (cur.Mode != expected.Mode || cur.SHA != expected.SHA ||
		cur.Metadata != expected.Metadata || (!cur.Mode.IsDir() && !cur.Modified.Equal(expected.Modified)))) {
		return fmt.Errorf("恢复期间目标 %q 已变化，已停止后续恢复", name)
	}
	return nil
}

func writeRollbackTree(root *os.Root, sessionDir string, targets []string, current, desired map[string]rollbackNode, originals string) error {
	changed := make(map[string]rollbackNode)
	verified := make(map[string]bool)
	for name, node := range desired {
		previous, existing := current[rollbackNodeKey(current, name)]
		if existing && node == previous {
			continue
		}
		changed[name] = node
		if node.Mode.IsRegular() && !verified[node.SHA] {
			if err := verifyRollbackOriginal(originals, node.SHA); err != nil {
				return err
			}
			verified[node.SHA] = true
		}
	}
	latest, err := scanRollbackPaths(root, targets, "")
	if err != nil {
		return err
	}
	if err = compareRollbackNodes(latest, current); err != nil {
		return err
	}

	// 将即将移除的会话内新建普通文件归档留底至 replaced/，防止恢复中途因其他文件被占用而永久丢失会话产出。
	replacedDir := filepath.Join(sessionDir, "replaced")
	remove := make([]string, 0)
	typeConflicts := make(map[string]bool)
	for name, node := range current {
		restored, exists := desired[rollbackNodeKey(desired, name)]
		if !exists || node.Mode.IsDir() != restored.Mode.IsDir() {
			if !node.Mode.IsDir() && node.SHA != "" {
				if verifyRollbackOriginal(originals, node.SHA) != nil {
					if err := archiveRollbackReplacement(replacedDir, node.SHA, func() (*os.File, error) {
						return root.Open(filepath.FromSlash(name))
					}); err != nil {
						return fmt.Errorf("保留当前文件 %q 失败，未继续恢复：%w", name, err)
					}
				}
			}
			remove = append(remove, name)
			if exists {
				typeConflicts[rollbackPathKey(name)] = true
			}
		}
	}
	removeBeforeRestore := func(name string) bool {
		for p := name; p != "."; p = path.Dir(p) {
			if typeConflicts[rollbackPathKey(p)] {
				return true
			}
		}
		return false
	}

	// 先恢复所有普通文件与目录（减少删完新建项后才在写回原件阶段失败的概率），对目录/文件类型冲突项先精准移除冲突路径。
	removed := make(map[string]bool)
	checkCurrent := func(name string) error {
		expected, exists := current[rollbackNodeKey(current, name)]
		return checkFolderRollbackTarget(root, name, expected, exists && !removed[rollbackPathKey(name)])
	}
	removeChecked := func(name string) error {
		if err := checkCurrent(name); err != nil {
			return err
		}
		return root.Remove(filepath.FromSlash(name))
	}
	slices.SortFunc(remove, func(a, b string) int { return len(b) - len(a) })
	for _, name := range remove {
		if removeBeforeRestore(name) {
			if err := removeChecked(name); err != nil {
				return err
			}
			removed[rollbackPathKey(name)] = true
		}
	}

	order := slices.Collect(maps.Keys(changed))
	slices.SortFunc(order, func(a, b string) int { return len(a) - len(b) })
	for _, name := range order {
		node := changed[name]
		native := filepath.FromSlash(name)
		if node.Mode.IsDir() {
			if err := checkCurrent(name); err != nil {
				return err
			}
			if _, exists := current[rollbackNodeKey(current, name)]; !exists || removed[rollbackPathKey(name)] {
				if err := root.Mkdir(native, 0700); err != nil {
					return err
				}
			}
		} else if err := writeRollbackOriginal(root, native, node, originals, func() error { return checkCurrent(name) }); err != nil {
			return err
		}
	}

	// 原件全部安全写回后，再按自底向上顺序移除会话新增的多余文件与空目录。
	for _, name := range remove {
		if removeBeforeRestore(name) {
			continue
		}
		if err := removeChecked(name); err != nil {
			return err
		}
	}

	for _, name := range slices.Backward(order) {
		node := changed[name]
		if node.Mode.IsDir() {
			native := filepath.FromSlash(name)
			if err := setRollbackMetadata(root, native, node); err != nil {
				return err
			}
		}
	}
	return nil
}

// archiveRollbackReplacement must succeed before a rollback removes the only known copy.
func archiveRollbackReplacement(dir, expectedSHA string, open func() (*os.File, error)) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := open()
	if err != nil {
		return err
	}
	digest, saveErr := saveRollbackContents(f, dir)
	if err = errors.Join(saveErr, f.Close()); err != nil {
		return err
	}
	if expectedSHA != "" && !strings.EqualFold(digest, expectedSHA) {
		return errors.New("留底期间文件已变化")
	}
	if err := verifyRollbackOriginal(dir, digest); err != nil {
		return err
	}
	return errors.Join(syncRollbackDirectory(dir), syncRollbackDirectory(filepath.Dir(dir)))
}

func verifyRollbackOriginal(originals, digest string) error {
	name := filepath.Join(originals, digest)
	file, err := os.Open(name)
	if err != nil {
		return err
	}
	actual, hashErr := saveRollbackContents(file, "")
	if err = errors.Join(hashErr, file.Close()); err != nil {
		return err
	}
	if actual != digest {
		return fmt.Errorf("备份原件 %s 的 SHA-256 校验失败", digest)
	}
	return nil
}

func writeRollbackOriginal(root *os.Root, native string, node rollbackNode, originals string, beforePublish func() error) error {
	source, err := os.Open(filepath.Join(originals, node.SHA))
	if err != nil {
		return err
	}
	defer source.Close()
	tempName := filepath.Join(filepath.Dir(native), ".assist-restore-"+newRandomClientID())
	file, err := root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(tempName)
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(file, hash), source)
	if copyErr == nil && hex.EncodeToString(hash.Sum(nil)) != node.SHA {
		copyErr = errors.New("备份原件在恢复时发生变化")
	}
	var syncErr error
	if copyErr == nil {
		syncErr = file.Sync()
	}
	if err = errors.Join(copyErr, syncErr, file.Close()); err != nil {
		return err
	}
	if err := setRollbackMetadata(root, tempName, node); err != nil {
		return err
	}
	if err := beforePublish(); err != nil {
		return err
	}
	// Windows 下若原目标带只读属性会导致 Rename 报 Access Denied，先解除目标只读位再原子替换。
	if runtime.GOOS == "windows" {
		if previous, err := root.Lstat(native); err == nil && previous.Mode().Perm()&0200 == 0 {
			if err := root.Chmod(native, 0600); err != nil {
				return err
			}
			if err := root.Rename(tempName, native); err != nil {
				return errors.Join(err, root.Chmod(native, previous.Mode().Perm()))
			}
			return nil
		}
	}
	return root.Rename(tempName, native)
}

func setRollbackMetadata(root *os.Root, name string, node rollbackNode) error {
	if err := root.Chtimes(name, node.Modified, node.Modified); err != nil {
		return err
	}
	if err := root.Chmod(name, node.Mode.Perm()); err != nil {
		return err
	}
	return restoreRollbackMetadata(root, name, node.Metadata)
}

func identityOfRollbackRoot(root *os.Root) (string, error) {
	file, err := root.Open(".")
	if err != nil {
		return "", err
	}
	defer file.Close()
	identity, _, err := rollbackFileIdentity(file)
	return identity, err
}
