package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const leaseLifetime = 3 * time.Hour
const leaseCap = "single_file_lease_v1"
const leaseRequiredCap = "single_file_lease_required_v1"
const leaseSyncCap = "dir_sync_lease_v1"

type leaseSyncEntry struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
	SHA     string `json:"sha"`
	Mode    uint32 `json:"mode,omitempty"`
	Policy  string `json:"policy"` // "create_only" | "overwrite_backup"
}

// 只交换文件描述，不传本机绝对路径，也不复用原配对码。
type leaseFile struct {
	Name             string
	Size             int64
	TID              [16]byte
	Fingerprint, SHA string
}

func (f leaseFile) valid() bool {
	return f.Name != "" && f.Name != "." && f.Name != ".." && filepath.IsLocal(f.Name) &&
		!strings.ContainsAny(f.Name, "/\\:") && !strings.HasSuffix(f.Name, ".") && CleanUserPath(f.Name) == f.Name &&
		sanitizeSingleLine(f.Name) == f.Name && f.Size >= 0 && validTransferSHA(f.SHA) &&
		validTransferSHA(f.Fingerprint) && strings.HasPrefix(f.Fingerprint, hex.EncodeToString(f.TID[:]))
}

func describeLeaseFile(ctx context.Context, path string) (leaseFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return leaseFile{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return leaseFile{}, errors.New("待发文件不可用")
	}
	v := leaseFile{Name: filepath.Base(path), Size: st.Size()}
	v.TID, v.Fingerprint, err = ComputeQuickFingerprint(f, v.Name, v.Size)
	if err != nil {
		return v, err
	}
	v.SHA, err = hashDownloadFile(ctx, nil, withHashProgress(io.LimitReader(f, v.Size), v.Size, "源文件 SHA-256", uiLine))
	if err != nil {
		return v, err
	}
	if !v.valid() {
		return v, errors.New("文件名不适合跨平台托管，请使用普通传输")
	}
	return v, nil
}

type leaseGrant struct {
	ID      string
	Key     []byte
	Created time.Time
}

func (g leaseGrant) expires() time.Time { return g.Created.Add(leaseLifetime) }
func (g leaseGrant) valid(now time.Time) bool {
	id, err := hex.DecodeString(g.ID)
	return err == nil && len(id) == 16 && len(g.Key) == inviteSecretBytes && !now.Before(g.Created.Add(-time.Minute)) && now.Before(g.expires())
}

type fileLease struct {
	leaseGrant
	File     leaseFile        `json:"File"`
	Send     bool             `json:"Send"`
	Path     string           `json:"Path"`
	Work     string           `json:"Work"`
	RelayURL string           `json:"RelayURL,omitempty"`
	IsDir    bool             `json:"IsDir,omitempty"`
	SyncID   string           `json:"SyncID,omitempty"`
	WrapRoot bool             `json:"WrapRoot,omitempty"`
	Files    []leaseSyncEntry `json:"Files,omitempty"`
}

func validLeaseSyncEntry(e leaseSyncEntry) bool {
	if validateProjectPath(e.RelPath) != nil {
		return false
	}
	if e.Size < 0 || !validTransferSHA(e.SHA) {
		return false
	}
	return e.Policy == "create_only" || e.Policy == "overwrite_backup"
}

func (t fileLease) valid(work string, now time.Time) bool {
	if t.Work != work || !t.leaseGrant.valid(now) || !filepath.IsAbs(t.Path) {
		return false
	}
	if t.IsDir {
		if len(t.Files) == 0 {
			return false
		}
		for _, entry := range t.Files {
			if !validLeaseSyncEntry(entry) {
				return false
			}
		}
		return true
	}
	return t.File.valid() && (!t.Send || filepath.Base(t.Path) == t.File.Name)
}

// 临时授权仅放在当前用户配置目录，不随绿色程序目录和接收文件一起复制。
type leaseStore struct {
	work, file, startup string
	install             func(string, string, string) error
}

func localLeaseStore(work string) (leaseStore, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return leaseStore{}, err
	}
	if !filepath.IsAbs(base) || !filepath.IsAbs(work) {
		return leaseStore{}, errors.New("缺少用户配置目录")
	}
	key := filepath.Clean(work)
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	digest := sha256.Sum256([]byte(key))
	name := fmt.Sprintf("RemoteAssist-Transfer-%x", digest[:10])
	s := leaseStore{work: work, file: filepath.Join(base, "RemoteAssist-Transfers", name+".json"), install: installLeaseLogin}
	s.startup = leaseLoginPath(base, name)
	return s, nil
}
func (s leaseStore) lock() (func(), error) {
	return lockRollbackFile(filepath.Join(s.work, ".transfer.lock"))
}
func (s leaseStore) read() (fileLease, error) {
	var t fileLease
	b, err := os.ReadFile(s.file)
	if err != nil {
		return t, err
	}
	err = json.Unmarshal(b, &t)
	return t, err
}
func removeLeaseFile(p string) error {
	err := os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
func clearLeaseLogin(path string) error {
	var err error
	for _, p := range leaseLoginFiles(path) {
		err = errors.Join(err, removeLeaseFile(p))
	}
	return err
}
func hasLeaseLogin(path string) bool {
	for _, p := range leaseLoginFiles(path) {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}
func (s leaseStore) clear() error {
	var markerErr error
	if t, e := s.read(); e == nil && len(t.ID) == 32 {
		if _, e = hex.DecodeString(t.ID); e == nil {
			markerErr = removeLeaseFile(s.file + "." + t.ID + ".cancel")
		}
	}
	return errors.Join(removeLeaseFile(s.file), clearLeaseLogin(s.startup), markerErr)
}

// 调用者持有本安装目录的独占锁。先准备授权，再建立可见的用户登录项。
func (s leaseStore) save(t fileLease) error {
	if !t.valid(s.work, time.Now()) {
		return errors.New("托管授权无效或已过期")
	}
	if _, err := os.Lstat(s.file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("已有托管任务，请返回主菜单选择 3 管理")
	}
	if hasLeaseLogin(s.startup) {
		return errors.New("已有临时登录项，请重新进入传输菜单检查任务")
	}
	if err := os.MkdirAll(filepath.Dir(s.file), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.file), ".transfer-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), s.file); err != nil {
		return err
	}
	if err = s.install(s.startup, t.ID, s.work); err != nil {
		return errors.Join(err, s.clear())
	}
	return nil
}
func (s leaseStore) current(id string) bool {
	t, err := s.read()
	return err == nil && t.ID == id && t.valid(s.work, time.Now())
}
func (s leaseStore) prune() {
	t, err := s.read()
	if errors.Is(err, os.ErrNotExist) {
		if !hasLeaseLogin(s.startup) {
			return
		}
	}
	if err == nil && t.valid(s.work, time.Now()) {
		return
	}
	unlock, err := s.lock()
	if err != nil {
		return
	}
	defer unlock()
	t, err = s.read()
	if err == nil && !t.valid(s.work, time.Now()) || errors.Is(err, os.ErrNotExist) || invalidLeaseJSON(err) {
		if e := s.clear(); e != nil {
			uiLine("清理过期托管失败：" + e.Error())
		}
	}
}
func (s leaseStore) cancel(id string) error {
	t, err := s.read()
	if err != nil {
		return err
	}
	if id != t.ID {
		return errors.New("托管任务已变化，请重新查看")
	}
	// 运行中由持锁进程处理取消，避免误删后来创建的任务。
	unlock, err := s.lock()
	if err == nil {
		defer unlock()
		if now, e := s.read(); e == nil && now.ID == id {
			return s.clear()
		}
		return errors.New("任务已结束")
	}
	if !t.valid(s.work, time.Now()) {
		return errors.New("任务已过期")
	}
	return os.WriteFile(s.file+"."+id+".cancel", nil, 0600)
}
func invalidLeaseJSON(err error) bool {
	var syntax *json.SyntaxError
	var field *json.UnmarshalTypeError
	return errors.As(err, &syntax) || errors.As(err, &field)
}
func (s leaseStore) uninstall() error {
	unlock, err := s.lock()
	if err != nil {
		if t, rErr := s.read(); rErr == nil && len(t.ID) == 32 {
			if _, dErr := hex.DecodeString(t.ID); dErr == nil {
				_ = os.WriteFile(s.file+"."+t.ID+".cancel", nil, 0600)
			}
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			unlock, err = s.lock()
			if err == nil {
				break
			}
		}
		if err != nil {
			return errors.New("请先结束当前托管再卸载")
		}
	}
	defer unlock()
	return s.clear()
}
func (s leaseStore) resume(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, id string) error {
	unlock, err := s.lock()
	if err != nil {
		return errors.New("此安装目录已有托管任务在运行")
	}
	defer unlock()
	t, err := s.read()
	if errors.Is(err, os.ErrNotExist) || invalidLeaseJSON(err) {
		return s.clear()
	}
	if err != nil {
		return err
	}
	if !t.valid(s.work, time.Now()) {
		return s.clear()
	}
	if t.ID != id {
		return errors.New("不是当前托管任务")
	}
	if cfg.RelayURL == "" && t.RelayURL != "" {
		cfg.RelayURL = strings.TrimSpace(t.RelayURL)
	}
	return s.run(ctx, cfg, audit, t, false)
}

// 仅在有有效任务时显示。返回 true 表示保留旧任务，继续新建传输。
func (s leaseStore) manage(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, t fileLease) (bool, error) {
	showLease(t, "未完成的托管任务")
	if paths := leaseLoginFiles(s.startup); len(paths) > 1 {
		if _, err := os.Stat(paths[1]); err == nil {
			uiLine("若已在后台运行，可查看进度：journalctl --user -fu " + filepath.Base(paths[1]))
		}
	}
	if t.IsDir {
		var totalBytes int64
		for _, entry := range t.Files {
			totalBytes += entry.Size
		}
		if t.Send {
			uiLine(fmt.Sprintf("目录发送任务：共 %d 个文件（总计 %s），续传时将自动跳过一致文件", len(t.Files), FormatBytes(totalBytes)))
		} else if root, err := os.OpenRoot(t.Path); err == nil {
			matched := 0
			resuming := 0
			for _, entry := range t.Files {
				nativeRel := filepath.FromSlash(entry.RelPath)
				if st, sErr := root.Lstat(nativeRel); sErr == nil && st.Mode().IsRegular() && st.Size() == entry.Size {
					matched++
				}
				var meta persistedTransferMeta
				if b, mErr := root.ReadFile(nativeRel + ".assist.meta.json"); mErr == nil && json.Unmarshal(b, &meta) == nil &&
					meta.FileSize == entry.Size && meta.TotalChunks > 0 && uint64(len(meta.Bitmap)) == (uint64(meta.TotalChunks)+7)/8 {
					resuming++
				}
			}
			_ = root.Close()
			uiLine(fmt.Sprintf("已记录进度：目标就位 %d/%d 个文件（断点暂存 %d 个，总计 %s，最终以逐文件校验为准）", matched, len(t.Files), resuming, FormatBytes(totalBytes)))
		}
	} else if !t.Send {
		var meta persistedTransferMeta
		if b, e := os.ReadFile(filepath.Join(t.Path, t.File.Name+".assist.meta.json")); e == nil && json.Unmarshal(b, &meta) == nil && meta.Fingerprint == t.File.Fingerprint && meta.FileSize == t.File.Size && meta.TotalChunks > 0 && uint64(len(meta.Bitmap)) == (uint64(meta.TotalChunks)+7)/8 {
			done := countBitmapOnes(meta.Bitmap, meta.TotalChunks)
			uiLine(fmt.Sprintf("已记录断点：%.2f%%（%d/%d 块，最终以整文件校验为准）", 100*float64(done)/float64(meta.TotalChunks), done, meta.TotalChunks))
		}
	}
	n, err := promptChoice(ctx, []string{"1  继续上次传输", "2  解除本机托管，保留断点", "3  新建传输（保留原任务）", "0  返回主菜单"}, 3)
	if err != nil {
		return false, err
	}
	switch n {
	case 1:
		return false, s.resume(ctx, cfg, audit, t.ID)
	case 2:
		if err = s.cancel(t.ID); err == nil {
			uiLine("已申请解除本机托管，保留未完成文件。")
		}
		return false, err
	default:
		return n == 3, nil
	}
}

func showLease(t fileLease, title string) {
	role := "接收"
	if t.Send {
		role = "发送"
	}
	if t.IsDir {
		var totalBytes int64
		for _, entry := range t.Files {
			totalBytes += entry.Size
		}
		uiCard(title+" · "+role+"（目录同步）", cCyan, []string{
			uiKV("目录", fmt.Sprintf("%d 个文件 · %s", len(t.Files), FormatBytes(totalBytes))),
			uiKV("位置", sanitizeSingleLine(t.Path)),
			uiKV("到期", t.expires().Local().Format("2006-01-02 15:04:05")+" · 剩余 "+time.Until(t.expires()).Round(time.Second).String()),
		})
		return
	}
	uiCard(title+" · "+role, cCyan, []string{
		uiKV("文件", sanitizeSingleLine(t.File.Name)+" · "+FormatBytes(t.File.Size)),
		uiKV("位置", sanitizeSingleLine(t.Path)),
		uiKV("到期", t.expires().Local().Format("2006-01-02 15:04:05")+" · 剩余 "+time.Until(t.expires()).Round(time.Second).String()),
	})
}
