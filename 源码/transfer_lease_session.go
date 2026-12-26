package main

import (
	"context"
	"encoding/json"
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

type dirLeaseOfferReq struct {
	IsDir        bool                     `json:"is_dir"`
	SyncID       string                   `json:"sync_id"`
	WrapRoot     bool                     `json:"wrap_root,omitempty"`
	Files        []leaseSyncEntry         `json:"files"`
	SkippedCount int                      `json:"skipped_count,omitempty"`
	SimilarNotes []SyncApproveSimilarNote `json:"similar_notes,omitempty"`
}

func offerLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, sess *MuxSession, path string) error {
	s, err := localLeaseStore(cfg.WorkDir)
	if err != nil {
		return err
	}
	s.prune()
	unlock, err := s.lock()
	if err != nil {
		return errors.New("已有本机托管任务在运行")
	}
	defer unlock()
	if _, err := os.Stat(s.file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("已有托管记录，请返回主菜单选择 3 管理")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	uiLine("正在计算文件 SHA-256，用于锁定本次传输…")
	file, err := describeLeaseFile(ctx, path)
	if err != nil {
		return err
	}
	uiLine("等待接收方确认三小时托管…")
	var grant leaseGrant
	if err = sess.CallContext(ctx, "transfer.offer", file, &grant, 2*time.Minute, nil); err != nil {
		return err
	}
	if !grant.valid(time.Now()) || time.Since(grant.Created) > 3*time.Minute {
		return errors.New("托管时间异常，请核对双方系统时间")
	}
	t := fileLease{
		leaseGrant: grant,
		File:       file,
		Send:       true,
		Path:       path,
		Work:       cfg.WorkDir,
		RelayURL:   cfg.RelayURL,
	}
	if err = s.save(t); err != nil {
		return err
	}
	var ok bool
	if err = sess.CallContext(ctx, "transfer.activate", t.ID, &ok, 30*time.Second, nil); err != nil || !ok {
		var remote *rpcRemoteError
		if err == nil || errors.As(err, &remote) || IsNotSentError(err) {
			if err == nil {
				err = errors.New("接收端未确认托管")
			}
			return errors.Join(err, s.clear())
		}
		uiLine("激活回执中断，仅尝试已确认的单文件任务；可输入 0 解除。")
	}
	sess.CloseGracefully("切换到单文件托管")
	return s.run(ctx, cfg, audit, t, true)
}

func offerDirLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, ref *SessionRef, scan *syncSourceScan) error {
	return offerDirLeaseWithPreflight(ctx, cfg, audit, ref, scan, nil)
}

func offerDirLeaseWithPreflight(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, ref *SessionRef, scan *syncSourceScan, pre *syncPreflightResult) error {
	if scan == nil || len(scan.Items) == 0 {
		return errors.New("同步清单为空")
	}
	s, err := localLeaseStore(cfg.WorkDir)
	if err != nil {
		return err
	}
	s.prune()
	unlock, err := s.lock()
	if err != nil {
		return errors.New("已有本机托管任务在运行")
	}
	defer unlock()
	if _, err := os.Stat(s.file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("已有托管记录，请返回主菜单选择 3 管理")
	}

	noteFn := func(msg string) {
		fmt.Println()
		uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(msg)))
	}
	if pre == nil {
		pre, err = runSyncPreflight(ctx, ref, scan, noteFn)
		if err != nil {
			return err
		}
		proceed, dErr := promptSyncDecisions(ctx, pre)
		if dErr != nil || !proceed {
			return dErr
		}
	}

	var activeItems []*syncPlannedItem
	for i := range pre.Items {
		it := &pre.Items[i]
		if it.Policy == SyncPolicyCreateOnly || it.Policy == SyncPolicyOverwriteBackup || it.Policy == SyncPolicyOverwrite {
			if it.Policy == SyncPolicyOverwrite {
				it.Policy = SyncPolicyOverwriteBackup
			}
			activeItems = append(activeItems, it)
		}
	}
	if len(activeItems) == 0 {
		uiLine("没有需要传输的文件，无需开启托管。")
		return nil
	}

	uiLine(fmt.Sprintf("正在为 %d 个待托管文件锁定 SHA-256 指纹…", len(activeItems)))
	leaseFiles := make([]leaseSyncEntry, 0, len(activeItems))
	for _, it := range activeItems {
		if it.Source.LocalSHA == "" {
			_, fullHex, hErr := computeLocalFileSampleAndSHA(ctx, &it.Source, true)
			if hErr != nil {
				return fmt.Errorf("锁定文件 %s 指纹失败：%w", it.Source.RelPath, hErr)
			}
			it.Source.LocalSHA = fullHex
		}
		leaseFiles = append(leaseFiles, leaseSyncEntry{
			RelPath: it.Source.RelPath,
			Size:    it.Source.Size,
			SHA:     it.Source.LocalSHA,
			Mode:    it.Source.Mode,
			Policy:  it.Policy,
		})
	}

	syncID, approveReq := buildSyncIDAndApproveReq(pre)
	offerReq := dirLeaseOfferReq{
		IsDir:        true,
		SyncID:       syncID,
		WrapRoot:     scan.WrapRoot,
		Files:        leaseFiles,
		SkippedCount: len(pre.SkippedItems),
		SimilarNotes: approveReq.SimilarNotes,
	}

	sess, _, err := ref.AcquireForTransfer(ctx, 0)
	if err != nil {
		return err
	}
	if !sess.PeerHasCap(leaseSyncCap) {
		return errors.New("接收端版本不支持三小时文件夹同步托管，请升级接收端或使用普通传输")
	}

	uiLine("等待接收方确认三小时目录同步托管…")
	var grant leaseGrant
	if err = sess.CallContext(ctx, "transfer.offer", offerReq, &grant, 2*time.Minute, nil); err != nil {
		return err
	}
	if !grant.valid(time.Now()) || time.Since(grant.Created) > 3*time.Minute {
		return errors.New("托管时间异常，请核对双方系统时间")
	}

	t := fileLease{
		leaseGrant: grant,
		Send:       true,
		Path:       scan.InputPath,
		Work:       cfg.WorkDir,
		RelayURL:   cfg.RelayURL,
		IsDir:      true,
		SyncID:     syncID,
		WrapRoot:   scan.WrapRoot,
		Files:      leaseFiles,
	}
	if err = s.save(t); err != nil {
		return err
	}

	var ok bool
	if err = sess.CallContext(ctx, "transfer.activate", t.ID, &ok, 30*time.Second, nil); err != nil || !ok {
		var remote *rpcRemoteError
		if err == nil || errors.As(err, &remote) || IsNotSentError(err) {
			if err == nil {
				err = errors.New("接收端未确认托管")
			}
			return errors.Join(err, s.clear())
		}
		uiLine("激活回执中断，仅尝试已确认的目录托管任务；可输入 0 解除。")
	}
	sess.CloseGracefully("切换到目录同步托管")
	return s.run(ctx, cfg, audit, t, true)
}

// 配对通道仅协商托管。接收者亲自确认后生成全新的任务授权，只有同一连接能激活。
type leaseSetup struct {
	cfg      RuntimePaths
	dir      string
	watch    *exitWatchController
	stop     context.CancelFunc
	mu       sync.Mutex
	pending  *fileLease
	peer     *MuxSession
	store    leaseStore
	unlock   func()
	switched atomic.Bool
}

func (l *leaseSetup) take() (*fileLease, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.switched.Load() {
		return nil, nil
	}
	return l.pending, l.unlock
}

func (l *leaseSetup) handle(ctx context.Context, sess *MuxSession, method string, body json.RawMessage) (any, error) {
	if !l.mu.TryLock() {
		return nil, errors.New("正在确认另一项申请")
	}
	defer l.mu.Unlock()
	if l.switched.Load() {
		return nil, errors.New("本次托管已激活")
	}
	if method == "transfer.activate" {
		var id string
		t := l.pending
		if json.Unmarshal(body, &id) != nil || t == nil || t.ID != id || l.peer != sess || time.Since(t.Created) > time.Minute {
			return nil, errors.New("请重新确认托管")
		}
		unlock, err := l.store.lock()
		if err != nil {
			return nil, errors.New("本机正在执行其他托管任务")
		}
		if err = l.store.save(*t); err != nil {
			unlock()
			return nil, err
		}
		l.unlock = unlock
		l.switched.Store(true)
		go func() {
			select {
			case <-sess.Done():
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
			l.stop()
		}()
		return true, nil
	}

	if l.pending != nil && !isSessionClosed(l.peer) && time.Since(l.pending.Created) < time.Minute {
		return nil, errors.New("已有待激活的任务")
	}
	s, err := localLeaseStore(l.cfg.WorkDir)
	if err != nil {
		return nil, err
	}
	s.prune()
	if _, e := os.Stat(s.file); !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("接收端已有托管任务")
	}

	var probe struct {
		IsDir bool `json:"is_dir"`
	}
	_ = json.Unmarshal(body, &probe)

	if probe.IsDir {
		return l.handleDirOffer(ctx, sess, s, body)
	}

	var file leaseFile
	if json.Unmarshal(body, &file) != nil || !file.valid() {
		return nil, errors.New("文件信息无效")
	}
	if st, e := os.Lstat(filepath.Join(l.dir, file.Name)); e == nil && (!st.Mode().IsRegular() || st.Size() != file.Size) {
		return nil, errors.New("接收目录已有其他同名文件，请更换目录")
	}
	if l.watch != nil {
		l.watch.Pause()
		defer l.watch.Resume()
	}
	ask, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	go func() {
		select {
		case <-sess.Done():
			cancel()
		case <-ask.Done():
		}
	}()
	uiCard("请求三小时单文件托管", cYellow, []string{
		uiKV("文件", file.Name+" · "+FormatBytes(file.Size)),
		uiKV("保存到", sanitizeSingleLine(filepath.Join(l.dir, file.Name))),
		uiKV("SHA-256", file.SHA),
		leaseLoginHint(),
		"如目标已有不同内容，托管不会替换它。",
	})
	n, err := promptChoice(ask, []string{"1  同意托管此文件", "0  拒绝本次请求"}, 1)
	if err != nil || n != 1 || ask.Err() != nil {
		return nil, errors.New("接收端未同意托管")
	}
	key, err := NewInviteKey()
	if err != nil {
		return nil, err
	}
	grant := leaseGrant{ID: newRandomClientID(), Key: key.Raw, Created: time.Now().UTC()}
	l.pending = &fileLease{
		leaseGrant: grant,
		File:       file,
		Send:       false,
		Path:       l.dir,
		Work:       l.cfg.WorkDir,
		RelayURL:   l.cfg.RelayURL,
	}
	l.peer = sess
	l.store = s
	return grant, nil
}

func (l *leaseSetup) handleDirOffer(ctx context.Context, sess *MuxSession, s leaseStore, body json.RawMessage) (any, error) {
	var req dirLeaseOfferReq
	if json.Unmarshal(body, &req) != nil || !isValidSyncID(req.SyncID) || len(req.Files) == 0 {
		return nil, errors.New("目录同步托管请求无效")
	}
	var totalBytes int64
	var newCount, overwriteCount int
	var overwriteNames []string
	seen := make(map[string]bool, len(req.Files))
	checkBox := &FSBox{rootPath: l.dir, rollbackWorkDir: l.cfg.WorkDir}
	for _, f := range req.Files {
		if err := validateSyncRelPath(checkBox, f.RelPath); err != nil {
			return nil, fmt.Errorf("托管清单包含无效路径：%w", err)
		}
		if f.Size < 0 || !validTransferSHA(f.SHA) {
			return nil, errors.New("托管清单文件摘要无效")
		}
		if f.Policy != SyncPolicyCreateOnly && f.Policy != SyncPolicyOverwriteBackup {
			return nil, errors.New("托管清单冲突策略无效")
		}
		k := normSyncMapKey(f.RelPath)
		if seen[k] {
			return nil, errors.New("托管清单包含重复路径")
		}
		seen[k] = true
		totalBytes += f.Size
		if f.Policy == SyncPolicyOverwriteBackup {
			overwriteCount++
			overwriteNames = append(overwriteNames, f.RelPath)
		} else {
			newCount++
		}
	}

	if l.watch != nil {
		l.watch.Pause()
		defer l.watch.Resume()
	}
	ask, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	go func() {
		select {
		case <-sess.Done():
			cancel()
		case <-ask.Done():
		}
	}()

	expiresAt := time.Now().Add(leaseLifetime).Local().Format("2006-01-02 15:04:05")
	rows := []string{
		uiKV("文件规模", fmt.Sprintf("共 %d 个文件（%s） · 新增 %d / 覆盖 %d", len(req.Files), FormatBytes(totalBytes), newCount, overwriteCount)),
		uiKV("保存到", sanitizeSingleLine(l.dir)),
		uiKV("托管到期", expiresAt+" (3 小时)"),
		leaseLoginHint(),
	}
	if req.SkippedCount > 0 {
		rows = append(rows, uiKV("已免传跳过", fmt.Sprintf("%d 个同内容文件", req.SkippedCount)))
	}
	if overwriteCount > 0 {
		rows = append(rows, uiKV("覆盖保护", style(cYellow, "覆盖前将自动留底至统一回滚仓（菜单 4 可一键还原）：")))
		limit := min(len(overwriteNames), 10)
		for i := 0; i < limit; i++ {
			tag := ""
			if isSensitiveConfigFile(overwriteNames[i]) {
				tag = " " + style(cYellow+cBold, "[配置/数据库]")
			}
			rows = append(rows, "  · "+sanitizeSingleLine(overwriteNames[i])+tag)
		}
		if len(overwriteNames) > limit {
			rows = append(rows, style(cDim, fmt.Sprintf("  … 其余 %d 个覆盖项已省略", len(overwriteNames)-limit)))
		}
	}
	if len(req.SimilarNotes) > 0 {
		rows = append(rows, uiKV("相似名提醒", style(cCyan, fmt.Sprintf("目标目录存在 %d 组相似文件：", len(req.SimilarNotes)))))
		limit := min(len(req.SimilarNotes), 6)
		for i := 0; i < limit; i++ {
			n := req.SimilarNotes[i]
			var parts []string
			for _, m := range n.Matches {
				parts = append(parts, fmt.Sprintf("%s(%s)", sanitizeSingleLine(m.Name), formatSimilarReasonLabel(m.Reason)))
			}
			rows = append(rows, fmt.Sprintf("  · %s ↔ %s", sanitizeSingleLine(n.RelPath), strings.Join(parts, "/")))
		}
	}
	uiBlank()
	uiCard("请求三小时目录同步托管", cYellow, rows)

	n, err := promptChoice(ask, []string{"1  同意托管本次目录同步", "0  拒绝本次请求"}, 1)
	if err != nil || n != 1 || ask.Err() != nil {
		return nil, errors.New("接收端未同意目录同步托管")
	}

	key, err := NewInviteKey()
	if err != nil {
		return nil, err
	}
	grant := leaseGrant{ID: newRandomClientID(), Key: key.Raw, Created: time.Now().UTC()}
	l.pending = &fileLease{
		leaseGrant: grant,
		Send:       false,
		Path:       l.dir,
		Work:       l.cfg.WorkDir,
		RelayURL:   l.cfg.RelayURL,
		IsDir:      true,
		SyncID:     req.SyncID,
		WrapRoot:   req.WrapRoot,
		Files:      req.Files,
	}
	l.peer = sess
	l.store = s
	return grant, nil
}

var (
	errLeaseCanceled      = errors.New("已解除本机托管，保留断点")
	errLeaseSourceChanged = errors.New("源文件已改变，停止托管，请重新配对")
)

func leaseEntryLocalPath(t fileLease, relPath string) string {
	st, err := os.Stat(t.Path)
	if err == nil && !st.IsDir() {
		return t.Path
	}
	relNative := filepath.FromSlash(relPath)
	if t.WrapRoot {
		baseName := filepath.Base(filepath.Clean(t.Path))
		prefix := baseName + string(filepath.Separator)
		if strings.HasPrefix(relNative, prefix) {
			relNative = strings.TrimPrefix(relNative, prefix)
		}
	}
	return filepath.Join(t.Path, relNative)
}

func verifyDirLeaseSources(ctx context.Context, t fileLease) error {
	for _, entry := range t.Files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lp := leaseEntryLocalPath(t, entry.RelPath)
		f, err := os.Open(lp)
		if err != nil {
			return fmt.Errorf("%w（%s：%v）", errLeaseSourceChanged, entry.RelPath, err)
		}
		st, sErr := f.Stat()
		if sErr != nil || !st.Mode().IsRegular() || st.Size() != entry.Size {
			_ = f.Close()
			return fmt.Errorf("%w（%s）", errLeaseSourceChanged, entry.RelPath)
		}
		h, hErr := hashDownloadFile(ctx, nil, io.LimitReader(f, entry.Size))
		_ = f.Close()
		if hErr != nil {
			return hErr
		}
		if !stringsEqualFoldHex(h, entry.SHA) {
			return fmt.Errorf("%w（%s）", errLeaseSourceChanged, entry.RelPath)
		}
	}
	return nil
}

func isNonRecoverableLeaseErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errLeaseCanceled) || errors.Is(err, errLeaseSourceChanged) ||
		errors.Is(err, ErrTransferReconnectDenied) || errors.Is(err, errAssistWorkDirProtected) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "接收目录已改变") ||
		strings.Contains(msg, "本机文件在预览后发生变化") ||
		strings.Contains(msg, "读取本地文件")
}

func leaseAuditLabel(t fileLease) string {
	if t.IsDir {
		return fmt.Sprintf("dir(%s:%d)", filepath.Base(t.Path), len(t.Files))
	}
	return t.File.Name
}

func (s leaseStore) run(parent context.Context, cfg RuntimePaths, audit *AuditLogger, t fileLease, fresh bool) error {
	if !s.current(t.ID) {
		return errors.Join(errors.New("托管记录不可用或已过期"), s.clear())
	}
	if cfg.RelayURL == "" && t.RelayURL != "" {
		cfg.RelayURL = t.RelayURL
	}
	showLease(t, "三小时临时托管")
	if !hasLeaseLogin(s.startup) {
		uiLine("前台托管 · 无自动登录项，重启后请打开程序选择 3 → 1 继续。")
	}
	if t.IsDir {
		uiLine("仅限本批同步文件 · 输入 0 解除本机托管，保留断点")
	} else {
		uiLine("仅限此文件 · 输入 0 解除本机托管，保留断点")
	}
	label := leaseAuditLabel(t)
	audit.Record("Transfer", "lease_start", label, t.expires().String(), true, nil)

	deadline, release := context.WithDeadline(parent, t.expires())
	defer release()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	marker := s.file + "." + t.ID + ".cancel"
	check := func() bool {
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) || !s.current(t.ID) {
			cancel(errLeaseCanceled)
			return false
		}
		return true
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for check() {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	watch := newExitWatchController(ctx, func(cmd string) bool {
		if cmd == "exit" {
			cancel(errLeaseCanceled)
			return true
		}
		return false
	})

	var err error
	sourceChecked := fresh
	backoff := 3 * time.Second

retryLoop:
	for check() {
		if t.Send {
			if !sourceChecked {
				if t.IsDir {
					uiLine("校验待同步目录源文件，确认没有被修改…")
					err = verifyDirLeaseSources(ctx, t)
				} else {
					uiLine("校验待发送文件，确认没有被替换…")
					var file leaseFile
					file, err = describeLeaseFile(ctx, t.Path)
					if err == nil && file != t.File {
						err = errLeaseSourceChanged
					}
				}
				if err == nil {
					sourceChecked = true
				}
			}
			if err == nil {
				ref := newTransferRef(ctx, cfg, InviteKey{Raw: t.Key}, t.ID)
				if t.IsDir {
					err = sendDirLease(ctx, cfg, audit, ref, &t)
				} else {
					err = sendDedicated(ctx, audit, ref, t.Path, &t)
				}
				if cur := ref.Session(); cur != nil {
					cur.CloseGracefully("结束临时托管")
				}
			}
		} else {
			err = receiveLease(ctx, cfg, audit, t)
		}

		if err == nil {
			break retryLoop
		}
		if parent.Err() != nil || errors.Is(context.Cause(ctx), errLeaseCanceled) || !time.Now().Before(t.expires()) || isNonRecoverableLeaseErr(err) {
			break retryLoop
		}

		uiLine(style(cYellow, fmt.Sprintf("  ⚠ 托管通道出现可恢复抖动（%s），%s 后自动重试（保留三小时托管）…", sanitizeSingleLine(err.Error()), backoff)))
		select {
		case <-ctx.Done():
			break retryLoop
		case <-time.After(backoff):
		}
		if ctx.Err() != nil {
			break retryLoop
		}
		err = nil
		if backoff < 20*time.Second {
			backoff *= 2
			if backoff > 20*time.Second {
				backoff = 20 * time.Second
			}
		}
	}
	if !check() && err == nil {
		err = errLeaseCanceled
	}

	watch.Pause()
	cause := context.Cause(ctx)
	cancel(nil)
	<-finished

	// 系统关机或终端被关闭：保留本机登录项。显式取消、到期和不可恢复篡改则立即清理。
	if parent.Err() != nil && err != nil && t.expires().After(time.Now()) && !errors.Is(cause, errLeaseCanceled) {
		return parent.Err()
	}
	if err != nil && !time.Now().Before(t.expires()) {
		err = errors.New("三小时托管已到期，未完成分块保留，可重新配对")
	} else if errors.Is(cause, errLeaseCanceled) {
		err = errLeaseCanceled
	}
	audit.Record("Transfer", "lease_end", label, fmt.Sprint(err), err == nil, nil)
	return errors.Join(err, s.clear(), removeLeaseFile(marker))
}

func ackLeaseFinished(ctx context.Context, ref *SessionRef, leaseID string) {
	if ref == nil || leaseID == "" {
		return
	}
	for i := 0; i < 3; i++ {
		if ctx.Err() != nil {
			return
		}
		sess := ref.Session()
		if sess == nil || isSessionClosed(sess) {
			var err error
			sess, _, err = ref.AcquireForTransfer(ctx, i)
			if err != nil {
				sess = nil
			}
		}
		if sess != nil {
			var ack bool
			if err := sess.CallContext(ctx, "transfer.finished", leaseID, &ack, 5*time.Second, nil); err == nil && ack {
				return
			} else if err != nil && uploadRPCNeedsReconnect(sess, err) {
				go sess.ForceClose(err)
			}
		}
		if i < 2 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(800 * time.Millisecond):
			}
		}
	}
}

func sendDirLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, ref *SessionRef, t *fileLease) error {
	t0 := time.Now()
	noteFn := func(msg string) {
		fmt.Println()
		uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(msg)))
	}

	taskPath := syncTaskFilePath(cfg.WorkDir, t.SyncID)
	task, _ := loadSyncTaskState(taskPath)
	doneMap := make(map[string]bool)
	if task != nil && task.SyncID == t.SyncID {
		for _, it := range task.Items {
			if it.Done {
				doneMap[normSyncMapKey(it.RelPath)] = true
			}
		}
	}

	task = &persistedSyncTask{
		SyncID:     t.SyncID,
		SourcePath: t.Path,
		WrapRoot:   t.WrapRoot,
		Approved:   true,
		CreatedAt:  t.Created,
		Items:      make([]persistedSyncItem, 0, len(t.Files)),
	}
	for _, entry := range t.Files {
		task.Items = append(task.Items, persistedSyncItem{
			RelPath:   entry.RelPath,
			LocalPath: leaseEntryLocalPath(*t, entry.RelPath),
			Size:      entry.Size,
			Mode:      entry.Mode,
			SHA:       entry.SHA,
			Policy:    entry.Policy,
			Done:      doneMap[normSyncMapKey(entry.RelPath)],
		})
	}
	saveSyncTaskState(taskPath, task)

	stats, err := executeSyncTaskItems(ctx, audit, ref, task, taskPath, 0, t.expires(), false, noteFn)
	if err != nil {
		return err
	}

	var finishRep SyncFinishReply
	_ = callSyncRPCWithReconnect(ctx, ref, "transfer.sync_finish", SyncFinishReq{
		SyncID:       t.SyncID,
		AddedCount:   stats.AddedCount,
		UpdatedCount: stats.UpdatedCount,
		SkippedCount: stats.SkippedCount,
		FailedCount:  stats.FailedCount,
		TotalBytes:   stats.TransferredBytes,
	}, &finishRep, 15*time.Second, noteFn)

	ackLeaseFinished(ctx, ref, t.ID)
	task.Finished = stats.FailedCount == 0 && !stats.Aborted
	saveSyncTaskState(taskPath, task)

	cost := time.Since(t0).Round(100 * time.Millisecond)
	renderSyncFinalReport(stats, 0, cost, finishRep.RollbackID)
	return nil
}

type leaseReceiver struct {
	task         fileLease
	ctx          context.Context
	mu           sync.Mutex
	committed    bool
	done         chan struct{}
	syncMgr      *SyncManager
	entries      map[string]leaseSyncEntry
	activeTIDs   map[[16]byte]string
	doneFiles    map[string]bool
	syncFinished bool
}

func (l *leaseReceiver) initDirMapsLocked() {
	if l.entries != nil {
		return
	}
	l.entries = make(map[string]leaseSyncEntry, len(l.task.Files))
	for _, e := range l.task.Files {
		l.entries[normSyncMapKey(e.RelPath)] = e
	}
	l.activeTIDs = make(map[[16]byte]string)
	l.doneFiles = make(map[string]bool)
}

func (l *leaseReceiver) active() bool {
	return l.ctx.Err() == nil && time.Now().Before(l.task.expires())
}

func (l *leaseReceiver) allowChunk(tid [16]byte) bool {
	if !l.active() {
		return false
	}
	if !l.task.IsDir {
		return tid == l.task.File.TID
	}
	l.mu.Lock()
	_, ok := l.activeTIDs[tid]
	l.mu.Unlock()
	return ok
}

func (l *leaseReceiver) rpc(ctx context.Context, sess *MuxSession, r *TransferReceiver, method string, body json.RawMessage) (any, error) {
	return l.rpcWithSync(ctx, sess, r, l.syncMgr, method, body)
}

func (l *leaseReceiver) rpcWithSync(ctx context.Context, sess *MuxSession, r *TransferReceiver, syncMgr *SyncManager, method string, body json.RawMessage) (any, error) {
	t := l.task
	if t.IsDir {
		return l.rpcDirSync(ctx, sess, r, syncMgr, method, body)
	}
	f := t.File
	denied := errors.New("本通道仅限已确认的单文件托管任务")
	if !l.active() {
		return nil, denied
	}
	if method == "transfer.heartbeat" {
		var q TransferHeartbeatReq
		if json.Unmarshal(body, &q) != nil || q.TransferID != f.TID {
			return nil, denied
		}
		return map[string]bool{"ok": true}, r.HandleHeartbeat(sess, q)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active() {
		return nil, denied
	}
	switch method {
	case "transfer.init":
		var q TransferInitReq
		if json.Unmarshal(body, &q) != nil || q.FileName != f.Name || q.TransferID != f.TID || q.Fingerprint != f.Fingerprint || q.FileSize != f.Size || q.CommitSHA != f.SHA || q.DestRelPath != "" || q.TargetSHA != "" {
			return nil, denied
		}
		// 接收端可能在提交后、发送端收到回执前重启。仅在整文件一致时补回执。
		if st, err := r.box.lockedRoot.Lstat(f.Name); err == nil {
			if !st.Mode().IsRegular() || st.Size() != f.Size {
				return nil, errors.New("接收目录已有同名文件，未覆盖")
			}
			file, err := r.box.lockedRoot.Open(f.Name)
			if err != nil {
				return nil, err
			}
			defer file.Close()
			h, err := hashDownloadFile(ctx, sess.Done(), withHashProgress(file, f.Size, "核对已接收文件 SHA-256", uiLine))
			if err != nil {
				return nil, err
			}
			if h != f.SHA {
				return nil, errors.New("同名文件内容不同，未覆盖")
			}
			l.committed = true
			return TransferInitReply{TransferID: f.TID, Committed: &TransferCommitReply{SavedPath: f.Name, VerifiedSHA: h, Size: f.Size}}, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		q.FileMode = 0600
		return r.HandleInitWithSession(sess, q)
	case "transfer.commit":
		var q TransferCommitReq
		if json.Unmarshal(body, &q) != nil || q.TransferID != f.TID || q.TotalSHA256 != f.SHA {
			return nil, denied
		}
		if _, err := r.box.lockedRoot.Lstat(f.Name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("保存目标发生变化，已停止提交")
		}
		reply, err := r.HandleCommitWithContext(ctx, sess, q)
		if err == nil {
			l.committed = true
		}
		return reply, err
	case "transfer.finished":
		var id string
		if json.Unmarshal(body, &id) != nil || id != t.ID || !l.committed {
			return nil, denied
		}
		select {
		case <-l.done:
		default:
			close(l.done)
		}
		return true, nil
	}
	return nil, denied
}

func (l *leaseReceiver) reconcileDiskDoneLocked(ctx context.Context, root *os.Root) {
	if root == nil {
		return
	}
	var abortDone <-chan struct{}
	if l.ctx != nil {
		abortDone = l.ctx.Done()
	}
	for key, entry := range l.entries {
		if l.doneFiles[key] {
			continue
		}
		nativeRel := filepath.FromSlash(entry.RelPath)
		if err := checkProjectParents(root, nativeRel, false); err != nil {
			continue
		}
		st, err := root.Lstat(nativeRel)
		if err != nil || !st.Mode().IsRegular() || st.Size() != entry.Size {
			continue
		}
		f, err := root.Open(nativeRel)
		if err != nil {
			continue
		}
		h, hErr := hashDownloadFile(ctx, abortDone, io.LimitReader(f, entry.Size))
		_ = f.Close()
		if hErr == nil && stringsEqualFoldHex(h, entry.SHA) {
			l.doneFiles[key] = true
		}
	}
}

func (l *leaseReceiver) rpcDirSync(ctx context.Context, sess *MuxSession, r *TransferReceiver, syncMgr *SyncManager, method string, body json.RawMessage) (any, error) {
	t := l.task
	denied := errors.New("本通道仅限已确认的目录同步托管任务")
	if !l.active() {
		return nil, denied
	}
	if syncMgr == nil {
		syncMgr = l.syncMgr
	}
	if method == "transfer.heartbeat" {
		var q TransferHeartbeatReq
		if json.Unmarshal(body, &q) != nil {
			return nil, denied
		}
		l.mu.Lock()
		l.initDirMapsLocked()
		_, ok := l.activeTIDs[q.TransferID]
		l.mu.Unlock()
		if !ok {
			return nil, denied
		}
		return map[string]bool{"ok": true}, r.HandleHeartbeat(sess, q)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active() {
		return nil, denied
	}
	l.initDirMapsLocked()

	switch method {
	case "transfer.init":
		var q TransferInitReq
		if json.Unmarshal(body, &q) != nil || q.TargetSHA != "" || q.SyncID != t.SyncID {
			return nil, denied
		}
		dest := strings.TrimSpace(q.DestRelPath)
		if dest == "" {
			dest = q.FileName
		}
		key := normSyncMapKey(dest)
		entry, ok := l.entries[key]
		if !ok || q.FileSize != entry.Size || q.ConflictPolicy != entry.Policy || filepath.Base(filepath.FromSlash(entry.RelPath)) != q.FileName {
			return nil, denied
		}
		if q.CommitSHA != "" && !stringsEqualFoldHex(q.CommitSHA, entry.SHA) {
			return nil, denied
		}

		nativeFinal := filepath.FromSlash(entry.RelPath)
		if st, err := r.box.lockedRoot.Lstat(nativeFinal); err == nil {
			if !st.Mode().IsRegular() {
				return nil, errors.New("接收目录已有同名非普通文件，未覆盖")
			}
			if st.Size() == entry.Size {
				file, err := r.box.lockedRoot.Open(nativeFinal)
				if err != nil {
					return nil, err
				}
				var sessDone <-chan struct{}
				if sess != nil {
					sessDone = sess.Done()
				}
				h, hErr := hashDownloadFile(ctx, sessDone, withHashProgress(io.LimitReader(file, entry.Size), entry.Size, "核对已接收文件 SHA-256", uiLine))
				_ = file.Close()
				if hErr != nil {
					return nil, hErr
				}
				if stringsEqualFoldHex(h, entry.SHA) {
					l.doneFiles[key] = true
					return TransferInitReply{
						TransferID: q.TransferID,
						Committed: &TransferCommitReply{
							SavedPath:   entry.RelPath,
							VerifiedSHA: h,
							Size:        entry.Size,
						},
					}, nil
				}
			}
			if entry.Policy == SyncPolicyCreateOnly {
				return nil, errors.New("目标文件已存在，已按不覆盖策略跳过")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}

		q.DestRelPath = entry.RelPath
		if syncMgr != nil {
			if _, rbErr := syncMgr.RegisterLeaseSync(t); rbErr != nil {
				return nil, rbErr
			}
			if vErr := syncMgr.ValidateInit(q); vErr != nil {
				return nil, vErr
			}
		}
		l.activeTIDs[q.TransferID] = entry.RelPath
		return r.HandleInitWithSession(sess, q)

	case "transfer.commit":
		var q TransferCommitReq
		if json.Unmarshal(body, &q) != nil {
			return nil, denied
		}
		relPath, ok := l.activeTIDs[q.TransferID]
		if !ok {
			return nil, denied
		}
		key := normSyncMapKey(relPath)
		entry, ok := l.entries[key]
		if !ok || !stringsEqualFoldHex(q.TotalSHA256, entry.SHA) {
			return nil, denied
		}
		reply, err := r.HandleCommitWithContext(ctx, sess, q)
		if err == nil {
			l.doneFiles[key] = true
		}
		return reply, err

	case "transfer.small_batch":
		if syncMgr == nil {
			return nil, errors.New("增量同步引擎未就绪")
		}
		var req SmallBatchReq
		if json.Unmarshal(body, &req) != nil || req.SyncID != t.SyncID {
			return nil, denied
		}
		for _, it := range req.Items {
			entry, ok := l.entries[normSyncMapKey(it.RelPath)]
			if !ok || it.RelPath != entry.RelPath || it.Size != entry.Size ||
				!stringsEqualFoldHex(it.SHA256, entry.SHA) || it.ConflictPolicy != entry.Policy {
				return nil, denied
			}
		}
		if _, rbErr := syncMgr.RegisterLeaseSync(t); rbErr != nil {
			return nil, rbErr
		}
		rep, err := syncMgr.HandleSmallBatch(ctx, sess, req)
		if err == nil {
			for _, res := range rep.Results {
				if res.OK || res.Skipped {
					l.doneFiles[normSyncMapKey(res.RelPath)] = true
				}
			}
		}
		return rep, err

	case "transfer.sync_finish":
		if syncMgr == nil {
			return nil, errors.New("增量同步引擎未就绪")
		}
		var req SyncFinishReq
		if json.Unmarshal(body, &req) != nil || req.SyncID != t.SyncID {
			return nil, denied
		}
		if req.FailedCount == 0 && len(l.doneFiles) < len(l.entries) && r != nil && r.box != nil {
			l.reconcileDiskDoneLocked(ctx, r.box.lockedRoot)
		}
		if req.FailedCount == 0 && len(l.doneFiles) < len(l.entries) {
			return nil, denied
		}
		rep, err := syncMgr.HandleFinish(req)
		if err == nil {
			l.syncFinished = true
		}
		return rep, err

	case "transfer.finished":
		var id string
		if json.Unmarshal(body, &id) != nil || id != t.ID {
			return nil, denied
		}
		if !l.syncFinished && len(l.doneFiles) < len(l.entries) && r != nil && r.box != nil {
			l.reconcileDiskDoneLocked(ctx, r.box.lockedRoot)
		}
		if !l.syncFinished && len(l.doneFiles) < len(l.entries) {
			return nil, denied
		}
		select {
		case <-l.done:
		default:
			close(l.done)
		}
		return true, nil
	}
	return nil, denied
}

func receiveLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, t fileLease) error {
	box, err := openDedicatedReceiveBox(cfg.WorkDir, t.Path)
	if err != nil {
		return err
	}
	if box.rootPath != t.Path {
		box.Close()
		return errors.New("接收目录已改变，请重新配对")
	}
	run, stop := context.WithCancel(ctx)
	defer stop()
	ctrl := NewEndpointController(run, audit, nil, func(line string) { uiLine(sanitizeSingleLine(line)) })
	ctrl.PreApproveReceiveOnly(box)
	ctrl.receiver.leaseOnly = !t.IsDir
	ctrl.receiver.consoleProgress = true
	defer ctrl.Close()

	l := &leaseReceiver{
		task:    t,
		ctx:     run,
		done:    make(chan struct{}),
		syncMgr: ctrl.currentSyncManager(),
	}
	if t.IsDir {
		l.mu.Lock()
		l.initDirMapsLocked()
		l.mu.Unlock()
		if l.syncMgr != nil {
			if _, rbErr := l.syncMgr.RegisterLeaseSync(t); rbErr != nil {
				return rbErr
			}
		}
	}
	ctrl.lease = l

	ep, err := StartHostEndpoint(run, InviteKey{Raw: t.Key}, cfg.ToolsDir, nil, cfg.RelayURL)
	if err != nil {
		return err
	}
	defer ep.Close()
	go func() {
		select {
		case <-run.Done():
			return
		case <-l.done:
			if sess := ctrl.ActiveSession(); sess != nil {
				select {
				case <-sess.Done():
				case <-run.Done():
				case <-time.After(2 * time.Second):
				}
			}
			stop()
		}
	}()
	uiLine("等待本次托管的发送方连接…")
	for {
		sess, err := ep.AcceptSession(run)
		if err != nil {
			select {
			case <-l.done:
				uiLine("文件已校验并落盘，托管结束。")
				return nil
			default:
				return err
			}
		}
		ctrl.BindSession(sess, nil)
	}
}
