package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"remoteassist/internal/term"
)

func projectPeerID(key InviteKey, scope string) string {
	h := sha256.New()
	h.Write([]byte("remoteassist/project/v1\x00"))
	h.Write(key.Raw)
	h.Write([]byte(scope))
	return hex.EncodeToString(h.Sum(nil))
}

func checkProjectSession(sess *MuxSession, peerID string) error {
	if !sess.PeerHasCap(CapUploadGuardV1) || !sess.PeerHasCap(CapTarV1) {
		return errors.New("请更新对端程序以启用代码协助")
	}
	if sess.projectPeerID == "" || (peerID != "" && sess.projectPeerID != peerID) {
		return fmt.Errorf("远端授权范围与拉取时不同：%w", ErrTransferReconnectDenied)
	}
	return nil
}

func projectContentDir(workspaceDir, remoteDir string) string {
	name := path.Base(path.Clean(remoteDir))
	if validateProjectPath(name) != nil {
		name = "files"
	}
	return filepath.Join(workspaceDir, "src", name)
}

type projectPullResult struct {
	WorkspaceID  string `json:"workspace_id"`
	RemoteDir    string `json:"remote_dir"`
	LocalDir     string `json:"local_dir"`
	FileCount    int    `json:"file_count"`
	ArchiveBytes int64  `json:"archive_bytes"`
	LauncherPath string `json:"launcher_path,omitempty"`
}

func createProjectStore(workDir string, sess *MuxSession) (string, error) {
	store := filepath.Join(workDir, "projects", sess.projectPeerID)
	return store, os.MkdirAll(store, 0700)
}

func runProjectMenu(ctx context.Context, ref *SessionRef, workDir, currentDir, pullDir string, audit *AuditLogger) error {
	sess, _, err := ref.AcquireForTransfer(ctx, 0)
	if err != nil {
		return err
	}
	if err := checkProjectSession(sess, ""); err != nil {
		return err
	}
	store, err := createProjectStore(workDir, sess)
	if err != nil {
		return err
	}
	if pullDir == "" {
		rows := []string{"1  拉取当前远端目录  " + style(cCyan, sanitizeSingleLine(currentDir))}
		var workspaces []string
		entries, err := os.ReadDir(store)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			workspace := filepath.Join(store, entry.Name())
			baseline, err := loadProjectSnapshot(workspace)
			if err == nil && baseline.PeerID == sess.projectPeerID {
				workspaces = append(workspaces, workspace)
				rows = append(rows, fmt.Sprintf("%d  继续编辑 %s  %s", len(rows)+1,
					style(cGreen, sanitizeSingleLine(baseline.RemoteDir)),
					style(cDim, "["+entry.Name()+"]")))
			}
		}
		uiBlank()
		uiCard("代码协助工作区", cCyan, []string{
			"将远端项目拉取至本机副本编辑，回传前自动逐文件核对远端基准 SHA-256 防覆盖冲突。",
		})
		uiBlank()
		choice, err := promptChoice(ctx, append(rows, "0  返回操控台"), len(rows))
		if err != nil || choice == 0 {
			return err
		}
		if choice > 1 {
			return projectWorkspaceMenu(ctx, ref, workspaces[choice-2], sess.projectPeerID, audit)
		}
		pullDir = currentDir
	}
	uiLine(style(cDim, "⟳ 正在拉取远端项目 "+sanitizeSingleLine(pullDir)+" ..."))
	result, err := pullProject(ctx, sess, store, pullDir, audit)
	if err != nil {
		return err
	}
	uiLine(style(cGreen, fmt.Sprintf("✓ 已拉取 %d 个文件（归档 %s）", result.FileCount, FormatBytes(result.ArchiveBytes))))
	uiLine(style(cDim, "本机副本路径: "+sanitizeSingleLine(result.LocalDir)))
	return projectWorkspaceMenu(ctx, ref, filepath.Join(store, result.WorkspaceID), sess.projectPeerID, audit)
}

func pullProject(ctx context.Context, sess *MuxSession, store, remoteDir string, audit *AuditLogger) (projectPullResult, error) {
	if strings.TrimSpace(remoteDir) != remoteDir {
		return projectPullResult{}, errors.New("远端目录名称首尾含空白，请先重命名")
	}
	storeRoot, err := os.OpenRoot(store)
	if err != nil {
		return projectPullResult{}, err
	}
	defer storeRoot.Close()
	workspace, err := os.MkdirTemp(store, "project-")
	if err != nil {
		return projectPullResult{}, err
	}
	workspaceID := filepath.Base(workspace)
	ready := false
	defer func() {
		if !ready {
			_ = storeRoot.RemoveAll(workspaceID)
		}
	}()
	localDir := projectContentDir(workspace, remoteDir)
	transfer, err := downloadDirectoryTarGz(ctx, sess, remoteDir, localDir, true)
	if err != nil {
		return projectPullResult{}, err
	}
	baseline := &projectSnapshot{RemoteDir: transfer.RemoteDir, PeerID: sess.projectPeerID}
	if err := baseline.seed(ctx, localDir); err != nil {
		return projectPullResult{}, err
	}
	if len(baseline.Files) != transfer.FileCount {
		return projectPullResult{}, errors.New("解包文件与本机快照数量不一致")
	}
	if err := baseline.save(workspace); err != nil {
		return projectPullResult{}, err
	}
	ready = true
	audit.Record("A", "project.pull", remoteDir, fmt.Sprintf("files=%d", transfer.FileCount), true, nil)
	return projectPullResult{
		WorkspaceID:  workspaceID,
		RemoteDir:    transfer.RemoteDir,
		LocalDir:     localDir,
		FileCount:    transfer.FileCount,
		ArchiveBytes: transfer.ArchiveBytes,
	}, nil
}

func projectWorkspaceMenu(ctx context.Context, ref *SessionRef, workspace, peerID string, audit *AuditLogger) error {
	baseline, err := loadProjectSnapshot(workspace)
	if err != nil {
		return err
	}
	if baseline.PeerID != peerID {
		return errors.New("此工作副本属于另一配对或授权范围")
	}
	localDir := projectContentDir(workspace, baseline.RemoteDir)
	for {
		uiBlank()
		uiCard("本地工作副本", cCyan, []string{
			uiKV("远端项目", style(cCyan, sanitizeSingleLine(baseline.RemoteDir))),
			uiKV("本机路径", sanitizeSingleLine(localDir)),
		})
		uiBlank()
		choice, err := promptChoice(ctx, []string{
			"1  使用本机编辑器 / IDE 打开项目（自动适配本机环境）",
			"2  预览并回传本地变更（自动核验远端 SHA-256 防冲突）",
			"3  开启保存自动同步（Ctrl+S 增量回传 · 回车随时停止）",
			"4  清理删除此本机副本",
			"0  返回",
		}, 4)
		if err != nil || choice == 0 {
			return err
		}
		switch choice {
		case 1:
			err = launchProjectUI(ctx, localDir)
		case 2, 3:
			var updated *projectSnapshot
			updated, err = loadProjectSnapshot(workspace)
			if err == nil && (updated.PeerID != peerID || updated.RemoteDir != baseline.RemoteDir) {
				err = errors.New("本机副本的配对或远端目录已改变，请重新打开")
			}
			if err == nil {
				if choice == 2 {
					err = previewProjectPush(ctx, ref, workspace, localDir, updated, audit)
				} else {
					err = watchProjectChanges(ctx, ref, workspace, localDir, updated, audit)
				}
			}
		case 4:
			confirm, cErr := promptText(ctx, "确认删除此本机工作副本吗？（不会影响远端文件，输入 YES 确认）")
			if cErr != nil {
				return cErr
			}
			if strings.EqualFold(confirm, "YES") {
				if rErr := os.RemoveAll(workspace); rErr != nil {
					err = rErr
				} else {
					uiLine(style(cGreen, "✓ 已清理本机工作副本。"))
					return nil
				}
			}
		}
		if err != nil && ctx.Err() == nil {
			uiLine(style(cRed, "✗ "+sanitizeSingleLine(err.Error())))
		}
	}
}

func launchProjectUI(ctx context.Context, localDir string) error {
	ides, err := detectProjectIDEs(localDir)
	if err != nil {
		return err
	}
	if len(ides) == 0 {
		return errors.New("未识别到可打开的 IDE 项目")
	}
	choice := 1
	if len(ides) > 1 {
		rows := make([]string, 0, len(ides)+1)
		for i, ide := range ides {
			rows = append(rows, fmt.Sprintf("%d  %s", i+1, sanitizeSingleLine(ide.Name)))
		}
		choice, err = promptChoice(ctx, append(rows, "0  返回"), len(ides))
		if err != nil || choice == 0 {
			return err
		}
	}
	if err := ides[choice-1].open(); err != nil {
		return err
	}
	uiLine(style(cGreen, "✓ 已请求启动 "+sanitizeSingleLine(ides[choice-1].Name)))
	return nil
}

func previewProjectPush(ctx context.Context, ref *SessionRef, workspace, localDir string, baseline *projectSnapshot, audit *AuditLogger) error {
	changes, err := baseline.changes(ctx, localDir)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		uiLine(style(cDim, "当前没有检测到本地文件变更。"))
		return nil
	}
	uiBlank()
	for _, change := range changes {
		tag := badge(cYellow, "修改")
		switch {
		case change.NewSHA256 == "":
			tag = badge(cRed, "删除")
		case change.OldSHA256 == "":
			tag = badge(cGreen, "新增")
		}
		uiLine(tag + "  " + sanitizeSingleLine(change.Path))
	}
	uiBlank()
	confirm, err := promptText(ctx, fmt.Sprintf("确认向远端 %s 回传以上 %d 项变更吗？（输入 YES 确认）", sanitizeSingleLine(baseline.RemoteDir), len(changes)))
	if err != nil || !strings.EqualFold(confirm, "YES") {
		return err
	}
	acquire := func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
		sess, router, err := ref.AcquireForTransfer(ctx, attempt)
		if err != nil {
			return nil, nil, err
		}
		return sess, router, checkProjectSession(sess, baseline.PeerID)
	}
	succeeded := 0
	var stopErr error
	for _, change := range changes {
		if err := ctx.Err(); err != nil {
			stopErr = err
			break
		}
		remoteFile := joinRel(strings.TrimRight(baseline.RemoteDir, "/"), change.Path)
		localFile := filepath.Join(localDir, filepath.FromSlash(change.Path))
		if change.NewSHA256 == "" {
			err = pushProjectDeletion(ctx, acquire, localFile, remoteFile, change.OldSHA256)
		} else {
			_, err = SendFileGuarded(ctx, acquire, localFile, remoteFile, change.OldSHA256, change.NewSHA256, nil, nil)
		}
		detail := ""
		if err != nil {
			detail = err.Error()
		}
		audit.Record("A", "project.push", remoteFile, detail, err == nil, nil)
		if err != nil {
			if errors.Is(err, ErrTransferReconnectDenied) {
				stopErr = err
				break
			}
			uiLine(style(cYellow, "  ⚠ "+sanitizeSingleLine(change.Path)+"  "+sanitizeSingleLine(err.Error())))
			continue
		}
		if change.NewSHA256 == "" {
			delete(baseline.Files, change.Path)
		} else {
			baseline.Files[change.Path] = change.NewSHA256
		}
		succeeded++
	}
	if succeeded > 0 {
		if err := baseline.save(workspace); err != nil {
			return fmt.Errorf("远端已应用 %d 项，保存回传记录失败：%w", succeeded, err)
		}
	}
	uiLine(style(cGreen, fmt.Sprintf("✓ 已完成回传 %d / %d 项。", succeeded, len(changes))))
	return stopErr
}

func pushProjectDeletion(ctx context.Context, acquire func(context.Context, int) (*MuxSession, *ChunkAckRouter, error), localFile, remoteFile, expected string) error {
	_, err := os.Lstat(localFile)
	if err == nil {
		return errors.New("预览后本机文件已恢复，请重新预览")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		sess, _, err := acquire(ctx, attempt)
		if err != nil {
			return err
		}
		err = sess.CallContext(ctx, "project.delete", ProjectDeleteReq{Path: remoteFile, ExpectedSHA256: expected}, nil, 2*time.Minute, nil)
		if attempt == 1 || !uploadRPCNeedsReconnect(sess, err) {
			return ProjectTransferError(err)
		}
		// 同步关闭故障会话后再进入下一轮重连，杜绝异步 ForceClose 竞态复用到旧死连接
		sess.ForceClose(err)
	}
	return errors.New("删除请求未完成")
}

func waitSleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func watchProjectChanges(ctx context.Context, ref *SessionRef, workspace, localDir string, baseline *projectSnapshot, audit *AuditLogger) error {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		_, _ = term.Shared().Prompt(watchCtx, "")
		cancelWatch()
	}()
	defer func() {
		cancelWatch()
		<-inputDone
	}()

	uiBlank()
	uiCard("保存自动同步已开启", cCyan, []string{
		"正在后台监听本地副本改动：" + sanitizeSingleLine(localDir),
		style(cDim, "在 VS Code / IDE 中按 Ctrl+S 保存文件后，将自动校验远端 SHA-256 并增量回传至 B 端。"),
		style(cYellow, "按 [回车键] 即可随时停止监听并返回工作副本菜单（本地删除文件不自动删除远端，需手动确认）。"),
	})

	acquire := func(aCtx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
		sess, router, err := ref.AcquireForTransfer(aCtx, attempt)
		if err != nil {
			return nil, nil, err
		}
		return sess, router, checkProjectSession(sess, baseline.PeerID)
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	failedHashes := make(map[string]string)
	reportedDeletes := make(map[string]bool)
	lastScanError := ""
	reportScan := func(err error) {
		if watchCtx.Err() != nil {
			return
		}
		if err != nil {
			if msg := err.Error(); msg != lastScanError {
				lastScanError = msg
				uiLine(style(cYellow, "⚠ 项目同步暂停："+sanitizeSingleLine(msg)))
			}
		} else if lastScanError != "" {
			lastScanError = ""
			uiLine(style(cGreen, "✓ 项目扫描已恢复，继续同步。"))
		}
	}

	for {
		select {
		case <-watchCtx.Done():
			uiLine(style(cDim, "已退出保存自动同步监听。"))
			return nil
		case <-ticker.C:
			changes, err := baseline.changes(watchCtx, localDir)
			reportScan(err)
			if err != nil {
				if watchCtx.Err() != nil {
					uiLine(style(cDim, "已退出保存自动同步监听。"))
					return nil
				}
				continue
			}
			pending := false
			for _, c := range changes {
				if c.NewSHA256 == "" {
					if !reportedDeletes[c.Path] {
						reportedDeletes[c.Path] = true
						uiLine(style(cDim, fmt.Sprintf("  [%s] 检测到本地删除 %s（自动模式不删远端；退回菜单选 2 可手动确认）", time.Now().Format("15:04:05"), sanitizeSingleLine(c.Path))))
					}
					continue
				}
				delete(reportedDeletes, c.Path)
				if failedHashes[c.Path] != c.NewSHA256 {
					pending = true
				}
			}
			if !pending {
				continue
			}
			// 防抖：等待编辑器原子重命名写入彻底落盘稳定
			if !waitSleepWithContext(watchCtx, 250*time.Millisecond) {
				uiLine(style(cDim, "已退出保存自动同步监听。"))
				return nil
			}
			changes, err = baseline.changes(watchCtx, localDir)
			reportScan(err)
			if err != nil {
				continue
			}
			pushed := 0
			for _, change := range changes {
				if watchCtx.Err() != nil {
					uiLine(style(cDim, "已退出保存自动同步监听。"))
					return nil
				}
				if change.NewSHA256 == "" {
					continue
				}
				if failedHashes[change.Path] == change.NewSHA256 {
					continue
				}
				remoteFile := joinRel(strings.TrimRight(baseline.RemoteDir, "/"), change.Path)
				localFile := filepath.Join(localDir, filepath.FromSlash(change.Path))
				_, pErr := SendFileGuarded(watchCtx, acquire, localFile, remoteFile, change.OldSHA256, change.NewSHA256, nil, nil)
				detail := ""
				if pErr != nil {
					detail = pErr.Error()
				}
				audit.Record("A", "project.watch_push", remoteFile, detail, pErr == nil, nil)
				if pErr != nil {
					if errors.Is(pErr, ErrTransferReconnectDenied) {
						return pErr
					}
					if watchCtx.Err() == nil {
						failedHashes[change.Path] = change.NewSHA256
						uiLine(style(cYellow, fmt.Sprintf("  [%s] ⚠ 同步跳过 %s: %s", time.Now().Format("15:04:05"), sanitizeSingleLine(change.Path), sanitizeSingleLine(pErr.Error()))))
					}
					continue
				}
				delete(failedHashes, change.Path)
				baseline.Files[change.Path] = change.NewSHA256
				pushed++
				uiLine(style(cGreen, fmt.Sprintf("  [%s] ✓ 已自动同步 %s", time.Now().Format("15:04:05"), sanitizeSingleLine(change.Path))))
			}
			if pushed > 0 {
				if sErr := baseline.save(workspace); sErr != nil {
					uiLine(style(cYellow, "  ⚠ 远端已同步，但保存本地 baseline.json 失败："+sanitizeSingleLine(sErr.Error())))
				}
			}
		}
	}
}

func hashLocalFileSHA256(filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isRemoteMissingError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, os.ErrNotExist) ||
		strings.Contains(msg, "不存在") ||
		strings.Contains(msg, "not exist") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "cannot find")
}

func runSingleFileEditUI(ctx context.Context, ref *SessionRef, workDir, remotePath string, audit *AuditLogger) error {
	remotePath = CleanUserPath(remotePath)
	if remotePath == "" || remotePath == "." || remotePath == "/" {
		return errors.New("请指定具体的文件路径（如需编辑整个文件夹请使用 project）")
	}

	tmpBase := filepath.Join(workDir, "tmp")
	_ = os.MkdirAll(tmpBase, 0755)
	editDir, err := os.MkdirTemp(tmpBase, "edit-*")
	if err != nil {
		return err
	}

	fileName := path.Base(strings.ReplaceAll(remotePath, "\\", "/"))
	if fileName == "" || fileName == "." || fileName == "/" {
		fileName = "edited.txt"
	}
	localFile := filepath.Join(editDir, fileName)
	pushFailed := false
	var cleanSHA string // 下载基线或最后一次确认写入的内容
	if !filepath.IsLocal(fileName) || fileName == ".." {
		localFile = filepath.Join(editDir, "edited.txt")
	}
	defer func() {
		sha, err := hashLocalFileSHA256(localFile)
		if !pushFailed && ((err == nil && cleanSHA != "" && sha == cleanSHA) || (cleanSHA == "" && errors.Is(err, os.ErrNotExist))) {
			if err := os.RemoveAll(editDir); err == nil {
				return
			}
		}
		uiLine(style(cYellow, "⚠ 未清理编辑副本（未同步或无法确认状态）："+sanitizeSingleLine(editDir)))
	}()

	var probe ReadReply
	probeErr := callIdempotentWithReconnect(ctx, ref, "fs.read", map[string]any{
		"path":      remotePath,
		"offset":    0,
		"length":    1,
		"utf8_safe": true,
	}, &probe, 15*time.Second, nil)

	isNewFile := false
	baseSHA := ""

	if probeErr != nil {
		low := strings.ToLower(probeErr.Error())
		if strings.Contains(low, "目录") || strings.Contains(low, "directory") {
			return fmt.Errorf("目标 %s 是一个文件夹，请改用 `project %s` 拉取整个项目", sanitizeSingleLine(remotePath), sanitizeSingleLine(remotePath))
		}
		if !isRemoteMissingError(probeErr) {
			return probeErr
		}
		ans, pErr := promptText(ctx, fmt.Sprintf("远端不存在 %s，是否在本机新建空白文件并在保存后回传？[Y/n]", sanitizeSingleLine(remotePath)))
		if pErr != nil {
			return pErr
		}
		if strings.EqualFold(ans, "n") || strings.EqualFold(ans, "no") {
			return nil
		}
		if wErr := os.WriteFile(localFile, nil, 0600); wErr != nil {
			return wErr
		}
		isNewFile = true
		cleanSHA = fmt.Sprintf("%x", sha256.Sum256(nil))
	} else {
		if probe.Size > 32<<20 {
			ans, pErr := promptText(ctx, fmt.Sprintf("远端文件体积较大 (%s)，确认拉取至本机编辑器打开吗？[y/N]", FormatBytes(probe.Size)))
			if pErr != nil {
				return pErr
			}
			if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
				return nil
			}
		}
		uiLine(style(cDim, "⟳ 正在拉取单文件至本机临时编辑区: "+sanitizeSingleLine(remotePath)))
		saved, dErr := DownloadRemoteFileResilient(ctx, func(connectCtx context.Context, attempt int) (*MuxSession, error) {
			transferSess, _, connectErr := ref.AcquireForTransfer(connectCtx, attempt)
			return transferSess, connectErr
		}, remotePath, localFile, nil)
		if dErr != nil {
			return dErr
		}
		localFile = saved
		baseSHA, err = hashLocalFileSHA256(localFile)
		if err != nil {
			return err
		}
	}

	if !isNewFile {
		cleanSHA = baseSHA
	}
	activeEditor, _, openErr := selectAndOpenLocalFileEditor(ctx, workDir, localFile, false)
	if openErr != nil {
		return openErr
	}

	pushOnce := func(ctx context.Context, force bool) (changed bool, retErr error) {
		defer func() {
			if retErr != nil {
				pushFailed = true
			} else if changed {
				pushFailed = false
			}
		}()
		curSHA, hErr := hashLocalFileSHA256(localFile)
		if hErr != nil {
			return false, hErr
		}
		if !isNewFile && curSHA == baseSHA && !force {
			return false, nil
		}
		sess := ref.Session()
		if !force && sess != nil && !sess.PeerHasCap(CapUploadGuardV1) {
			return false, errors.New("对端不支持 SHA-256 乐观锁，未回传；请升级对端或明确使用 force")
		}
		useGuarded := !force
		var pushErr error
		var savedSHA string
		if useGuarded {
			var rep TransferCommitReply
			rep, pushErr = SendFileGuarded(ctx, ref.AcquireForTransfer, localFile, remotePath, baseSHA, curSHA, nil, nil)
			savedSHA = rep.VerifiedSHA
		} else {
			var rep TransferCommitReply
			rep, pushErr = SendFileResilient(ctx, ref.AcquireForTransfer, localFile, remotePath, nil, nil)
			savedSHA = rep.VerifiedSHA
		}
		if savedSHA == "" {
			savedSHA = curSHA
		}
		detail := "guard=true"
		if force {
			detail = "force=true"
		}
		if pushErr != nil {
			detail += " | " + pushErr.Error()
		}
		audit.Record("A", "edit.push", remotePath, detail, pushErr == nil, nil)
		if pushErr != nil {
			return false, pushErr
		}
		baseSHA = savedSHA
		cleanSHA = savedSHA
		isNewFile = false
		return true, nil
	}

	con := term.Shared()
	for {
		uiBlank()
		ans, pErr := con.Prompt(ctx, style(cCyan, "  [回车] 覆盖回传  │  [w] 自动同步  │  [o] 重开  │  [c] 换编辑器/默认  │  [q] 退出: "))
		if pErr != nil {
			return pErr
		}
		cmd := strings.TrimSpace(ans)
		switch strings.ToLower(cmd) {
		case "q", "quit", "exit":
			uiLine(style(cDim, "已结束单文件编辑。"))
			return nil
		case "o", "open":
			ed, _, rErr := reopenLocalFileEditor(ctx, workDir, localFile, activeEditor)
			if rErr != nil {
				return rErr
			}
			if ed.ID != "" {
				activeEditor = ed
			}
		case "c", "change", "editor":
			ed, _, cErr := selectAndOpenLocalFileEditor(ctx, workDir, localFile, true)
			if cErr != nil {
				return cErr
			}
			if ed.ID != "" {
				activeEditor = ed
			}
		case "w", "watch":
			watchSingleFileLoop(ctx, localFile, remotePath, &baseSHA, &isNewFile, pushOnce)
		case "force":
			changed, pErr := pushOnce(ctx, true)
			if pErr != nil {
				uiLine(style(cRed, "✗ 强制覆盖失败："+sanitizeSingleLine(pErr.Error())))
			} else if changed {
				uiLine(style(cGreen, "✓ 已强制覆盖回传至远端（B 端保留回滚基线）："+sanitizeSingleLine(remotePath)))
			}
		default:
			changed, pErr := pushOnce(ctx, false)
			if pErr != nil {
				uiLine(style(cRed, "✗ 回传未成功："+sanitizeSingleLine(pErr.Error())))
				low := strings.ToLower(pErr.Error())
				if strings.Contains(low, "sha") || strings.Contains(low, "冲突") || strings.Contains(low, "修改") || strings.Contains(low, "存在") {
					uiLine(style(cYellow, "  提示：远端文件可能已被其他人修改；如确认以你当前版本为准，可输入 force 回车强制覆盖。"))
				}
			} else if !changed {
				uiLine(style(cDim, "  （文件内容未发生变化）"))
			} else {
				uiLine(style(cGreen, "✓ 已安全覆盖回传至远端："+sanitizeSingleLine(remotePath)))
			}
		}
	}
}

func watchSingleFileLoop(ctx context.Context, localFile, remotePath string, baseSHA *string, isNewFile *bool, pushOnce func(context.Context, bool) (bool, error)) {
	watchCtx, cancelWatch := context.WithCancel(ctx)
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		_, _ = term.Shared().Prompt(watchCtx, "")
		cancelWatch()
	}()
	defer func() {
		cancelWatch()
		<-inputDone
	}()

	uiLine(style(cCyan, "  ⟳ 单文件保存自动同步已开启（按 Ctrl+S 保存即回传，按回车停止监听）..."))
	lastFailedSHA := ""
	emptySHA := fmt.Sprintf("%x", sha256.Sum256(nil))
	ticker := time.NewTicker(800 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-watchCtx.Done():
			uiLine(style(cDim, "  已退出单文件自动同步。"))
			return
		case <-ticker.C:
			curSHA, err := hashLocalFileSHA256(localFile)
			if err != nil {
				continue
			}
			if *isNewFile && curSHA == emptySHA {
				continue
			}
			if !*isNewFile && curSHA == *baseSHA {
				continue
			}
			if curSHA == lastFailedSHA {
				continue
			}
			if !waitSleepWithContext(watchCtx, 250*time.Millisecond) {
				uiLine(style(cDim, "  已退出单文件自动同步。"))
				return
			}
			curSHA2, err := hashLocalFileSHA256(localFile)
			if err != nil || (*isNewFile && curSHA2 == emptySHA) || (!*isNewFile && curSHA2 == *baseSHA) {
				continue
			}
			changed, pErr := pushOnce(watchCtx, false)
			if pErr != nil {
				if watchCtx.Err() == nil {
					lastFailedSHA = curSHA2
					uiLine(style(cYellow, fmt.Sprintf("  [%s] ⚠ 自动回传失败: %s", time.Now().Format("15:04:05"), sanitizeSingleLine(pErr.Error()))))
				}
				continue
			}
			if changed {
				lastFailedSHA = ""
				uiLine(style(cGreen, fmt.Sprintf("  [%s] ✓ 已自动覆盖回传 %s", time.Now().Format("15:04:05"), sanitizeSingleLine(remotePath))))
			}
		}
	}
}
