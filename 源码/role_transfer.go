package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// RunRoleLargeTransfer 承载选项 3「弱网文件/文件夹安全传输专线（类 rsync 增量同步）」的独立发送端与单向安全接收端。
func RunRoleLargeTransfer(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	uiBlank()
	uiCard("选项 3 · 弱网文件/文件夹安全传输专线", cMag, []string{
		"支持单文件与文件夹增量同步 · 重名与相似名预检 · 覆盖前统一回滚仓留底 · 断点续传",
	})
	uiBlank()

	store, storeErr := localLeaseStore(cfg.WorkDir)
	if storeErr == nil {
		store.prune()
		task, err := store.read()
		if err == nil && task.valid(cfg.WorkDir, time.Now()) {
			create, err := store.manage(ctx, cfg, audit, task)
			if err != nil || !create {
				return err
			}
		} else if err != nil && !os.IsNotExist(err) {
			storeErr = err
		}
	}
	for {
		role, err := promptChoice(ctx, []string{
			style(cBold+cCyan, "1") + "  我要发送大文件 / 文件夹（增量同步）",
			style(cBold+cGreen, "2") + "  我要接收文件 / 文件夹",
			style(cDim, "0") + "  返回主菜单",
		}, 2)
		if err != nil || role == 0 {
			return err
		}
		uiLine("请选择传输模式（双方选择相同模式）")
		mode, err := promptChoice(ctx, []string{
			"1  普通传输    断网自动重连，退出后停止",
			"2  三小时托管  " + leaseLoginHint(),
			"0  返回上一级",
		}, 2)
		if err != nil {
			return err
		}
		if mode == 0 {
			continue
		}
		hosted := mode == 2
		if hosted {
			if storeErr != nil {
				return fmt.Errorf("托管记录不可用，请选择普通传输：%w", storeErr)
			}
			store.prune()
			if _, err := os.Stat(store.file); !os.IsNotExist(err) {
				if err != nil {
					return err
				}
				uiLine("已有托管任务。可新建普通传输，或返回主菜单重新进入 3 解除原任务。")
				continue
			}
		}
		if role == 1 {
			return runDedicatedSender(ctx, cfg, audit, hosted)
		}
		return runDedicatedReceiver(ctx, cfg, audit, hosted)
	}
}

func runDedicatedSender(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, hosted bool) error {
	var scan *syncSourceScan
	for {
		raw, err := promptText(ctx, "请输入或拖入要发送的本地【文件】或【文件夹】路径（输入 0 返回）:")
		if err != nil {
			return err
		}
		if raw == "0" || strings.EqualFold(raw, "exit") {
			return nil
		}
		cleaned := CleanUserPath(raw)
		st, sErr := os.Lstat(cleaned)
		if sErr != nil {
			uiLine(style(cRed, "✗ 目标路径不存在或无法访问，请重新输入："+sanitizeSingleLine(cleaned)))
			continue
		}
		if st.Mode()&os.ModeSymlink != 0 {
			uiLine(style(cRed, "✗ 不支持直接发送符号链接，请指定真实文件或文件夹："+sanitizeSingleLine(cleaned)))
			continue
		}
		wrapRoot := false
		if st.IsDir() {
			var canceled bool
			wrapRoot, canceled, err = promptSyncWrapRoot(ctx, cleaned)
			if err != nil {
				return err
			}
			if canceled {
				return nil
			}
		} else if !st.Mode().IsRegular() {
			uiLine(style(cRed, "✗ 待发送目标必须是普通文件或文件夹："+sanitizeSingleLine(cleaned)))
			continue
		}
		scanned, scanErr := scanSyncSource(ctx, cleaned, wrapRoot)
		if scanErr != nil {
			uiLine(style(cRed, "✗ "+sanitizeSingleLine(scanErr.Error())))
			continue
		}
		okSize, cErr := confirmLargeSyncSize(ctx, scanned.TotalBytes)
		if cErr != nil {
			return cErr
		}
		if !okSize {
			return nil
		}
		scan = scanned
		if scan.IsDir {
			uiLine(style(cGreen, fmt.Sprintf("✓ 待发文件夹: %s（共 %d 个文件，%s）",
				sanitizeSingleLine(filepath.Base(scan.InputPath)), len(scan.Items), FormatBytes(scan.TotalBytes))))
		} else {
			uiLine(style(cGreen, fmt.Sprintf("✓ 待发文件: %s（%s）",
				sanitizeSingleLine(filepath.Base(scan.InputPath)), FormatBytes(scan.TotalBytes))))
		}
		break
	}

	var key InviteKey
	for {
		raw, err := promptText(ctx, "请输入接收方显示的 16 位接收密钥（输入 0 返回）:")
		if err != nil {
			return err
		}
		if raw == "0" || strings.EqualFold(raw, "exit") {
			return nil
		}
		parsed, pErr := ParseInviteKey(raw)
		if pErr != nil {
			uiLine(style(cRed, "✗ "+pErr.Error()))
			continue
		}
		key = parsed
		break
	}

	ref := newTransferRef(ctx, cfg, key, "")
	defer func() {
		if cur := ref.Session(); cur != nil {
			cur.CloseGracefully("发送任务已结束")
		}
	}()

	var first *MuxSession
	for {
		var err error
		first, _, err = ref.AcquireForTransfer(ctx, 0)
		if err == nil {
			break
		}
		if ctx.Err() != nil || err == ErrTransferReconnectDenied {
			return err
		}
		uiLine("尚未接通，继续等待接收端…")
	}
	if hosted {
		if !first.PeerHasCap(leaseCap) {
			return fmt.Errorf("对方未开启三小时托管，请双方都选模式 2，或都使用普通传输")
		}
		if scan.IsDir {
			if !first.PeerHasCap(leaseSyncCap) {
				return fmt.Errorf("接收端版本过旧，不支持三小时文件夹同步托管，请双方更新版本或改用普通传输")
			}
			return offerDirLease(ctx, cfg, audit, ref, scan)
		}
		if first.PeerHasCap(CapSyncManifestV1) {
			noteFn := func(msg string) {
				fmt.Println()
				uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(msg)))
			}
			pre, pErr := runSyncPreflight(ctx, ref, scan, noteFn)
			if pErr != nil {
				return pErr
			}
			if len(pre.SkippedItems) == 1 && len(pre.NewItems) == 0 && len(pre.DiffItems) == 0 {
				renderSyncSummaryCard(pre)
				uiLine(style(cGreen+cBold, "✓ 接收端已有完全一致的同名文件，无需开启三小时托管。"))
				return nil
			}
			if len(pre.DiffItems) > 0 {
				proceed, dErr := promptSyncDecisions(ctx, pre)
				if dErr != nil || !proceed {
					return dErr
				}
				if !first.PeerHasCap(leaseSyncCap) {
					return fmt.Errorf("接收端已有不同内容的同名文件且对端托管不支持覆盖，请改用普通传输")
				}
				return offerDirLeaseWithPreflight(ctx, cfg, audit, ref, scan, pre)
			}
			if len(pre.TypeConflicts) > 0 {
				renderSyncSummaryCard(pre)
				return nil
			}
			if len(pre.SimilarItems) > 0 {
				proceed, dErr := promptSyncDecisions(ctx, pre)
				if dErr != nil || !proceed {
					return dErr
				}
			}
		}
		sess, _, aErr := ref.AcquireForTransfer(ctx, 0)
		if aErr != nil {
			return aErr
		}
		return offerLease(ctx, cfg, audit, sess, scan.InputPath)
	}
	if first.PeerHasCap(leaseRequiredCap) {
		return fmt.Errorf("接收方选择了三小时托管，请双方选择相同的传输模式")
	}
	if first.PeerHasCap(CapSyncManifestV1) {
		return runSyncTransfer(ctx, cfg, audit, ref, scan)
	}
	if scan.IsDir {
		return fmt.Errorf("接收端版本过旧（不支持增量目录同步），请升级接收端或改为发送单个文件")
	}
	return sendDedicated(ctx, audit, ref, scan.InputPath, nil)
}
func newTransferRef(ctx context.Context, cfg RuntimePaths, key InviteKey, taskID string) *SessionRef {
	clientID := newRandomClientID()
	if taskID != "" {
		clientID = taskID
	}
	var attemptSeq atomic.Uint64
	if taskID != "" {
		attemptSeq.Store(uint64(time.Now().UnixNano()))
	}
	localCaps := LocalCapabilities()
	host, _ := os.Hostname()

	waitRetryBackoff := func(cCtx context.Context) error {
		select {
		case <-cCtx.Done():
			return cCtx.Err()
		case <-time.After(2 * time.Second):
			return nil
		}
	}

	var connected bool // SessionRef 串行拨号，首次拨号传入的 attempt 也可能为 1。
	dialTransfer := func(cCtx context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		for retry := 0; ; retry++ {
			if cCtx.Err() != nil {
				return nil, nil, cCtx.Err()
			}
			s, err := ConnectByKey(cCtx, key, func(msg string) {
				if !connected && retry == 0 {
					uiLine(style(cDim, "  · "+sanitizeSingleLine(msg)))
				}
			}, cfg.RelayURL)
			if err != nil {
				uiLine(style(cYellow, fmt.Sprintf("  [弱网重连 #%d] 暂未连上（%s），2 秒后继续重试...", retry+1, sanitizeSingleLine(err.Error()))))
				if bErr := waitRetryBackoff(cCtx); bErr != nil {
					return nil, nil, bErr
				}
				continue
			}
			router := NewChunkAckRouter()
			if taskID == "" {
				s.SetPullDataHandler(dispatchPullDataFrame)
			}
			s.Start(nil, nil, router.Dispatch)
			var grant AccessGrant
			if gErr := s.CallContext(cCtx, "session.request_access", AccessRequest{
				ClientInfo:   host,
				Mode:         "transfer",
				ClientID:     clientID,
				AttemptSeq:   attemptSeq.Add(1),
				Capabilities: localCaps,
			}, &grant, 2*time.Minute, nil); gErr != nil {
				s.CloseGracefully("handshake retry")
				uiLine(style(cYellow, fmt.Sprintf("  [握手重试 #%d] 通道协商中断（%s），2 秒后重拨...", retry+1, sanitizeSingleLine(gErr.Error()))))
				if bErr := waitRetryBackoff(cCtx); bErr != nil {
					return nil, nil, bErr
				}
				continue
			}
			if !grant.Approved {
				s.CloseGracefully("denied")
				return nil, nil, ErrTransferReconnectDenied
			}
			s.SetPeerCapabilities(grant.Capabilities)
			if taskID != "" && !s.PeerHasCap(leaseCap) {
				s.CloseGracefully("not a file lease")
				return nil, nil, ErrTransferReconnectDenied
			}
			if connected {
				fmt.Println()
				uiLine(style(cGreen, "✓ 弱网自动重连成功（"+sanitizeSingleLine(s.TransportDesc())+"），正在核对续传进度..."))
			} else {
				uiLine(style(cGreen, "✓ 专线已接通（"+sanitizeSingleLine(s.TransportDesc())+"），正在准备传输..."))
			}
			connected = true
			return s, router, nil
		}
	}

	ref := NewSessionRef(nil, nil, dialTransfer)
	ref.SetBaseContext(ctx)

	return ref
}

func sendDedicated(ctx context.Context, audit *AuditLogger, ref *SessionRef, filePath string, t *fileLease) error {
	t0 := time.Now()
	audit.Record("Sender", "large_send_start", filePath, "", true, nil)
	expected := ""
	progress := renderProgressBar
	if t != nil {
		expected = t.File.SHA
		progress = func(p TransferProgress) { p.LeaseUntil = t.expires(); renderProgressBar(p) }
	}
	if runtime.GOOS == "linux" {
		var mu sync.Mutex
		var last time.Time
		progress = func(p TransferProgress) {
			mu.Lock()
			defer mu.Unlock()
			if p.Stage != "" {
				uiLine(sanitizeSingleLine(p.Stage))
				last = time.Now()
				return
			}
			if time.Since(last) < 3*time.Second {
				return
			}
			last = time.Now()
			line := transferLine("发送 "+p.FileName, p.AckedBytes, p.TotalBytes, p.SpeedBps)
			if t != nil {
				line += " · 托管至 " + t.expires().Local().Format("15:04:05")
			}
			uiLine(line)
		}
	}
	res, err := sendFile(ctx, ref.AcquireForTransfer, filePath, "", "", expected, progress, func(note string) {
		fmt.Println()
		uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(note)))
	})
	fmt.Println()
	if err != nil {
		audit.Record("Sender", "large_send_failed", filePath, err.Error(), false, nil)
		if t != nil {
			return err
		}
		uiLine(style(cRed, "✗ 传输未完成："+sanitizeSingleLine(err.Error())))
		return nil
	}

	if t != nil {
		ackLeaseFinished(ctx, ref, t.ID)
	}
	cost := time.Since(t0).Round(100 * time.Millisecond)
	audit.Record("Sender", "large_send_done", filePath, fmt.Sprintf("remote=%s sha256=%s cost=%s", res.SavedPath, res.VerifiedSHA, cost), true, nil)

	summary := []string{
		uiKV("对端落盘", style(cGreen+cBold, sanitizeSingleLine(res.SavedPath))),
		uiKV("文件体积", FormatBytes(res.Size)+fmt.Sprintf("  (总耗时 %s)", cost)),
		uiKV("SHA-256", res.VerifiedSHA),
	}
	if res.BackupPath != "" {
		summary = append(summary, uiKV("同名备份", style(cDim, sanitizeSingleLine(res.BackupPath))))
	}
	uiBlank()
	uiCard("大文件传输 & 终极哈希核验 100% 完成", cGreen, summary)
	return nil
}

// 接收的用户文件不属于运行时数据，不能放在受保护的工作目录中。
func defaultReceiveDir(workDir string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(workDir)), "received")
}

func openDedicatedReceiveBox(workDir, dir string) (*FSBox, error) {
	work, err := resolveRollbackPath(workDir)
	if err != nil {
		return nil, err
	}
	target, err := resolveRollbackPath(dir)
	if err != nil {
		return nil, err
	}
	if containsRollbackPath(work, target) {
		return nil, fmt.Errorf("%w，请选择 assist-local 以外的接收目录", errAssistWorkDirProtected)
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return nil, fmt.Errorf("无法创建保存目录：%w", err)
	}
	box, err := OpenFSBox(false, target)
	if err != nil {
		return nil, err
	}
	box.rollbackWorkDir = workDir
	return box, nil
}

func runDedicatedReceiver(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, hosted bool) error {
	defaultRecv := defaultReceiveDir(cfg.WorkDir)
	var box *FSBox
	for {
		rawDir, err := promptText(ctx, fmt.Sprintf("请输入文件接收保存目录（回车默认保存到 %s，输入 0 返回）:", defaultRecv))
		if err != nil {
			return err
		}
		switch strings.ToLower(rawDir) {
		case "0", "menu", "back", "exit":
			return nil
		case "":
			rawDir = defaultRecv
		}
		box, err = openDedicatedReceiveBox(cfg.WorkDir, CleanUserPath(rawDir))
		if err == nil {
			break
		}
		uiLine(style(cRed, "✗ "+sanitizeSingleLine(err.Error())))
	}
	saveDir := box.rootPath

	key, err := NewInviteKey()
	if err != nil {
		_ = box.Close()
		return err
	}

	hostEp, err := StartHostEndpoint(ctx, key, cfg.ToolsDir, func(note string) {
		uiLine(style(cDim, "  · "+sanitizeSingleLine(note)))
	}, cfg.RelayURL)
	if err != nil {
		_ = box.Close()
		return err
	}
	closed := false
	defer func() {
		if !closed {
			hostEp.Close()
		}
	}()

	recvCtx, stopRecv := context.WithCancel(ctx)
	defer stopRecv()

	ctrl := NewEndpointController(recvCtx, audit, nil, func(msg string) {
		uiLine(style(cGreen, "  ✓ "+sanitizeSingleLine(msg)))
	})
	ctrl.PreApproveReceiveOnly(box)
	ctrl.receiver.consoleProgress = true
	ctrl.SetSessionEventHook(func(event string, sess *MuxSession) {
		if event == "reconnected" && sess != nil {
			uiLine(style(cCyan, "  · 发送端已激活传输通道（"+sanitizeSingleLine(sess.TransportDesc())+"）"))
		}
	})
	defer ctrl.Close()

	rows := []string{
		badge(cGreen, "单向写入隔离") + "  " + style(cDim, "仅允许写入接收目录，硬性拦截任何命令与读取请求"),
		uiKV("接收密钥", style(cYellow+cBold, key.ShortCode())),
		uiKV("保存目录", sanitizeSingleLine(saveDir)),
		uiKV("本机监听", style(cDim, formatDirectAddresses(hostEp.DirectAddresses()))),
	}
	if offCode := hostEp.OfflineCode(); offCode != "" {
		rows = append(rows, uiKV("局域网直连", style(cCyan, offCode)+"  "+style(cDim, "("+hostEp.OfflineCodeTarget()+")")))
	}
	if hosted {
		rows = append(rows, "三小时托管 · 等待发送方申请，核对文件并同意后才启用。输入 0 返回。")
	} else {
		rows = append(rows, "普通传输 · 支持断网重连。接收完毕后输入 0 返回主菜单。")
	}

	uiBlank()
	uiCard("弱网增量接收专线已开启", cGreen, rows)

	// 复用串行受管 exitWatchController，确保退出回主菜单前同步等待后台读协程排空结束，绝不吞掉主菜单首行输入！
	exitWatch := newExitWatchController(recvCtx, func(cmd string) bool {
		if cmd == "exit" {
			stopRecv()
			return true
		}
		return false
	})
	defer exitWatch.Pause()
	ctrl.SetSyncExitWatch(exitWatch)
	ctrl.SetSyncConfirmHandler(func(cCtx context.Context, sess *MuxSession, req SyncApproveReq) (SyncApproveReply, error) {
		return promptReceiverSyncApproveCLI(cCtx, sess, saveDir, req)
	})
	setup := &leaseSetup{cfg: cfg, dir: saveDir, watch: exitWatch, stop: stopRecv}
	if hosted {
		ctrl.leaseSetup = setup
	}

	for {
		sess, aErr := hostEp.AcceptSession(recvCtx)
		if aErr != nil {
			exitWatch.Pause()
			ctrl.Close()
			if task, unlock := setup.take(); task != nil {
				defer unlock()
				hostEp.Close()
				closed = true
				return setup.store.run(ctx, cfg, audit, *task, true)
			}
			uiLine(style(cDim, "已关闭大文件接收专线。"))
			return nil
		}
		ctrl.BindSession(sess, nil)
	}
}
