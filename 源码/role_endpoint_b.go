// Authorized endpoint consent gate and three-tier rollback selector.
package main

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"remoteassist/internal/term"
)

// exitWatchController 串行管理后台待机/会话命令监听协程，支持在弹出交互确认前同步暂停并排空，彻底杜绝双协程抢 Stdin 吞字。
type exitWatchController struct {
	parent    context.Context
	onCommand func(cmd string) (stopWatch bool)
	mu        sync.Mutex
	stopCur   context.CancelFunc
	doneCur   chan struct{}
	paused    bool
}

func newExitWatchController(parent context.Context, onCommand func(cmd string) bool) *exitWatchController {
	w := &exitWatchController{
		parent:    parent,
		onCommand: onCommand,
	}
	w.Resume()
	return w
}

func (w *exitWatchController) Pause() {
	w.mu.Lock()
	w.paused = true
	stop := w.stopCur
	done := w.doneCur
	w.stopCur = nil
	w.doneCur = nil
	w.mu.Unlock()

	if stop != nil {
		stop()
	}
	if done != nil {
		<-done
	}
}

func (w *exitWatchController) Resume() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.paused = false
	if w.stopCur != nil || w.parent.Err() != nil {
		return
	}
	watchCtx, cancel := context.WithCancel(w.parent)
	done := make(chan struct{})
	w.stopCur = cancel
	w.doneCur = done
	go func() {
		defer close(done)
		for {
			line, pErr := term.Shared().Prompt(watchCtx, "")
			if pErr != nil {
				return
			}
			trimmed := strings.ToLower(strings.TrimSpace(line))
			switch trimmed {
			case "exit", "quit", "menu", "back", "0":
				if w.onCommand == nil || w.onCommand("exit") {
					return
				}
			case "rollback", "rb":
				if w.onCommand != nil && w.onCommand("rollback") {
					return
				}
			}
		}
	}()
}

// RunRoleEndpointB 承载被操控者（B）临时密钥展示、并行待激活连接守卫、三分支重连接管、在线回滚与权限门禁交互。
func RunRoleEndpointB(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	release, err := acquireRollbackLock(cfg.WorkDir)
	if err != nil {
		return err
	}
	var lockReleased atomic.Bool
	releaseOnce := func() {
		if lockReleased.CompareAndSwap(false, true) {
			release()
		}
	}
	defer releaseOnce()

	uiBlank()
	uiCard("选项 2 · 我是被操控者（B）", cGreen, []string{
		"正在初始化本地加密监听与异地信令通道...",
		style(cDim, "对方输入临时密钥后不会直接进入，必须先经你在本窗口亲自选定授权范围！"),
	})
	uiBlank()

	key, err := NewInviteKey()
	if err != nil {
		return err
	}

	hostEp, err := StartHostEndpoint(ctx, key, cfg.ToolsDir, func(note string) {
		uiLine(style(cDim, "  · "+sanitizeSingleLine(note)))
	}, cfg.RelayURL)
	if err != nil {
		return err
	}
	defer hostEp.Close()

	cardLines := []string{
		uiKV("16位配对码", style(cBold+cYellow, key.ShortCode())+"  "+style(cDim, "(发给操控者 A 即可连接)")),
		uiKV("本机监听", style(cDim, formatDirectAddresses(hostEp.DirectAddresses()))),
	}
	if offCode := hostEp.OfflineCode(); offCode != "" {
		cardLines = append(cardLines, uiKV("局域网直连", style(cCyan, offCode)+"  "+style(cDim, "("+hostEp.OfflineCodeTarget()+")")))
	}
	cardLines = append(cardLines, style(cDim, "⏳ 正在等待操控者接入... 输入 rollback 查历史回滚，输入 menu / exit 返回主菜单。"))

	uiBlank()
	uiCard("配对密钥已就绪", cGreen, cardLines)

	runCtx, stopRun := context.WithCancel(ctx)
	defer stopRun()

	var userExited atomic.Bool
	var grantedOnce atomic.Bool
	var openHistoryRollback atomic.Bool
	firstDeniedCh := make(chan struct{}, 1)
	acceptErrCh := make(chan error, 1)
	rollbackReqCh := make(chan struct{}, 1)

	var exitWatch *exitWatchController
	exitWatch = newExitWatchController(runCtx, func(cmd string) bool {
		if cmd == "rollback" {
			select {
			case rollbackReqCh <- struct{}{}:
			default:
			}
			return true
		}
		userExited.Store(true)
		if grantedOnce.Load() {
			audit.Record("B", "manual_exit", "", "用户主动输入 "+cmd+" 返回主菜单", true, nil)
		}
		stopRun()
		return true
	})
	defer exitWatch.Pause()

	ctrl := NewEndpointController(
		runCtx,
		audit,
		func(cCtx context.Context, mode string, transport string) (*FSBox, bool, error) {
			// 1. 同步暂停后台命令监听协程；2. 排空待机期残留的误敲按键，防止 0ms 自动误授权全盘权限！
			exitWatch.Pause()
			term.Shared().DrainStale()
			defer func() {
				if runCtx.Err() == nil {
					exitWatch.Resume()
				}
			}()
			return askEndpointScopeConsent(cCtx, transport, cfg.WorkDir)
		},
		func(msg string) {
			uiLine(style(cDim, "  [记录] "+sanitizeSingleLine(msg)))
		},
	)
	defer ctrl.Close()

	ctrl.SetSessionEventHook(func(event string, sess *MuxSession) {
		switch event {
		case "first_granted":
			grantedOnce.Store(true)
			uiBlank()
			uiCard("远程协助进行中", cGreen, []string{
				style(cGreen+cBold, "✓ 对端操作全程实时记录至本地审计日志"),
				uiKV("审计日志", style(cDim, sanitizeSingleLine(audit.Path()))),
				style(cYellow, "快捷指令: 输入 rollback 回滚本次改动或查历史记录 │ 输入 menu / exit 断开并返回主菜单"),
			})
		case "first_denied":
			select {
			case firstDeniedCh <- struct{}{}:
			default:
			}
		case "peer_dropped_before_consent":
			uiLine(style(cYellow, "· 对端在确认完成前断开了连接，继续等待重新连接（输入 menu / exit 返回主菜单）..."))
		case "reconnected":
			if sess != nil {
				uiLine(style(cGreen, "✓ 对端已自动重连恢复会话（"+sanitizeSingleLine(sess.TransportDesc())+"）"))
			}
		case "regranted":
			if sess != nil {
				uiLine(style(cGreen, "✓ 已重新确认操控端权限并激活连接（"+sanitizeSingleLine(sess.TransportDesc())+"）"))
			}
		}
	})

	go func() {
		for {
			s, aErr := hostEp.AcceptSession(runCtx)
			if aErr != nil {
				if runCtx.Err() == nil {
					select {
					case acceptErrCh <- aErr:
					default:
					}
				}
				return
			}
			ctrl.BindSession(s, nil)
		}
	}()

	handleBInlineRollback := func() {
		exitWatch.Pause()
		term.Shared().DrainStale()

		if !grantedOnce.Load() {
			ans, pErr := promptText(runCtx, "当前尚无已建立的协助会话。是否退出等待并打开「历史会话回滚菜单」？[Y/n]")
			if pErr == nil && !strings.EqualFold(ans, "n") && !strings.EqualFold(ans, "no") {
				openHistoryRollback.Store(true)
				userExited.Store(true)
				stopRun()
				return
			}
			if runCtx.Err() == nil {
				exitWatch.Resume()
			}
			return
		}

		uiBlank()
		choice, cErr := promptChoice(runCtx, []string{
			"1  回滚当前这一次协助会话改动并继续保持连接（自动启用新恢复点）",
			"2  断开当前协助并进入历史回滚菜单（查看全部历史会话记录）",
			"0  取消并返回协助监视",
		}, 2)
		if cErr != nil || choice == 0 {
			if runCtx.Err() == nil {
				exitWatch.Resume()
			}
			return
		}
		if choice == 2 {
			openHistoryRollback.Store(true)
			userExited.Store(true)
			audit.Record("B", "manual_exit", "", "用户切换至历史回滚恢复菜单", true, nil)
			stopRun()
			return
		}

		detail, dErr := ctrl.CurrentRollbackPreview()
		if dErr != nil {
			uiLine(style(cRed, "✗ 无法获取当前会话回滚预览："+sanitizeSingleLine(dErr.Error())))
			if runCtx.Err() == nil {
				exitWatch.Resume()
			}
			return
		}
		if len(detail.Changes) == 0 && detail.Info.OpCount == 0 {
			uiLine(style(cDim, "当前这一次会话尚未产生文件改动，无需回滚。"))
			if runCtx.Err() == nil {
				exitWatch.Resume()
			}
			return
		}
		renderRollbackDetailCard("B 端在线回滚预览（仅当前会话）", detail)
		uiBlank()
		promptMsg := "确认回滚当前会话改动并开启新恢复点吗？（输入 YES 安全还原，其他取消）"
		if detail.Info.BackupMode == BackupModeDeepTx || detail.Info.BackupMode == BackupModeMicro {
			promptMsg = "确认回滚当前会话改动并开启新恢复点吗？（输入 YES 安全还原；强制覆盖输入 FORCE；其他取消）"
		}
		confirm, pErr := promptText(runCtx, promptMsg)
		if pErr == nil {
			isYes := strings.EqualFold(confirm, "YES")
			isForce := (detail.Info.BackupMode == BackupModeDeepTx || detail.Info.BackupMode == BackupModeMicro) && strings.EqualFold(confirm, "FORCE")
			if isYes || isForce {
				rep, rErr := ctrl.RollbackCurrentSession("B", isForce)
				if rErr != nil {
					uiLine(style(cRed, "✗ 在线回滚失败："+sanitizeSingleLine(rErr.Error())))
				} else {
					uiLine(style(cGreen+cBold, "✓ "+sanitizeSingleLine(rep.Message)))
				}
			} else {
				uiLine(style(cDim, "已取消在线回滚，继续当前协助会话。"))
			}
		}
		if runCtx.Err() == nil {
			exitWatch.Resume()
		}
	}

	for {
		select {
		case <-rollbackReqCh:
			handleBInlineRollback()
		case <-firstDeniedCh:
			ctrl.Close()
			uiLine(style(cYellow, "你已拒绝本次连接，返回主菜单。"))
			return nil
		case aErr := <-acceptErrCh:
			ctrl.Close()
			if ctx.Err() != nil {
				return nil
			}
			return aErr
		case <-runCtx.Done():
			ctrl.Close()
			if openHistoryRollback.Load() {
				uiLine(style(cGreen, "✓ 已断开远程协助，正在进入历史会话回滚菜单..."))
				return runRollbackMenuLocked(ctx, cfg.WorkDir, audit)
			}
			if userExited.Load() {
				if grantedOnce.Load() {
					uiLine(style(cGreen, "✓ 已切断远程协助并清理全部会话资源。"))
					uiLine(style(cDim, "如需查看历史恢复记录，可在主菜单选择「4  B 端会话回滚恢复」。"))
				} else {
					uiLine(style(cYellow, "已取消等待，临时密钥已销毁。"))
				}
			}
			return nil
		}
	}
}

func askEndpointScopeConsent(ctx context.Context, transport, workDir string) (*FSBox, bool, error) {
	uiBlank()
	uiCard("操控者（A）请求建立协助连接", cYellow, []string{
		uiKV("加密通道", style(cCyan, sanitizeSingleLine(transport))),
		"请亲自选定本次允许对方访问的权限范围与回滚备份档位（输入 0 立即拒绝）：",
	})
	uiBlank()

	choice, err := promptChoice(ctx, []string{
		style(cBold+cYellow, "1") + "  全量开放 · 深度备份    " + badge(cYellow, "开放全盘 + 允许远程命令") + " " + style(cDim, "AI事务协同 · 写前强保护回滚"),
		style(cBold+cGreen, "2") + "  全量开放 · 微量备份    " + badge(cGreen, "开放全盘 + 允许远程命令") + " " + style(cDim, "仅留存 <=2MiB 关键小文件初版"),
		style(cBold+cCyan, "3") + "  指定目录 · 全量备份    " + badge(cCyan, "锁定单目录 · 禁远程命令") + " " + style(cDim, "目录内 100% 事务级无损还原"),
		style(cDim, "0") + "  拒绝本次连接",
	}, 3)
	if err != nil || choice == 0 {
		return nil, false, err
	}

	var box *FSBox
	switch choice {
	case 1, 2:
		box, err = OpenFSBox(true, "")
		if err != nil {
			return nil, false, err
		}
		box.rollbackWorkDir = workDir
		mode := BackupModeDeepTx
		if choice == 2 {
			mode = BackupModeMicro
		}
		box.fullBackup, err = newFullBackupSession(workDir, box, mode)
		if err != nil {
			_ = box.Close()
			uiLine(style(cRed, "✗ 无法初始化全盘备份恢复点："+sanitizeSingleLine(err.Error())))
			return nil, false, err
		}
		if mode == BackupModeDeepTx {
			if total, _ := box.fullBackup.queryDiskSpace(); total == 0 {
				uiLine(style(cYellow, "⚠ 无法查询备份盘余量，将跳过 128 MiB 空间预检；实际备份失败仍拒绝修改。建议在本地磁盘运行。"))
			}
		}
		uiLine(style(cGreen, fmt.Sprintf("✓ 已启用「%s」并创建恢复点 %s", backupModeBadgeLabel(mode), box.fullBackup.ID())))

	case 3:
		for {
			folder, err := promptText(ctx, "请输入或直接拖入允许访问的指定目录路径（输入 0 拒绝本次连接）:")
			if err != nil || folder == "0" || strings.EqualFold(folder, "exit") {
				return nil, false, err
			}
			var openErr error
			box, openErr = OpenFSBox(false, folder)
			if openErr == nil {
				break
			}
			uiLine(style(cRed, "✗ "+sanitizeSingleLine(openErr.Error())))
		}
		box.rollbackWorkDir = workDir
		box.rollback, err = newRollbackSession(workDir, box)
		if err != nil {
			_ = box.Close()
			uiLine(style(cRed, "✗ 无法创建目录全量回滚恢复点："+sanitizeSingleLine(err.Error())))
			return nil, false, err
		}
		uiLine(style(cGreen, "✓ 已启用「单目录·全量备份」并创建恢复点 "+box.rollback.ID()))
	}
	return box, true, nil
}
