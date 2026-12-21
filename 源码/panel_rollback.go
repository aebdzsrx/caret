package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func acquireRollbackLock(workDir string) (func(), error) {
	dir := filepath.Join(workDir, "rollback")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("无法创建恢复记录目录：%w", err)
	}
	release, err := lockRollbackFile(filepath.Join(dir, ".lock"))
	if err != nil {
		return nil, fmt.Errorf("无法锁定恢复记录。请先关闭使用此运行目录的其他 B 端或恢复窗口：%w", err)
	}
	return release, nil
}

func formatRollbackModeBadge(mode string) string {
	switch mode {
	case BackupModeDeepTx:
		return badge(cYellow, "全盘·深度备份")
	case BackupModeMicro:
		return badge(cGreen, "全盘·微量备份")
	default:
		return badge(cCyan, "单目录·全量备份")
	}
}

func runRollbackMenu(ctx context.Context, workDir string, audit *AuditLogger) error {
	release, err := acquireRollbackLock(workDir)
	if err != nil {
		return err
	}
	defer release()
	sessions, err := listRollbackSessions(workDir)
	if err != nil {
		return err
	}
	uiBlank()
	if len(sessions) == 0 {
		uiCard("B 端会话回滚恢复", cYellow, []string{
			style(cDim, "本机当前没有可恢复的历史协助备份会话（支持：全盘深度备份 / 全盘微量备份 / 指定目录全量备份）。"),
		})
		return nil
	}

	uiCard("B 端会话回滚恢复", cYellow, []string{
		"选择一个已结束的协助会话以还原备份原件（会话结束后若文件被外部二次修改，默认自动检测冲突并停止以保护最新改动）。",
	})
	uiBlank()

	options := make([]string, 0, len(sessions)+1)
	for i, session := range sessions {
		modeBadge := formatRollbackModeBadge(session.BackupMode)
		opTag := badge(cDim, "无文件变动")
		switch {
		case session.OpCount > 0 && session.ProtectedFiles > 0:
			opTag = badge(cYellow, fmt.Sprintf("改动 %d 次 · 保护 %d 项 (%s)", session.OpCount, session.ProtectedFiles, FormatBytes(session.BackupBytes)))
		case session.OpCount > 0:
			opTag = badge(cYellow, fmt.Sprintf("改动 %d 次", session.OpCount))
		case session.ProtectedFiles > 0:
			opTag = badge(cCyan, fmt.Sprintf("预锁基线 %d 项 (%s)", session.ProtectedFiles, FormatBytes(session.BackupBytes)))
		}
		options = append(options, fmt.Sprintf("%s  %s  %s  %s  %s  %s",
			style(cBold+cCyan, fmt.Sprintf("%2d", i+1)),
			session.Created.Local().Format("2006-01-02 15:04:05"),
			modeBadge,
			opTag,
			style(cGreen, sanitizeSingleLine(session.Scope)),
			style(cDim, "["+session.ID+"]"),
		))
	}
	choice, err := promptChoice(ctx, append(options, style(cDim, " 0")+"  返回主菜单"), len(sessions))
	if err != nil || choice == 0 {
		return err
	}
	picked := sessions[choice-1]
	cardRows := []string{
		uiKV("会话编号", picked.ID),
		uiKV("备份档位", formatRollbackModeBadge(picked.BackupMode)),
		uiKV("创建时间", picked.Created.Local().Format("2006-01-02 15:04:05")),
		uiKV("保护范围", sanitizeSingleLine(picked.Scope)),
		uiKV("记录变更", fmt.Sprintf("%d 次变更操作", picked.OpCount)),
	}
	if picked.BackupMode == BackupModeDeepTx || picked.BackupMode == BackupModeMicro {
		cardRows = append(cardRows, uiKV("留底规模", fmt.Sprintf("%d 个保护条目 · 原件占用 %s", picked.ProtectedFiles, FormatBytes(picked.BackupBytes))))
		if picked.BackupMode == BackupModeMicro {
			cardRows = append(cardRows, style(cDim, "说明：微量备份仅还原已纳入留底的 <=2MiB 关键小文件，未备份的 >2MiB 大文件保持现状。"))
		}
		if picked.ExecCount > 0 {
			cardRows = append(cardRows, style(cYellow, fmt.Sprintf("注意：该会话期间曾执行过 %d 条远程命令；回滚仅还原已纳入文件接口或 backup_tx 保护的文件，不会逆转进程/服务等非文件副作用。", picked.ExecCount)))
		}
	}
	uiBlank()
	uiCard("确认还原会话", cYellow, cardRows)
	uiBlank()
	promptMsg := "确认恢复此会话改动过的所有受保护文件吗？（输入 YES 安全还原，其他取消）"
	if picked.BackupMode == BackupModeDeepTx || picked.BackupMode == BackupModeMicro {
		promptMsg = "确认恢复此会话受保护的文件吗？（输入 YES 安全还原；若需忽略会话后外部修改冲突强行回退初版请输入 FORCE；其他取消）"
	}
	confirm, err := promptText(ctx, promptMsg)
	if err != nil {
		return err
	}
	isYes := strings.EqualFold(confirm, "YES")
	isForce := (picked.BackupMode == BackupModeDeepTx || picked.BackupMode == BackupModeMicro) && strings.EqualFold(confirm, "FORCE")
	if !isYes && !isForce {
		uiLine(style(cDim, "已取消回滚操作。"))
		return nil
	}
	err = restoreRollbackSessionWithForce(workDir, picked.ID, isForce)
	detail := "B 端已恢复会话文件 (mode=" + picked.BackupMode + ")"
	if isForce {
		detail += " [FORCE]"
	}
	if err != nil {
		detail = err.Error()
	}
	audit.Record("B", "session_rollback", picked.ID, detail, err == nil, nil)
	if err == nil {
		uiLine(style(cGreen+cBold, "✓ 已成功恢复会话 "+picked.ID+" 的受保护文件改动！"))
	}
	return err
}
