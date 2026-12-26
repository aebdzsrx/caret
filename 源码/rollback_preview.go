package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type RollbackChangePreview struct {
	Path   string `json:"path"`
	Action string `json:"action"` // "created" | "modified" | "deleted" | "preserved"
}

type RollbackSessionDetail struct {
	Info         rollbackSessionInfo     `json:"info"`
	Changes      []RollbackChangePreview `json:"changes,omitempty"`
	Commands     []string                `json:"commands,omitempty"`
	NewerOverlap []string                `json:"newer_overlap,omitempty"`
}

type OnlineRollbackReply struct {
	OK                  bool   `json:"ok"`
	RolledBackSessionID string `json:"rolled_back_session_id"`
	NewSessionID        string `json:"new_session_id,omitempty"`
	BackupMode          string `json:"backup_mode,omitempty"`
	RestoredChanges     int    `json:"restored_changes,omitempty"`
	Message             string `json:"message,omitempty"`
}

func formatSessionSourceLabel(src string) string {
	switch strings.TrimSpace(src) {
	case SessionSourceRemoteB:
		return "远程协助"
	case SessionSourceLocalAI:
		return "本机AI"
	case SessionSourceTransferSync:
		return "弱网同步"
	default:
		return "历史会话"
	}
}

func formatSessionStatusLabel(status string) string {
	switch strings.TrimSpace(status) {
	case SessionStatusClosed:
		return "已关闭"
	case SessionStatusRolledBack:
		return "已回滚"
	case SessionStatusAborted:
		return "异常终止"
	case SessionStatusActive:
		return "进行中/未正常关闭"
	default:
		return "未记录关闭"
	}
}

func formatSessionTimeWindow(info rollbackSessionInfo) string {
	startLocal := info.Created.Local()
	startStr := startLocal.Format("2006-01-02 15:04:05")
	statusLabel := formatSessionStatusLabel(info.Status)
	if info.ClosedAt == nil || info.ClosedAt.IsZero() {
		return fmt.Sprintf("%s ~ (%s)", startStr, statusLabel)
	}
	endLocal := info.ClosedAt.Local()
	endStr := endLocal.Format("15:04:05")
	if startLocal.Format("2006-01-02") != endLocal.Format("2006-01-02") {
		endStr = endLocal.Format("01-02 15:04:05")
	}
	return fmt.Sprintf("%s ~ %s [%s]", startStr, endStr, statusLabel)
}

func collectFullBackupSessionPreview(sessionDir string, info *rollbackSessionInfo) ([]RollbackChangePreview, map[string]bool, []string, error) {
	st, err := readFullBackupState(sessionDir)
	if err != nil {
		return nil, nil, nil, err
	}
	touchedKeys := make(map[string]bool)
	var changes []RollbackChangePreview
	if info != nil {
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

	for _, e := range st.Entries {
		if e == nil || strings.TrimSpace(e.HostPath) == "" {
			continue
		}
		disp := sanitizeSingleLine(e.VirtPath)
		if disp == "" {
			disp = sanitizeSingleLine(filepath.ToSlash(e.HostPath))
		}
		k := canonicalFullBackupKey(e.HostPath)
		if e.PreserveMoved && !e.Baseline.Existed && !validTransferSHA(e.Baseline.SHA) {
			if e.LastKnown.Existed {
				changes = append(changes, RollbackChangePreview{Path: disp, Action: "preserved"})
				touchedKeys[k] = true
			}
			continue
		}
		switch {
		case !e.Baseline.Existed && e.LastKnown.Existed:
			if e.LastKnown.IsDir {
				disp = strings.TrimSuffix(disp, "/") + "/"
			}
			changes = append(changes, RollbackChangePreview{Path: disp, Action: "created"})
			touchedKeys[k] = true
		case e.Baseline.Existed && !e.LastKnown.Existed:
			if e.Baseline.IsDir {
				disp = strings.TrimSuffix(disp, "/") + "/"
			}
			changes = append(changes, RollbackChangePreview{Path: disp, Action: "deleted"})
			touchedKeys[k] = true
		case e.Baseline.Existed && e.LastKnown.Existed:
			if e.Baseline.IsDir && e.LastKnown.IsDir {
				continue
			}
			if e.Touched || !snapsContentMatch(e.LastKnown, e.Baseline) {
				changes = append(changes, RollbackChangePreview{Path: disp, Action: "modified"})
				touchedKeys[k] = true
			}
		}
	}

	slices.SortFunc(changes, func(a, b RollbackChangePreview) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		return strings.Compare(a.Action, b.Action)
	})

	cmds := make([]string, 0, len(st.ExecutedCommands))
	for _, item := range st.ExecutedCommands {
		cmds = append(cmds, fmt.Sprintf("[%s] exit=%d | %s", sanitizeSingleLine(item.Time), item.ExitCode, sanitizeSingleLine(item.Command)))
	}
	return changes, touchedKeys, cmds, nil
}

func collectFolderRollbackSessionPreview(sessionDir, scope string) (int, []RollbackChangePreview, map[string]bool, error) {
	entries, err := os.ReadDir(sessionDir)
	if err != nil {
		return 0, nil, nil, err
	}
	type seqItem struct {
		prefix string
		before rollbackBefore
		after  map[string]rollbackNode
	}
	var seqs []seqItem
	for _, entry := range entries {
		prefix, ok := strings.CutSuffix(entry.Name(), ".before.json")
		if !ok || len(prefix) != 20 {
			continue
		}
		if _, err := strconv.ParseUint(prefix, 10, 64); err != nil {
			continue
		}
		cancelled, cErr := readRollbackJSON[bool](filepath.Join(sessionDir, prefix+".cancelled.json"))
		if cErr == nil && cancelled {
			continue
		}
		before, bErr := readRollbackJSON[rollbackBefore](filepath.Join(sessionDir, entry.Name()))
		if bErr != nil {
			return 0, nil, nil, bErr
		}
		after, aErr := readRollbackJSON[map[string]rollbackNode](filepath.Join(sessionDir, prefix+".after.json"))
		if aErr != nil && !errors.Is(aErr, fs.ErrNotExist) {
			return 0, nil, nil, aErr
		}
		seqs = append(seqs, seqItem{prefix: prefix, before: before, after: after})
	}
	slices.SortFunc(seqs, func(a, b seqItem) int { return strings.Compare(a.prefix, b.prefix) })

	type trackedState struct {
		rel      string
		initHas  bool
		initNode rollbackNode
		curHas   bool
		curNode  rollbackNode
	}
	states := make(map[string]*trackedState)
	ensureState := func(key, rel string, beforeNode *rollbackNode) *trackedState {
		st, ok := states[key]
		if !ok {
			st = &trackedState{rel: rel}
			if beforeNode != nil {
				st.initHas = true
				st.initNode = *beforeNode
				st.curHas = true
				st.curNode = *beforeNode
			}
			states[key] = st
		}
		return st
	}

	for _, item := range seqs {
		for rel, bNode := range item.before.Nodes {
			if rel == "." || strings.TrimSpace(rel) == "" {
				continue
			}
			key := rollbackPathKey(rel)
			ensureState(key, rel, &bNode)
		}
		if item.after != nil {
			for key, st := range states {
				for _, prefix := range item.before.Paths {
					if pathInRollbackTree(st.rel, prefix) {
						if aNode, exists := item.after[rollbackNodeKey(item.after, st.rel)]; exists {
							st.curHas = true
							st.curNode = aNode
						} else {
							st.curHas = false
							st.curNode = rollbackNode{}
						}
						states[key] = st
						break
					}
				}
			}
			for rel, aNode := range item.after {
				if rel == "." || strings.TrimSpace(rel) == "" {
					continue
				}
				key := rollbackPathKey(rel)
				st := ensureState(key, rel, nil)
				st.curHas = true
				st.curNode = aNode
			}
		}
	}

	touchedKeys := make(map[string]bool)
	var changes []RollbackChangePreview
	for _, st := range states {
		disp := sanitizeSingleLine(st.rel)
		if scope != "" && strings.TrimSpace(st.rel) != "" {
			hostP := filepath.Join(scope, filepath.FromSlash(st.rel))
			touchedKeys[canonicalFullBackupKey(hostP)] = true
		} else {
			touchedKeys[rollbackPathKey(st.rel)] = true
		}
		switch {
		case !st.initHas && st.curHas:
			if st.curNode.Mode.IsDir() {
				disp = strings.TrimSuffix(disp, "/") + "/"
			}
			changes = append(changes, RollbackChangePreview{Path: disp, Action: "created"})
		case st.initHas && !st.curHas:
			if st.initNode.Mode.IsDir() {
				disp = strings.TrimSuffix(disp, "/") + "/"
			}
			changes = append(changes, RollbackChangePreview{Path: disp, Action: "deleted"})
		case st.initHas && st.curHas:
			if st.initNode.Mode.IsDir() && st.curNode.Mode.IsDir() {
				continue
			}
			if st.initNode.SHA != st.curNode.SHA || st.initNode.Mode != st.curNode.Mode || !st.initNode.Modified.Equal(st.curNode.Modified) {
				changes = append(changes, RollbackChangePreview{Path: disp, Action: "modified"})
			}
		}
	}
	slices.SortFunc(changes, func(a, b RollbackChangePreview) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}
		return strings.Compare(a.Action, b.Action)
	})
	return len(seqs), changes, touchedKeys, nil
}

func collectSessionTouchedKeys(workDir string, info rollbackSessionInfo) map[string]bool {
	sessionDir := filepath.Join(workDir, "rollback", info.ID)
	mode := effectiveSessionBackupMode(info)
	if mode == BackupModeDeepTx || mode == BackupModeMicro {
		_, keys, _, err := collectFullBackupSessionPreview(sessionDir, nil)
		if err == nil {
			return keys
		}
		return nil
	}
	_, _, keys, err := collectFolderRollbackSessionPreview(sessionDir, info.Scope)
	if err == nil {
		return keys
	}
	return nil
}

func findNewerOverlappingSessions(workDir string, target rollbackSessionInfo, touchedKeys map[string]bool) []string {
	if len(touchedKeys) == 0 {
		return nil
	}
	sessions, err := listRollbackSessions(workDir)
	if err != nil {
		return nil
	}
	var overlaps []string
	for _, other := range sessions {
		if other.ID == target.ID || !other.Created.After(target.Created) {
			continue
		}
		otherKeys := collectSessionTouchedKeys(workDir, other)
		if len(otherKeys) == 0 {
			continue
		}
		hit := false
		for k := range touchedKeys {
			if otherKeys[k] {
				hit = true
				break
			}
		}
		if hit {
			overlaps = append(overlaps, fmt.Sprintf("%s (%s · %s)",
				sanitizeSingleLine(other.ID),
				other.Created.Local().Format("01-02 15:04:05"),
				formatSessionSourceLabel(other.Source),
			))
		}
	}
	return overlaps
}

func inspectRollbackSessionDetail(workDir, id string) (RollbackSessionDetail, error) {
	if !strings.HasPrefix(id, "session-") || filepath.Base(id) != id || !filepath.IsLocal(id) {
		return RollbackSessionDetail{}, errors.New("恢复点编号无效")
	}
	sessionDir := filepath.Join(workDir, "rollback", id)
	info, err := readRollbackJSON[rollbackSessionInfo](filepath.Join(sessionDir, "session.json"))
	if err != nil {
		return RollbackSessionDetail{}, err
	}
	info.BackupMode = effectiveSessionBackupMode(info)
	if _, rErr := os.Lstat(filepath.Join(sessionDir, "restored.json")); rErr == nil {
		info.Status = SessionStatusRolledBack
	}

	detail := RollbackSessionDetail{Info: info}
	var touchedKeys map[string]bool
	if info.BackupMode == BackupModeDeepTx || info.BackupMode == BackupModeMicro {
		changes, keys, cmds, pErr := collectFullBackupSessionPreview(sessionDir, &detail.Info)
		if pErr != nil {
			return RollbackSessionDetail{}, pErr
		}
		detail.Changes = changes
		detail.Commands = cmds
		touchedKeys = keys
	} else {
		opCount, changes, keys, pErr := collectFolderRollbackSessionPreview(sessionDir, info.Scope)
		if pErr != nil {
			return RollbackSessionDetail{}, pErr
		}
		detail.Info.OpCount = opCount
		detail.Changes = changes
		touchedKeys = keys
	}
	detail.NewerOverlap = findNewerOverlappingSessions(workDir, detail.Info, touchedKeys)
	return detail, nil
}

func formatChangeActionBadge(action string) string {
	switch action {
	case "created":
		return badge(cGreen, "新增")
	case "deleted":
		return badge(cRed, "删除")
	case "preserved":
		return badge(cCyan, "保留")
	default:
		return badge(cYellow, "修改")
	}
}

func renderRollbackDetailCard(title string, detail RollbackSessionDetail) {
	info := detail.Info
	rows := []string{
		uiKV("会话编号", info.ID),
		uiKV("会话来源", style(cBold, formatSessionSourceLabel(info.Source))),
		uiKV("备份档位", formatRollbackModeBadge(info.BackupMode)),
		uiKV("起止时间", formatSessionTimeWindow(info)),
		uiKV("保护范围", sanitizeSingleLine(info.Scope)),
		uiKV("记录变更", fmt.Sprintf("%d 次操作 · 涉及 %d 个路径", info.OpCount, len(detail.Changes))),
	}
	if info.BackupMode == BackupModeDeepTx || info.BackupMode == BackupModeMicro {
		rows = append(rows, uiKV("留底规模", fmt.Sprintf("%d 个保护条目 · 原件占用 %s", info.ProtectedFiles, FormatBytes(info.BackupBytes))))
	}
	uiBlank()
	uiCard(title, cYellow, rows)

	if len(detail.Changes) > 0 {
		uiBlank()
		uiLine(style(cBold, "涉及文件变更明细："))
		limit := min(len(detail.Changes), 15)
		for i := 0; i < limit; i++ {
			c := detail.Changes[i]
			note := ""
			if c.Action == "preserved" {
				note = style(cDim, "  （未留底大文件，回滚时保持现状）")
			}
			uiLine(fmt.Sprintf("  %s  %s%s", formatChangeActionBadge(c.Action), sanitizeSingleLine(c.Path), note))
		}
		if len(detail.Changes) > limit {
			uiLine(style(cDim, fmt.Sprintf("  … 其余 %d 项已省略（共 %d 项）", len(detail.Changes)-limit, len(detail.Changes))))
		}
	}

	if len(detail.Commands) > 0 {
		uiBlank()
		uiLine(style(cBold, fmt.Sprintf("期间执行命令记录（共 %d 条）：", len(detail.Commands))))
		limit := min(len(detail.Commands), 5)
		for i := len(detail.Commands) - limit; i < len(detail.Commands); i++ {
			uiLine("  " + style(cDim, detail.Commands[i]))
		}
		uiLine(style(cYellow, "  说明：回滚仅还原纳入文件接口或 backup_tx 保护的文件，不会逆转进程/服务等非文件副作用。"))
	}

	if info.BackupMode == BackupModeMicro {
		uiLine(style(cDim, "说明：微量备份仅还原已纳入留底的 <=2MiB 关键小文件，未备份的 >2MiB 大文件保持现状。"))
	}

	if len(detail.NewerOverlap) > 0 {
		uiBlank()
		uiCard("跨会话重叠预警（防误滚提醒）", cRed, []string{
			style(cYellow, "在此会话之后，以下更新会话仍修改或移动过相同文件："),
			style(cBold, "  "+strings.Join(detail.NewerOverlap, "；")),
			style(cDim, "若你只想撤销最后一次问题操作，请退回并选择最新的对应会话；强行回滚更早会话默认会被冲突保护拦截。"),
		})
	}
}
