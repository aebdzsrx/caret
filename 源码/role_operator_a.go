// Workstation operator console and local loopback AI/MCP gateway.
package main

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"remoteassist/internal/term"
)

// RunRoleOperatorA 承载操控者（A）配对建连、自动开启本机 AI/MCP 网关与交互式远端操控终端。
func RunRoleOperatorA(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	uiBlank()
	uiCard("选项 1 · 我是操控者（A）", cCyan, []string{
		"输入被操控者（B）屏幕显示的 16 位临时短密钥（或离线直连码）。",
		style(cDim, "握手认证通过后，需等待对方在屏幕上亲自确认开放目录与权限范围。"),
	})
	uiBlank()

	var key InviteKey
	for {
		raw, err := promptText(ctx, "请输入 B 端临时密钥（输入 0 返回主菜单）:")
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

	uiBlank()
	sess, err := ConnectByKey(ctx, key, func(msg string) {
		uiLine(style(cDim, "  · "+sanitizeSingleLine(msg)))
	}, cfg.RelayURL)
	if err != nil {
		audit.Record("A", "connect_failed", "", err.Error(), false, nil)
		uiLine(style(cRed, "✗ 连接失败："+sanitizeSingleLine(err.Error())))
		return nil
	}

	clientID := newRandomClientID()
	var attemptSeq atomic.Uint64
	localCaps := LocalCapabilities()

	ackRouter := NewChunkAckRouter()
	sess.SetPullDataHandler(dispatchPullDataFrame)
	sess.Start(nil, nil, ackRouter.Dispatch)

	host, _ := os.Hostname()
	var activeAI atomic.Pointer[AIServer]
	reconnectFn := func(connectCtx context.Context, _ int) (*MuxSession, *ChunkAckRouter, error) {
		reconnected, connectErr := ConnectByKey(connectCtx, key, nil, cfg.RelayURL)
		if connectErr != nil {
			return nil, nil, connectErr
		}
		reconnectedRouter := NewChunkAckRouter()
		reconnected.SetPullDataHandler(dispatchPullDataFrame)
		reconnected.Start(nil, nil, reconnectedRouter.Dispatch)

		var reconnectedGrant AccessGrant
		if accessErr := reconnected.CallContext(connectCtx, "session.request_access", AccessRequest{
			ClientInfo:   host,
			Mode:         "assist",
			ClientID:     clientID,
			AttemptSeq:   attemptSeq.Add(1),
			Capabilities: localCaps,
		}, &reconnectedGrant, 25*time.Second, nil); accessErr != nil {
			reconnected.CloseGracefully("重连授权校验失败")
			return nil, nil, accessErr
		}
		if !reconnectedGrant.Approved {
			reconnected.CloseGracefully("重连未获授权")
			return nil, nil, ErrTransferReconnectDenied
		}
		reconnected.SetPeerCapabilities(reconnectedGrant.Capabilities)
		reconnected.projectPeerID = projectPeerID(key, reconnectedGrant.Scope)
		if curAI := activeAI.Load(); curAI != nil {
			curAI.UpdateSessionMeta(buildAISessionMeta(cfg.RelayURL, reconnectedGrant))
		}
		audit.Record("A", "session_reconnected", reconnectedGrant.SysInfo.Hostname, "链路="+reconnected.TransportDesc(), true, nil)
		return reconnected, reconnectedRouter, nil
	}

	roleCtx, stopRole := context.WithCancel(ctx)
	defer stopRole()

	ref := NewSessionRef(sess, ackRouter, reconnectFn)
	ref.SetBaseContext(roleCtx)
	defer func() {
		if active := ref.Session(); active != nil {
			active.CloseGracefully("操控者已退出会话")
		}
	}()

	uiLine(style(cGreen, "✓ 已建立 X25519 前向保密加密通道（"+sanitizeSingleLine(sess.TransportDesc())+"）"))
	uiLine(style(cYellow, "⏳ 正在等待被操控者（B）在屏幕上选择开放范围并确认..."))

	var grant AccessGrant
	if err := sess.CallContext(ctx, "session.request_access", AccessRequest{
		ClientInfo:   host,
		Mode:         "assist",
		ClientID:     clientID,
		AttemptSeq:   attemptSeq.Add(1),
		Capabilities: localCaps,
	}, &grant, 5*time.Minute, nil); err != nil {
		uiLine(style(cRed, "✗ 等待授权失败："+sanitizeSingleLine(err.Error())))
		return nil
	}
	if !grant.Approved {
		uiLine(style(cRed, "✗ 对方未批准本次连接："+sanitizeSingleLine(grant.Reason)))
		audit.Record("A", "access_denied", "", grant.Reason, false, nil)
		return nil
	}
	sess.SetPeerCapabilities(grant.Capabilities)
	sess.projectPeerID = projectPeerID(key, grant.Scope)

	safeHost := sanitizeSingleLine(grant.SysInfo.Hostname)
	safeDistro := sanitizeSingleLine(grant.SysInfo.Distro)
	safeScope := sanitizeSingleLine(grant.Scope)
	execAllowed := grant.SysInfo.ExecAllowed

	audit.Record("A", "session_connected", safeHost, "链路="+sess.TransportDesc()+" 授权="+safeScope, true, nil)

	scopeBadge := badge(cGreen, "全部可查 · 允许命令")
	if !execAllowed {
		scopeBadge = badge(cYellow, "受限目录 · 禁远程命令")
	}
	uiBlank()
	uiCard("远程协助已接通", cGreen, []string{
		uiKV("远端主机", fmt.Sprintf("%s  (%s/%s · %s)", style(cBold, safeHost), sanitizeSingleLine(grant.SysInfo.OS), sanitizeSingleLine(grant.SysInfo.Arch), safeDistro)),
		uiKV("授权模式", scopeBadge+"  "+safeScope),
		uiKV("传输链路", style(cCyan, sanitizeSingleLine(sess.TransportDesc()))),
	})

	ai, aiErr := startAIServerWithMeta(roleCtx, ref, audit, cfg.WorkDir, buildAISessionMeta(cfg.RelayURL, grant))
	if aiErr != nil {
		uiLine(style(cYellow, "⚠ 本机 AI 接口启动失败："+sanitizeSingleLine(aiErr.Error())))
	} else {
		activeAI.Store(ai)
		defer ai.Close()
		ai.SetActivityHook(func(source, tool, target string, dur time.Duration, err error) {
			tag := style(cMag, "[AI 协同]")
			status := style(cGreen, "✓")
			if err != nil {
				status = style(cRed, "✗")
			}
			msg := fmt.Sprintf("\n  %s %s %s", tag, status, tool)
			if t := sanitizeSingleLine(target); t != "" {
				msg += "  " + style(cDim, truncateDisplay(t, 48))
			}
			msg += style(cDim, fmt.Sprintf(" (%dms)", dur.Milliseconds()))
			if err != nil {
				msg += " " + style(cRed, truncateDisplay(sanitizeSingleLine(err.Error()), 40))
			}
			fmt.Println(msg)
		})
		printAICompactBox(ai, execAllowed)
	}

	return operatorInteractiveShell(roleCtx, ref, ai, safeHost, execAllowed, audit, cfg.WorkDir)
}

func operatorInteractiveShell(
	ctx context.Context,
	ref *SessionRef,
	ai *AIServer,
	peerHost string,
	execAllowed bool,
	audit *AuditLogger,
	workDir string,
) error {
	curPath := "."
	dispPath := "."
	offset := 0
	var currentItems []FileItem

	if strings.TrimSpace(peerHost) == "" {
		peerHost = "远端B"
	}

	refreshList := func() {
		var rep ListReply
		if err := callIdempotentWithReconnect(ctx, ref, "fs.list", map[string]any{"path": curPath, "offset": offset, "limit": 50}, &rep, 20*time.Second, nil); err != nil {
			uiLine(style(cRed, "✗ 列目录失败："+sanitizeSingleLine(err.Error())))
			return
		}
		currentItems = rep.Items
		if p := sanitizeSingleLine(rep.CurrentPath); p != "" {
			dispPath = p
		} else {
			dispPath = sanitizeSingleLine(curPath)
		}

		uiBlank()
		uiRule()
		uiLine(style(cBold, "📂 "+peerHost+" : ") + style(cCyan+cBold, dispPath) + style(cDim, fmt.Sprintf("  （共 %d 项）", rep.Total)))
		uiRule()
		if len(rep.Items) == 0 {
			uiLine(style(cDim, "  （空目录）"))
		}
		for i, it := range rep.Items {
			safeName := sanitizeSingleLine(it.Name)
			nameCol := truncateDisplay(safeName, 38)
			var tag, nameStyled, metaCol string
			switch it.Kind {
			case "drive":
				tag = style(cCyan+cBold, "[磁盘]")
				nameStyled = style(cCyan+cBold, padRightDisplay(nameCol, 38))
				if it.TotalBytes > 0 {
					usedPct := float64(it.TotalBytes-it.FreeBytes) * 100.0 / float64(it.TotalBytes)
					metaCol = renderGaugeBar(usedPct, 10) + style(cDim, fmt.Sprintf("  剩余 %s / %s", FormatBytes(it.FreeBytes), FormatBytes(it.TotalBytes)))
				}
			case "dir":
				tag = style(cCyan, "[目录]")
				nameStyled = style(cCyan, padRightDisplay(truncateDisplay(safeName+"/", 38), 38))
				metaCol = style(cDim, "       -")
			case "file":
				tag = style(cDim, "[文件]")
				nameStyled = padRightDisplay(nameCol, 38)
				metaCol = style(cDim, padLeftDisplay(FormatBytes(it.Size), 10))
			default:
				tag = style(cYellow, "[特殊]")
				nameStyled = style(cDim, padRightDisplay(nameCol, 38))
				metaCol = style(cDim, "       -")
			}
			if it.ModTime != "" && it.Kind != "drive" {
				metaCol += style(cDim, "  "+sanitizeSingleLine(it.ModTime))
			}
			uiLine(fmt.Sprintf("%s  %s  %s  %s", style(cBold, fmt.Sprintf("%2d", i+1)), tag, nameStyled, metaCol))
		}
		if rep.HasMore {
			uiLine(style(cYellow, "    … 输入 more 翻看下一页"))
		}
		uiRule()
		cmdBar := "编号=进入/查看 │ ..=上级 │ cd/ls │ r=读文本 │ tail=看末尾 │ edit=本机打开编辑 │ grep=搜索 │ put/get │ putdir/getdir"
		if execAllowed {
			cmdBar += " │ !=执行命令"
		}
		uiLine(style(cDim, cmdBar))
		extraBar := "mkdir / mv / rm / write"
		if sess := ref.Session(); sess != nil && sess.PeerHasCap(CapUploadGuardV1) {
			extraBar += " │ project=代码协助(含保存自动同步)"
		}
		extraBar += " │ rollback=回滚本次 │ info=体征 │ ai=AI/MCP │ help │ menu/exit=回主菜单"
		uiLine(style(cDim, extraBar))
	}

	refreshList()
	con := term.Shared()

	resolveByIndexOrPath := func(arg string) (string, string) {
		arg = CleanUserPath(arg)
		if idx, err := strconv.Atoi(arg); err == nil && idx >= 1 && idx <= len(currentItems) {
			return currentItems[idx-1].Path, currentItems[idx-1].Kind
		}
		if strings.HasPrefix(arg, "/") || (len(arg) >= 2 && arg[1] == ':') || curPath == "." || curPath == "/" {
			return arg, ""
		}
		return strings.TrimSuffix(curPath, "/") + "/" + arg, ""
	}

	for {
		shortPromptPath := truncateDisplay(dispPath, 26)
		promptStr := fmt.Sprintf("\n  %s %s %s ",
			style(cCyan+cBold, "操控A"),
			style(cDim, "["+truncateDisplay(peerHost, 16)+" · "+shortPromptPath+"]"),
			style(cCyan+cBold, "›"),
		)
		raw, err := con.Prompt(ctx, promptStr)
		if err != nil {
			if ctx.Err() != nil {
				uiBlank()
				uiLine(style(cYellow, "已退出当前操控会话。"))
				return nil
			}
			return err
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "!") {
			runRemoteExecUI(ctx, ref, strings.TrimSpace(line[1:]), curPath, execAllowed, audit)
			continue
		}

		cmd, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)

		switch strings.ToLower(cmd) {
		case "exit", "quit", "menu", "back":
			uiLine(style(cDim, "已断开当前协助会话并返回主菜单。"))
			return nil
		case "rollback", "rb":
			if runOperatorRollbackUI(ctx, ref) {
				refreshList()
			}
		case "help", "?":
			printOperatorHelp(execAllowed)
		case "ai":
			printAIBox(ai, execAllowed)
		case "project":
			remoteDir := ""
			if rest != "" {
				var kind string
				remoteDir, kind = resolveByIndexOrPath(rest)
				if kind != "" && kind != "dir" && kind != "drive" {
					uiLine(style(cYellow, "请选择远端文件夹。"))
					continue
				}
			}
			if err := runProjectMenu(ctx, ref, workDir, curPath, remoteDir, audit); err != nil && ctx.Err() == nil {
				uiLine(style(cRed, "✗ 代码协助："+sanitizeSingleLine(err.Error())))
			}
		case "info":
			renderRemoteSysInfoCard(ctx, ref)
		case "ls", "dir":
			if rest != "" {
				p, _ := resolveByIndexOrPath(rest)
				curPath = p
			}
			offset = 0
			refreshList()
		case "more":
			offset += 50
			refreshList()
		case "..":
			curPath = stepUpVirtPath(curPath)
			offset = 0
			refreshList()
		case "cd":
			if rest == "" || rest == "/" {
				curPath = "."
			} else if rest == ".." {
				curPath = stepUpVirtPath(curPath)
			} else {
				p, _ := resolveByIndexOrPath(rest)
				curPath = p
			}
			offset = 0
			refreshList()
		case "r", "read", "cat":
			if rest == "" {
				uiLine(style(cYellow, "用法: r <编号或文件路径>"))
				continue
			}
			target, _ := resolveByIndexOrPath(rest)
			readRemoteFileUI(ctx, ref, target)
		case "tail":
			fileArg, countArg := splitTwoArgs(rest)
			if fileArg == "" {
				uiLine(style(cYellow, "用法: tail <编号或文件路径> [行数，默认 100，最大 1000]"))
				continue
			}
			lineCount := 100
			if countArg != "" {
				n, nErr := strconv.Atoi(countArg)
				if nErr != nil || n <= 0 {
					uiLine(style(cYellow, "行数必须为正整数（1 ~ 1000），例如: tail app.log 200"))
					continue
				}
				lineCount = n
			}
			target, _ := resolveByIndexOrPath(fileArg)
			tailRemoteFileUI(ctx, ref, target, lineCount)
		case "edit", "e":
			if rest == "" {
				uiLine(style(cYellow, "用法: edit <编号或远端文件路径>  （拉取单个文件在本机 VS Code/编辑器撰写并覆盖回传）"))
				continue
			}
			target, kind := resolveByIndexOrPath(rest)
			if kind == "dir" || kind == "drive" {
				uiLine(style(cYellow, "目标是文件夹，如需拉取整个项目用 VS Code 编辑请使用: project "+sanitizeSingleLine(target)))
				continue
			}
			if err := runSingleFileEditUI(ctx, ref, workDir, target, audit); err != nil && ctx.Err() == nil {
				uiLine(style(cRed, "✗ 单文件编辑失败："+sanitizeSingleLine(err.Error())))
			} else {
				refreshList()
			}
		case "grep", "search":
			queryArg, pathArg := splitTwoArgs(rest)
			if queryArg == "" {
				uiLine(style(cYellow, "用法: grep <搜索关键词> [远端目录或文件路径]"))
				continue
			}
			searchPath := curPath
			if pathArg != "" {
				searchPath, _ = resolveByIndexOrPath(pathArg)
			}
			var sRep SearchReply
			if err := callIdempotentWithReconnect(ctx, ref, "fs.search", SearchRequest{
				Path:       searchPath,
				Query:      queryArg,
				MaxResults: 100,
			}, &sRep, 60*time.Second, nil); err != nil {
				uiLine(style(cRed, "✗ 搜索失败："+sanitizeSingleLine(err.Error())))
				continue
			}
			uiLine(style(cCyan+cBold, fmt.Sprintf("🔍 检索完成（扫描 %d 个文件，命中 %d 处）:", sRep.ScannedFiles, len(sRep.Matches))))
			for _, m := range sRep.Matches {
				uiLine(fmt.Sprintf("  %s:%s  %s", style(cGreen, sanitizeSingleLine(m.Path)), style(cYellow, strconv.Itoa(m.Line)), sanitizeSingleLine(m.Text)))
			}
			if sRep.Truncated {
				uiLine(style(cYellow, "  （结果已达显示上限，建议缩小目录或细化关键词）"))
			}
		case "exec":
			if rest == "" {
				uiLine(style(cYellow, "用法: exec <要在B端执行的命令>  （也可直接输 ! <命令>）"))
				continue
			}
			runRemoteExecUI(ctx, ref, rest, curPath, execAllowed, audit)
		case "mkdir":
			if rest == "" {
				uiLine(style(cYellow, "用法: mkdir <新目录路径>"))
				continue
			}
			target, _ := resolveByIndexOrPath(rest)
			var out map[string]any
			if err := callMutatingOnce(ctx, ref, "fs.mkdir", map[string]string{"path": target}, &out, 15*time.Second, nil); err != nil {
				uiLine(style(cRed, "✗ 创建失败："+sanitizeSingleLine(err.Error())))
			} else {
				uiLine(style(cGreen, "✓ 已创建文件夹："+sanitizeSingleLine(target)))
				refreshList()
			}
		case "rm", "del", "delete":
			if rest == "" {
				uiLine(style(cYellow, "用法: rm <编号或路径>"))
				continue
			}
			target, _ := resolveByIndexOrPath(rest)
			confirm, _ := promptText(ctx, fmt.Sprintf("确认删除远端 %s 吗？（输入 YES 确认，其他取消）", sanitizeSingleLine(target)))
			if !strings.EqualFold(confirm, "YES") {
				uiLine(style(cDim, "已取消删除。"))
				continue
			}
			var out map[string]any
			if err := callMutatingOnce(ctx, ref, "fs.delete", map[string]any{"path": target, "recursive": true}, &out, 30*time.Second, nil); err != nil {
				uiLine(style(cRed, "✗ 删除失败："+sanitizeSingleLine(err.Error())))
			} else {
				uiLine(style(cGreen, "✓ 已删除："+sanitizeSingleLine(target)))
				refreshList()
			}
		case "mv", "move", "ren":
			srcArg, dstArg := splitTwoArgs(rest)
			if srcArg == "" || dstArg == "" {
				uiLine(style(cYellow, "用法: mv <原路径或编号> <新路径>"))
				continue
			}
			srcP, _ := resolveByIndexOrPath(srcArg)
			dstP, _ := resolveByIndexOrPath(dstArg)
			var out map[string]any
			if err := callMutatingOnce(ctx, ref, "fs.move", map[string]string{"src": srcP, "dst": dstP}, &out, 20*time.Second, nil); err != nil {
				uiLine(style(cRed, "✗ 移动/重命名失败："+sanitizeSingleLine(err.Error())))
			} else {
				uiLine(style(cGreen, fmt.Sprintf("✓ 已移动：%s -> %s", sanitizeSingleLine(srcP), sanitizeSingleLine(dstP))))
				refreshList()
			}
		case "write":
			fileArg, textContent := splitPathAndRawContent(rest)
			if fileArg == "" {
				uiLine(style(cYellow, "用法: write <远端文件路径> <文本内容（可留空创建0字节文件）>"))
				continue
			}
			dstP, _ := resolveByIndexOrPath(fileArg)
			var out map[string]any
			if err := callMutatingOnce(ctx, ref, "fs.write", map[string]any{
				"path":     dstP,
				"data":     []byte(textContent),
				"offset":   0,
				"truncate": true,
			}, &out, 30*time.Second, nil); err != nil {
				uiLine(style(cRed, "✗ 写入失败："+sanitizeSingleLine(err.Error())))
			} else {
				uiLine(style(cGreen, fmt.Sprintf("✓ 已写入 %s（%d 字节）", sanitizeSingleLine(dstP), len(textContent))))
				refreshList()
			}
		case "put", "upload":
			localArg, remoteArg := splitTwoArgs(rest)
			if localArg == "" {
				uiLine(style(cYellow, "用法: put <本机文件路径> [远端保存路径]"))
				continue
			}
			dest := curPath
			if remoteArg != "" {
				dest, _ = resolveByIndexOrPath(remoteArg)
			}
			res, uErr := SendFileResilient(
				ctx,
				ref.AcquireForTransfer,
				localArg,
				dest,
				renderProgressBar,
				nil,
			)
			fmt.Println()
			if uErr != nil {
				uiLine(style(cRed, "✗ 上传失败："+sanitizeSingleLine(uErr.Error())))
			} else {
				uiLine(style(cGreen, fmt.Sprintf("✓ 上传并校验成功：%s（SHA256=%s...）", sanitizeSingleLine(res.SavedPath), res.VerifiedSHA[:16])))
				refreshList()
			}
		case "get", "download":
			remoteArg, localArg := splitTwoArgs(rest)
			if remoteArg == "" {
				uiLine(style(cYellow, "用法: get <编号或远端文件路径> [本机保存路径]"))
				continue
			}
			remP, _ := resolveByIndexOrPath(remoteArg)
			if localArg == "" {
				localArg = "."
			}
			saved, dErr := DownloadRemoteFileResilient(ctx, func(connectCtx context.Context, attempt int) (*MuxSession, error) {
				transferSess, _, connectErr := ref.AcquireForTransfer(connectCtx, attempt)
				return transferSess, connectErr
			}, remP, localArg, renderProgressBar)
			fmt.Println()
			if dErr != nil {
				uiLine(style(cRed, "✗ 下载失败："+sanitizeSingleLine(dErr.Error())))
			} else {
				uiLine(style(cGreen, "✓ 已下载并校验通过："+sanitizeSingleLine(saved)))
			}
		case "putdir":
			localDir, remoteDir := splitTwoArgs(rest)
			if localDir == "" {
				uiLine(style(cYellow, "用法: putdir <本机文件夹路径> [远端目标文件夹路径]"))
				continue
			}
			dest := curPath
			if remoteDir != "" {
				dest, _ = resolveByIndexOrPath(remoteDir)
			} else {
				base := filepath.Base(CleanUserPath(localDir))
				if dest == "." || dest == "/" {
					dest = base
				} else {
					dest = strings.TrimSuffix(dest, "/") + "/" + base
				}
			}
			uiLine(style(cDim, "⟳ 正在打包并安全上传目录..."))
			res, dErr := UploadDirectoryTarGz(ctx, ref, localDir, dest)
			if dErr != nil {
				uiLine(style(cRed, "✗ 目录上传失败："+sanitizeSingleLine(dErr.Error())))
			} else {
				uiLine(style(cGreen, fmt.Sprintf("✓ 目录上传解包完成：%s（共 %d 项，归档 %s）", sanitizeSingleLine(res.RemoteDir), res.FileCount, FormatBytes(res.ArchiveBytes))))
				refreshList()
			}
		case "getdir":
			remoteDir, localDir := splitTwoArgs(rest)
			if remoteDir == "" {
				uiLine(style(cYellow, "用法: getdir <编号或远端文件夹路径> [本机保存文件夹路径]"))
				continue
			}
			remP, _ := resolveByIndexOrPath(remoteDir)
			uiLine(style(cDim, "⟳ 正在请求远端打包并安全下载目录..."))
			res, dErr := DownloadDirectoryTarGz(ctx, ref, remP, localDir)
			if dErr != nil {
				uiLine(style(cRed, "✗ 目录下载失败："+sanitizeSingleLine(dErr.Error())))
			} else {
				uiLine(style(cGreen, fmt.Sprintf("✓ 目录已下载解包至本机：%s（共 %d 项，归档 %s）", sanitizeSingleLine(res.LocalDir), res.FileCount, FormatBytes(res.ArchiveBytes))))
			}
		default:
			if idx, nErr := strconv.Atoi(line); nErr == nil && idx >= 1 && idx <= len(currentItems) {
				it := currentItems[idx-1]
				if it.Kind == "dir" || it.Kind == "drive" {
					curPath = it.Path
					offset = 0
					refreshList()
				} else if it.Kind == "file" {
					readRemoteFileUI(ctx, ref, it.Path)
				} else {
					uiLine(style(cYellow, "该条目为符号链接或特殊设备。"))
				}
				continue
			}
			uiLine(style(cYellow, "未知指令。输入 help 查看完整命令速查表。"))
		}
	}
}

func renderRemoteSysInfoCard(ctx context.Context, ref *SessionRef) {
	var info SysInfoReply
	if err := callIdempotentWithReconnect(ctx, ref, "sys.info", nil, &info, 15*time.Second, nil); err != nil {
		uiLine(style(cRed, "✗ 获取系统信息失败："+sanitizeSingleLine(err.Error())))
		return
	}
	curDesc := ""
	if s := ref.Session(); s != nil {
		curDesc = s.TransportDesc()
	}
	rows := []string{
		uiKV("远端主机", fmt.Sprintf("%s  (%s/%s · %s · %d 核)",
			style(cBold, sanitizeSingleLine(info.Hostname)),
			sanitizeSingleLine(info.OS),
			sanitizeSingleLine(info.Arch),
			sanitizeSingleLine(info.Distro),
			info.CPUs)),
	}
	if info.CPUUsagePct != nil {
		line := renderGaugeBar(*info.CPUUsagePct, 14) + style(cDim, fmt.Sprintf("  (采样窗口 %dms)", info.CPUWindowMs))
		if info.LoadAvg != "" {
			line += style(cDim, "  Load: "+sanitizeSingleLine(info.LoadAvg))
		}
		rows = append(rows, uiKV("CPU 负载", line))
	}
	if info.MemTotalBytes > 0 {
		used := uint64(0)
		if info.MemTotalBytes > info.MemAvailBytes {
			used = info.MemTotalBytes - info.MemAvailBytes
		}
		pct := float64(used) * 100.0 / float64(info.MemTotalBytes)
		rows = append(rows, uiKV("物理内存", renderGaugeBar(pct, 14)+style(cDim, fmt.Sprintf("  可用 %s / 总计 %s",
			FormatBytes(int64(info.MemAvailBytes)), FormatBytes(int64(info.MemTotalBytes))))))
	}
	if info.DiskTotalBytes > 0 {
		used := uint64(0)
		if info.DiskTotalBytes > info.DiskFreeBytes {
			used = info.DiskTotalBytes - info.DiskFreeBytes
		}
		pct := float64(used) * 100.0 / float64(info.DiskTotalBytes)
		rows = append(rows, uiKV("当前磁盘", renderGaugeBar(pct, 14)+style(cDim, fmt.Sprintf("  剩余 %s / 总计 %s",
			FormatBytes(int64(info.DiskFreeBytes)), FormatBytes(int64(info.DiskTotalBytes))))))
	}
	rows = append(rows,
		uiKV("开放范围", sanitizeSingleLine(info.Scope)),
		uiKV("工作目录", sanitizeSingleLine(info.DefaultDir)),
		uiKV("当前链路", style(cCyan, sanitizeSingleLine(curDesc))+"  "+style(cDim, "远端时间 "+sanitizeSingleLine(info.ServerTime))),
	)
	uiBlank()
	uiCard("远端设备实时体征", cCyan, rows)
}

func printOperatorHelp(execAllowed bool) {
	cmdLine := "! <命令>              在 B 端执行 Shell/PowerShell 命令并实时流式回显"
	if !execAllowed {
		cmdLine = style(cDim, "! <命令>              （当前单文件夹沙箱模式已禁用远程命令）")
	}
	uiBlank()
	uiCard("操控者（A）指令速查表", cCyan, []string{
		"<编号>                进入对应目录/磁盘，或直接分段阅读对应文本文件",
		".. / cd <路径>        返回上级 / 切换目录（Windows 全盘支持 cd D:/）",
		"ls [路径] / more      刷新当前目录列表 / 翻看下一页",
		"r <编号或路径>        从头分段阅读 UTF-8 文本日志（多字节边界保护零乱码）",
		"tail <路径> [行数]    直达大文件末尾查看最后 N 行日志（默认 100 行，上限 1000）",
		"edit <编号或路径>     单文件秒拉 -> 自选本机编辑器(可设默认/记事本兜底) -> 回车或 Ctrl+S 覆盖回传",
		"grep <词> [路径]      在远端授权目录内检索关键字行号与内容",
		"put <本地> [远端]     分块 SHA-256 校验上传大文件（支持断点续传与重连）",
		"get <远端> [本地]     单句柄二进制流校验下载大文件至本机",
		"putdir / getdir       将整个文件夹流式打包为防逃逸 tar.gz 上传或下载",
		"project [远端目录]    拉取代码到本机用 IDE 编辑（自动过滤依赖目录 · 支持保存自动同步）",
		"write <路径> <正文>   新建或覆盖文本文件（原样保留正文引号与格式）",
		"mkdir / mv / rm       创建子目录 / 移动重命名 / 删除文件或目录",
		cmdLine,
		"rollback / rb         预览并回滚当前这一次连接对远端产生的文件改动（不影响历史记录）",
		"info / ai             实时硬件体征卡片 / 展开本机 AI & MCP 接口说明",
		"menu / back / exit    断开当前协助并返回主菜单（主菜单选 0 退出整个程序）",
	})
}

func runOperatorRollbackUI(ctx context.Context, ref *SessionRef) bool {
	sess := ref.Session()
	if sess == nil || !sess.PeerHasCap(CapOnlineRollbackV1) {
		uiLine(style(cYellow, "对端版本暂不支持在线回滚指令，请在 B 端主菜单选择「4  B 端会话回滚恢复」。"))
		return false
	}
	var detail RollbackSessionDetail
	if err := callIdempotentWithReconnect(ctx, ref, "session.rollback_preview", nil, &detail, 15*time.Second, nil); err != nil {
		uiLine(style(cRed, "✗ 获取远端当前会话回滚预览失败："+sanitizeSingleLine(err.Error())))
		return false
	}
	if len(detail.Changes) == 0 && detail.Info.OpCount == 0 {
		uiLine(style(cDim, "当前这一次协助会话尚未对远端文件产生修改，无需回滚。"))
		return false
	}
	renderRollbackDetailCard("当前远端会话回滚预览（仅撤销本次连接）", detail)
	uiLine(style(cDim, "说明：A 端仅可回滚当前这一次会话内受保护的文件改动，不能跨越历史会话或强制覆盖 B 端外部二次修改。"))
	uiBlank()
	confirm, pErr := promptText(ctx, "确认向 B 端请求回滚当前会话改动并开启新恢复点吗？（输入 YES 确认，其他取消）")
	if pErr != nil || !strings.EqualFold(confirm, "YES") {
		uiLine(style(cDim, "已取消回滚。"))
		return false
	}
	var rep OnlineRollbackReply
	if err := callMutatingOnce(ctx, ref, "session.rollback", map[string]any{}, &rep, 60*time.Second, nil); err != nil {
		uiLine(style(cRed, "✗ 在线回滚失败："+sanitizeSingleLine(err.Error())))
		return false
	}
	uiLine(style(cGreen+cBold, "✓ "+sanitizeSingleLine(rep.Message)))
	return true
}

func stepUpVirtPath(p string) string {
	s := strings.TrimSuffix(strings.ReplaceAll(p, "\\", "/"), "/")
	if s == "" || s == "." || s == "/" {
		return "."
	}
	if len(s) == 2 && s[1] == ':' {
		return "."
	}
	parent := path.Dir(s)
	if parent == "." || parent == "/" {
		if strings.HasPrefix(s, "/") {
			return "/"
		}
		return "."
	}
	return parent
}

// splitPathAndRawContent 专供 write <path> <rawContent> 使用：仅清理首个路径参数，100% 原样保留后续文本正文的首尾引号。
func splitPathAndRawContent(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := strings.IndexByte(s[1:], q)
		if end >= 0 {
			first := CleanUserPath(s[1 : end+1])
			rest := strings.TrimPrefix(s[end+2:], " ")
			return first, rest
		}
	}
	a, b, found := strings.Cut(s, " ")
	if !found {
		return CleanUserPath(a), ""
	}
	return CleanUserPath(a), b
}

func splitTwoArgs(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	if s[0] == '"' || s[0] == '\'' {
		q := s[0]
		end := strings.IndexByte(s[1:], q)
		if end >= 0 {
			first := s[1 : end+1]
			rest := strings.TrimSpace(s[end+2:])
			return first, CleanUserPath(rest)
		}
	}
	a, b, _ := strings.Cut(s, " ")
	return CleanUserPath(a), CleanUserPath(b)
}

func readRemoteFileUI(ctx context.Context, ref *SessionRef, remotePath string) {
	var off int64
	con := term.Shared()
	for {
		var rep ReadReply
		err := callIdempotentWithReconnect(ctx, ref, "fs.read", map[string]any{
			"path":      remotePath,
			"offset":    off,
			"length":    128 * 1024,
			"utf8_safe": true,
		}, &rep, 25*time.Second, nil)
		if err != nil {
			uiLine(style(cRed, "✗ 读取失败："+sanitizeSingleLine(err.Error())))
			return
		}
		if rep.IsBinary {
			uiLine(style(cYellow, fmt.Sprintf("该文件为二进制文件（大小 %s），请使用 `get %s` 下载到本地或通过 AI / MCP 接口处理。", FormatBytes(rep.Size), sanitizeSingleLine(remotePath))))
			return
		}
		uiBlank()
		uiLine(style(cBold+cCyan, fmt.Sprintf("── %s （偏移 %s / 总大小 %s）──", sanitizeSingleLine(rep.Path), FormatBytes(rep.Offset), FormatBytes(rep.Size))))
		if rep.Text != nil {
			clean := sanitizeDisplayText(*rep.Text)
			fmt.Print(clean)
			if len(clean) > 0 && !strings.HasSuffix(clean, "\n") {
				fmt.Println()
			}
		}
		off = rep.NextOff
		if rep.Done {
			uiLine(style(cDim, "── 已到达文件末尾 ──"))
			return
		}
		ans, pErr := con.Prompt(ctx, style(cDim, fmt.Sprintf("  已显示 %s / %s，回车继续阅读下一段，输入 q 返回目录: ", FormatBytes(off), FormatBytes(rep.Size))))
		if pErr != nil || strings.EqualFold(strings.TrimSpace(ans), "q") {
			return
		}
	}
}

func extractTailLines(text string, partialStart bool, maxLines int) []string {
	if maxLines <= 0 {
		maxLines = 100
	}
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	if partialStart {
		if idx := strings.IndexByte(norm, '\n'); idx >= 0 {
			norm = norm[idx+1:]
		}
	}
	norm = strings.TrimSuffix(norm, "\n")
	if norm == "" {
		return nil
	}
	lines := strings.Split(norm, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}

func tailRemoteFileUI(ctx context.Context, ref *SessionRef, remotePath string, lineCount int) {
	if lineCount <= 0 {
		lineCount = 100
	}
	if lineCount > 1000 {
		lineCount = 1000
	}
	const tailWindow int64 = 256 * 1024
	var rep ReadReply
	err := callIdempotentWithReconnect(ctx, ref, "fs.read", map[string]any{
		"path":      remotePath,
		"offset":    0,
		"length":    tailWindow,
		"utf8_safe": true,
	}, &rep, 25*time.Second, nil)
	if err != nil {
		uiLine(style(cRed, "✗ 读取失败："+sanitizeSingleLine(err.Error())))
		return
	}
	if rep.IsBinary {
		uiLine(style(cYellow, fmt.Sprintf("该文件为二进制文件（大小 %s），请使用 `get %s` 下载至本机。", FormatBytes(rep.Size), sanitizeSingleLine(remotePath))))
		return
	}
	partialStart := false
	if rep.Size > tailWindow {
		startOff := rep.Size - tailWindow
		var tailRep ReadReply
		err = callIdempotentWithReconnect(ctx, ref, "fs.read", map[string]any{
			"path":      remotePath,
			"offset":    startOff,
			"length":    tailWindow,
			"utf8_safe": true,
		}, &tailRep, 25*time.Second, nil)
		if err != nil {
			uiLine(style(cRed, "✗ 读取文件末尾失败："+sanitizeSingleLine(err.Error())))
			return
		}
		if tailRep.IsBinary {
			uiLine(style(cYellow, fmt.Sprintf("该文件末尾包含二进制数据（大小 %s），请改用 `get` 下载。", FormatBytes(tailRep.Size))))
			return
		}
		rep = tailRep
		partialStart = true
	}
	text := ""
	if rep.Text != nil {
		text = *rep.Text
	}
	lines := extractTailLines(text, partialStart, lineCount)
	uiBlank()
	uiLine(style(cBold+cCyan, fmt.Sprintf("── %s 末尾（最近 %d 行 · 文件总大小 %s）──", sanitizeSingleLine(rep.Path), len(lines), FormatBytes(rep.Size))))
	if len(lines) == 0 {
		uiLine(style(cDim, "  （文件为空）"))
	} else {
		for _, ln := range lines {
			fmt.Println(sanitizeDisplayText(ln))
		}
	}
	uiLine(style(cDim, "── 末尾预览结束 ──"))
}

func runRemoteExecUI(ctx context.Context, ref *SessionRef, command, curVirtPath string, execAllowed bool, audit *AuditLogger) {
	if command == "" {
		return
	}
	if !execAllowed {
		uiLine(style(cYellow, "被操控端（B）选择了「限制在单个文件夹」，已硬性禁止远程命令执行（如需执行命令需 B 端授权「全部可查」）。"))
		return
	}
	audit.Record("A", "exec_send", command, "", true, nil)
	workDir := ""
	if curVirtPath != "." && curVirtPath != "/" {
		workDir = curVirtPath
	}
	uiLine(style(cDim, "▶ 正在 B 端执行: "+sanitizeSingleLine(command)))
	var streamed atomic.Bool
	var rep ExecReply
	err := callMutatingOnce(ctx, ref, "cmd.exec", ExecRequest{
		Command:    command,
		WorkDir:    workDir,
		TimeoutSec: 120,
	}, &rep, 130*time.Second, func(chunk []byte) {
		streamed.Store(true)
		_, _ = os.Stdout.Write([]byte(sanitizeDisplayText(string(chunk))))
	})
	if err != nil {
		uiLine(style(cRed, "✗ 命令执行未完成："+sanitizeSingleLine(err.Error())))
		return
	}
	if !streamed.Load() {
		if rep.Stdout != "" {
			cleanOut := sanitizeDisplayText(rep.Stdout)
			fmt.Print(cleanOut)
			if !strings.HasSuffix(cleanOut, "\n") {
				fmt.Println()
			}
		}
		if rep.Stderr != "" {
			cleanErr := sanitizeDisplayText(rep.Stderr)
			fmt.Print(style(cYellow, cleanErr))
			if !strings.HasSuffix(cleanErr, "\n") {
				fmt.Println()
			}
		}
	} else if rep.StreamCapped {
		// 当实时输出超过 4 MiB 流上限被限流时，补打服务端保留的末尾报错摘要，绝不漏掉最终堆栈！
		fmt.Println()
		uiLine(style(cYellow, "⚠ 实时流输出已达 4 MiB 保护上限，以下为末尾保留输出摘要："))
		if rep.Stdout != "" {
			tail := rep.Stdout
			if idx := strings.Index(tail, "...[已省略中间"); idx >= 0 {
				tail = tail[idx:]
			}
			cleanTail := sanitizeDisplayText(tail)
			fmt.Print(cleanTail)
			if !strings.HasSuffix(cleanTail, "\n") {
				fmt.Println()
			}
		}
		if rep.Stderr != "" {
			cleanErr := sanitizeDisplayText(rep.Stderr)
			fmt.Print(style(cYellow, cleanErr))
			if !strings.HasSuffix(cleanErr, "\n") {
				fmt.Println()
			}
		}
	}
	statusColor := cGreen
	if rep.ExitCode != 0 || rep.TimedOut {
		statusColor = cRed
	}
	extra := ""
	if rep.TimedOut {
		extra = " (执行超时已终止整棵进程树)"
	}
	uiLine(style(statusColor, fmt.Sprintf("[退出码: %d │ 耗时: %d ms │ 目录: %s]%s", rep.ExitCode, rep.DurationMs, sanitizeSingleLine(rep.WorkDir), extra)))
}
