package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// RunRoleLargeTransfer 承载选项 3「大文件 / 弱网传输专线」的独立发送端与单向安全接收端。
func RunRoleLargeTransfer(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	uiBlank()
	uiCard("选项 3 · 大文件 / 弱网极限传输专线", cMag, []string{
		"多窗口并发流水线 · 采样自适应压缩 · 块级独立 SHA-256 · 位图持久化断点续传",
	})
	uiBlank()

	sub, err := promptChoice(ctx, []string{
		style(cBold+cCyan, "1") + "  我要发送大文件   " + style(cDim, "输入接收方密钥，断网自动重连续传直至整文件哈希核验通过"),
		style(cBold+cGreen, "2") + "  我要接收大文件   " + style(cDim, "选定保存目录生成接收密钥，严格封禁任何远程命令与目录读取"),
		style(cDim, "0") + "  返回主菜单",
	}, 2)
	if err != nil || sub == 0 {
		return nil
	}

	if sub == 1 {
		return runDedicatedSender(ctx, cfg, audit)
	}
	return runDedicatedReceiver(ctx, cfg, audit)
}

func runDedicatedSender(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	var filePath string
	for {
		raw, err := promptText(ctx, "请输入或拖入要发送的本地大文件路径（输入 0 返回）:")
		if err != nil {
			return err
		}
		if raw == "0" || strings.EqualFold(raw, "exit") {
			return nil
		}
		cleaned := CleanUserPath(raw)
		st, sErr := os.Stat(cleaned)
		if sErr != nil || st.IsDir() {
			uiLine(style(cRed, "✗ 普通文件不存在或路径是目录，请重新输入："+sanitizeSingleLine(cleaned)))
			continue
		}
		filePath = cleaned
		uiLine(style(cGreen, fmt.Sprintf("✓ 待发文件: %s （%s）", sanitizeSingleLine(filepath.Base(filePath)), FormatBytes(st.Size()))))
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

	clientID := newRandomClientID()
	var attemptSeq atomic.Uint64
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

	dialTransfer := func(cCtx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
		for retry := 0; ; retry++ {
			if cCtx.Err() != nil {
				return nil, nil, cCtx.Err()
			}
			s, err := ConnectByKey(cCtx, key, func(msg string) {
				if attempt == 0 && retry == 0 {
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
			s.SetPullDataHandler(dispatchPullDataFrame)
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
			if attempt > 0 {
				fmt.Println()
				uiLine(style(cGreen, "✓ 弱网自动重连成功（"+sanitizeSingleLine(s.TransportDesc())+"），已按位图跳过已确认分块继续传输..."))
			} else {
				uiLine(style(cGreen, "✓ 专线已接通（"+sanitizeSingleLine(s.TransportDesc())+"），开始高速校验传输..."))
			}
			return s, router, nil
		}
	}

	ref := NewSessionRef(nil, nil, dialTransfer)
	ref.SetBaseContext(ctx)
	defer func() {
		if cur := ref.Session(); cur != nil {
			cur.CloseGracefully("大文件发送已完成")
		}
	}()

	t0 := time.Now()
	audit.Record("Sender", "large_send_start", filePath, "", true, nil)
	res, err := SendFileResilient(ctx, ref.AcquireForTransfer, filePath, "", renderProgressBar, func(note string) {
		fmt.Println()
		uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(note)))
	})
	fmt.Println()
	if err != nil {
		audit.Record("Sender", "large_send_failed", filePath, err.Error(), false, nil)
		uiLine(style(cRed, "✗ 传输未完成："+sanitizeSingleLine(err.Error())))
		return nil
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

func runDedicatedReceiver(ctx context.Context, cfg RuntimePaths, audit *AuditLogger) error {
	defaultRecv := filepath.Join(cfg.WorkDir, "received")
	_ = os.MkdirAll(defaultRecv, 0755)

	rawDir, err := promptText(ctx, fmt.Sprintf("请输入文件接收保存目录（直接回车默认保存到 %s）:", defaultRecv))
	if err != nil {
		return err
	}
	if rawDir == "0" || strings.EqualFold(rawDir, "exit") {
		return nil
	}
	saveDir := defaultRecv
	if rawDir != "" {
		saveDir = CleanUserPath(rawDir)
	}
	if err := os.MkdirAll(saveDir, 0755); err != nil {
		uiLine(style(cRed, "✗ 无法创建保存目录："+sanitizeSingleLine(err.Error())))
		return nil
	}
	box, err := OpenFSBox(false, saveDir)
	if err != nil {
		uiLine(style(cRed, "✗ "+sanitizeSingleLine(err.Error())))
		return nil
	}
	box.rollbackWorkDir = cfg.WorkDir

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
	defer hostEp.Close()

	recvCtx, stopRecv := context.WithCancel(ctx)
	defer stopRecv()

	ctrl := NewEndpointController(recvCtx, audit, nil, func(msg string) {
		uiLine(style(cGreen, "  ✓ "+sanitizeSingleLine(msg)))
	})
	ctrl.PreApproveReceiveOnly(box)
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
	rows = append(rows, style(cDim, "支持断网无限次重连断点续收。全部接收完毕后输入 exit 回车返回主菜单。"))

	uiBlank()
	uiCard("大文件接收专线已开启", cGreen, rows)

	// 复用串行受管 exitWatchController，确保退出回主菜单前同步等待后台读协程排空结束，绝不吞掉主菜单首行输入！
	exitWatch := newExitWatchController(recvCtx, func() {
		stopRecv()
	})
	defer exitWatch.Pause()

	for {
		sess, aErr := hostEp.AcceptSession(recvCtx)
		if aErr != nil {
			exitWatch.Pause()
			ctrl.Close()
			uiLine(style(cDim, "已关闭大文件接收专线。"))
			return nil
		}
		ctrl.BindSession(sess, nil)
	}
}
