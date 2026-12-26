package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"remoteassist/internal/term"
)

const (
	AppVersion = "1.1.0"

	cReset  = "\x1b[0m"
	cBold   = "\x1b[1m"
	cDim    = "\x1b[2m"
	cCyan   = "\x1b[36m"
	cGreen  = "\x1b[32m"
	cYellow = "\x1b[33m"
	cRed    = "\x1b[31m"
	cMag    = "\x1b[35m"
	cBlue   = "\x1b[34m"
)

func style(c, s string) string { return c + s + cReset }

func badge(c, label string) string {
	return style(c+cBold, "["+label+"]")
}

func uiLine(s string) { fmt.Println("  " + s) }

func uiBlank() { fmt.Println() }

func uiRule() {
	fmt.Println(style(cDim, "  ──────────────────────────────────────────────────────────────────"))
}

// visibleWidth 计算去除 ANSI 转义序列后的终端实际显示列宽（东亚宽字符计 2 列）。
func visibleWidth(s string) int {
	w := 0
	for i := 0; i < len(s); {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < len(s) {
				i++
			}
			continue
		}
		r, sz := decodeFirstRune(s[i:])
		i += sz
		w += runeDisplayWidth(r)
	}
	return w
}

func decodeFirstRune(s string) (rune, int) {
	for _, r := range s {
		return r, len(string(r))
	}
	return 0, 1
}

func runeDisplayWidth(r rune) int {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return 0
	}
	if unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana) ||
		(r >= 0xFF01 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x3000 && r <= 0x303F) {
		return 2
	}
	return 1
}

func padRightDisplay(s string, targetCols int) string {
	cur := visibleWidth(s)
	if cur >= targetCols {
		return s
	}
	return s + strings.Repeat(" ", targetCols-cur)
}

func padLeftDisplay(s string, targetCols int) string {
	cur := visibleWidth(s)
	if cur >= targetCols {
		return s
	}
	return strings.Repeat(" ", targetCols-cur) + s
}

func truncateDisplay(s string, maxCols int) string {
	if maxCols <= 3 || visibleWidth(s) <= maxCols {
		return s
	}
	var b strings.Builder
	cols := 0
	for _, r := range s {
		rw := runeDisplayWidth(r)
		if cols+rw > maxCols-1 {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		cols += rw
	}
	return b.String()
}

// uiKV 生成固定标签列宽的键值展示行，使多行状态卡片严格对齐。
func uiKV(label, val string) string {
	return style(cDim, padRightDisplay(label, 10)) + " " + val
}

// uiCard 渲染现代圆角信息卡片（╭─ 标题 ─╮ ... ╰────╯）。
func uiCard(title, borderColor string, lines []string) {
	innerWidth := 64
	titlePlain := ""
	if title != "" {
		titlePlain = " " + title + " "
	}
	titleW := visibleWidth(titlePlain)
	if titleW+6 > innerWidth {
		innerWidth = titleW + 6
	}
	for _, ln := range lines {
		if lw := visibleWidth(ln) + 2; lw > innerWidth && lw <= 96 {
			innerWidth = lw
		}
	}

	topFill := max(1, innerWidth-titleW-1)
	top := "  " + style(borderColor, "╭─")
	if title != "" {
		top += style(borderColor+cBold, titlePlain)
	}
	top += style(borderColor, strings.Repeat("─", topFill)+"╮")
	fmt.Println(top)

	for _, ln := range lines {
		lw := visibleWidth(ln)
		if lw <= innerWidth-2 {
			pad := strings.Repeat(" ", (innerWidth-2)-lw)
			fmt.Println("  " + style(borderColor, "│") + " " + ln + pad + " " + style(borderColor, "│"))
		} else {
			// 超宽内容（如长 URL）保留左边框引导，避免破坏可复制性
			fmt.Println("  " + style(borderColor, "│") + " " + ln)
		}
	}

	fmt.Println("  " + style(borderColor, "╰"+strings.Repeat("─", innerWidth)+"╯"))
}

// renderGaugeBar 绘制紧凑字符百分比仪表条（如 ████░░░░░░ 38.2%）。
func renderGaugeBar(pct float64, width int) string {
	if width <= 0 {
		width = 12
	}
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	filled := int((pct/100.0)*float64(width) + 0.5)
	if filled > width {
		filled = width
	}
	barColor := cGreen
	if pct >= 85 {
		barColor = cRed
	} else if pct >= 65 {
		barColor = cYellow
	}
	return style(barColor, strings.Repeat("█", filled)) + style(cDim, strings.Repeat("░", width-filled)) + fmt.Sprintf(" %5.1f%%", pct)
}

func printMainBanner(workDir, logPath, relayURL string) {
	uiBlank()
	rows := []string{
		style(cBold+cCyan, "终端远程协助 v"+AppVersion) + "  " + badge(cGreen, "X25519 端到端加密") + " " + badge(cCyan, "原生 AI / MCP"),
		style(cDim, "局域网 & IPv6 直连 · Cloudflare 隧道 · 自建 WSS 中继 · 弱网断点续传"),
	}
	if workDir != "" {
		rows = append(rows, uiKV("运行目录", style(cDim, sanitizeSingleLine(workDir))))
	}
	if logPath != "" {
		rows = append(rows, uiKV("审计日志", style(cDim, sanitizeSingleLine(logPath))))
	}
	if relayURL != "" {
		rows = append(rows, uiKV("指定中继", style(cCyan, sanitizeSingleLine(relayURL))))
	}
	uiCard("Remote Assist", cCyan, rows)
	uiBlank()
}

func promptChoice(ctx context.Context, rows []string, max int) (int, error) {
	for _, r := range rows {
		uiLine(r)
	}
	uiBlank()
	con := term.Shared()
	for {
		raw, err := con.Prompt(ctx, style(cCyan+cBold, "  › 请选择 [0-"+strconv.Itoa(max)+"]: "))
		if err != nil {
			return 0, err
		}
		txt := strings.TrimSpace(raw)
		if txt == "0" || strings.EqualFold(txt, "exit") || strings.EqualFold(txt, "q") {
			return 0, nil
		}
		n, cErr := strconv.Atoi(txt)
		if cErr == nil && n >= 1 && n <= max {
			return n, nil
		}
		uiLine(style(cYellow, fmt.Sprintf("请输入 1 ~ %d 之间的编号（输入 0 返回/退出）", max)))
	}
}

func promptText(ctx context.Context, label string) (string, error) {
	uiLine(style(cBold, label))
	raw, err := term.Shared().Prompt(ctx, style(cCyan+cBold, "  › "))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(raw), nil
}

// printAICompactBox 在建立连接首屏打印精简 AI/MCP 快捷卡片，避免大段说明冲走远端文件列表。
func printAICompactBox(ai *AIServer, execAllowed bool) {
	if ai == nil {
		return
	}
	modeTag := badge(cGreen, "文件 + 远程命令")
	if !execAllowed {
		modeTag = badge(cYellow, "沙箱文件模式 · 禁远程命令")
	}
	uiBlank()
	uiCard("本机 AI & 原生 MCP 接口已就绪", cMag, []string{
		uiKV("开放权限", modeTag+"  "+style(cDim, "(输入 ai 查看完整端点表与一键接管提示词)")),
		uiKV("免配直连", style(cCyan+cBold, "remote-assist --ai")+"  "+style(cDim, "│ IDE 永久挂载: remote-assist --mcp-stdio")),
		uiKV("MCP 直连", style(cGreen+cBold, ai.MCPURL())),
		uiKV("REST 网关", "http://"+ai.Addr+"/v1/bootstrap  "+style(cDim, "Bearer "+ai.Token)),
	})
}

// printAIBox 展开完整的本机 AI / MCP 操控说明与一键复制接管提示词。
func printAIBox(ai *AIServer, execAllowed bool) {
	if ai == nil {
		return
	}
	capHint := "bootstrap · sysinfo · backup_tx · list_files · read_file · read_lines · search_files · write_file · edit_file · mkdir · move_path · delete_path · exec_command · upload_file/download_file · upload_dir/download_dir · pull_project"
	if !execAllowed {
		capHint = "bootstrap · sysinfo · backup_tx · list_files · read_file · read_lines · search_files · write_file · edit_file · mkdir · move_path · delete_path · upload_file/download_file · upload_dir/download_dir · pull_project（当前禁 exec_command）"
	}
	uiBlank()
	uiCard("本机 AI 操控接口 & 原生 MCP 服务", cMag, []string{
		uiKV("CLI 直通车", style(cCyan+cBold, "remote-assist --ai")+"  (自动读取 ai-session.json 免拷端口令牌)"),
		uiKV("MCP 永久桥", style(cCyan, "remote-assist --mcp-stdio")+"  (IDE 仅需配置一次，重连免改配置)"),
		uiKV("MCP 一键URL", style(cGreen+cBold, ai.MCPURL())),
		uiKV("REST 自引导", style(cGreen, "GET http://"+ai.Addr+"/v1/bootstrap")+"  (Bearer "+ai.Token+")"),
		uiKV("工具清单", style(cDim, capHint)),
	})
	uiBlank()
	uiLine(style(cCyan+cBold, "▼ 复制下面整行发给本地 AI 即可零试错接管辅助排查："))
	uiLine(ai.QuickPromptForAI())
	uiRule()
}

func formatETA(seconds int) string {
	if seconds < 0 {
		return "--:--"
	}
	if seconds >= 3600 {
		h := seconds / 3600
		m := (seconds % 3600) / 60
		return fmt.Sprintf("%dh%02dm", h, m)
	}
	return fmt.Sprintf("%02d:%02d", seconds/60, seconds%60)
}

// renderProgressBar 统一渲染上传/下载实时进度条，支持阶段提示（如 100% 后的整文件 SHA-256 校验）、续传展示与 ANSI 清行无残影。
func renderProgressBar(p TransferProgress) {
	if p.Stage != "" {
		line := fmt.Sprintf("\r  %s %s", style(cCyan+cBold, "⟳"), style(cYellow, sanitizeSingleLine(p.Stage)))
		if p.TotalBytes > 0 {
			line += style(cDim, fmt.Sprintf(" (%s)", FormatBytes(p.TotalBytes)))
		}
		_, _ = fmt.Fprint(os.Stdout, line+"\x1b[K")
		return
	}

	pct := 100.0
	if p.TotalBytes > 0 {
		pct = float64(p.AckedBytes) * 100.0 / float64(p.TotalBytes)
	}
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	const width = 22
	filled := int((pct/100.0)*width + 0.5)
	if filled > width {
		filled = width
	}
	bar := style(cGreen, strings.Repeat("█", filled)) + style(cDim, strings.Repeat("░", width-filled))
	spd := FormatBytes(int64(p.SpeedBps)) + "/s"
	eta := "--:--"
	if p.SpeedBps > 512 && p.TotalBytes > p.AckedBytes {
		sec := int(float64(p.TotalBytes-p.AckedBytes) / p.SpeedBps)
		eta = formatETA(sec)
	}

	var extras []string
	if !p.LeaseUntil.IsZero() {
		extras = append(extras, "托管剩余:"+time.Until(p.LeaseUntil).Round(time.Second).String())
	}
	if p.ResumedChunks > 0 && p.TotalChunks > 0 {
		extras = append(extras, fmt.Sprintf("续传:%d块", p.ResumedChunks))
	}
	if p.Retransmits > 0 {
		extras = append(extras, fmt.Sprintf("重传:%d", p.Retransmits))
	}
	tail := ""
	if len(extras) > 0 {
		tail = " | " + strings.Join(extras, " ")
	}

	line := fmt.Sprintf("\r  [%s] %5.1f%% | %s / %s | %s | ETA %s%s",
		bar, pct, FormatBytes(p.AckedBytes), FormatBytes(p.TotalBytes), spd, eta, tail)
	_, _ = fmt.Fprint(os.Stdout, line+"\x1b[K")
}

func isTerminalControlRune(r rune) bool {
	return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}

// sanitizeDisplayText 过滤多行文本中的 ANSI ESC、CSI/OSC(C1) 及裸 \r 回车覆盖控制符，保留换行与制表符。
func sanitizeDisplayText(s string) string {
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(norm))
	for _, r := range norm {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
		} else if r == '\r' {
			b.WriteRune('\n')
		} else if isTerminalControlRune(r) {
			b.WriteRune('\ufffd')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sanitizeSingleLine 将不受信任的单行标识（如远端文件名、主机名、审计回显）清洗为无换行、无终端转义的安全单行文本。
func sanitizeSingleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case isTerminalControlRune(r):
			b.WriteRune('\ufffd')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
