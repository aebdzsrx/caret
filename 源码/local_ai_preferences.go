package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

//go:embed AI-PROMPT.md
var defaultAIPrompt string

func promptFile(dir string) string {
	return filepath.Join(dir, "config", "AI-PROMPT.md")
}

// Never replace customer edits, even if the file was created during startup.
func createAIDefault(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

func prepareAIConfig(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("未指定本机 AI 工作目录")
	}
	p := localAIConfigPath(dir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	if err := createAIDefault(promptFile(dir), []byte(defaultAIPrompt)); err != nil {
		return err
	}
	if _, err := os.Stat(p); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Import only the on-disk legacy settings, never environment overrides.
	old := filepath.Join(dir, localAIConfigFileName)
	raw, err := os.ReadFile(old)
	if errors.Is(err, os.ErrNotExist) {
		raw = []byte("{\n  \"provider\": \"\",\n  \"base_url\": \"\",\n  \"model\": \"\",\n  \"api_key\": \"\"\n}\n")
	} else if err != nil {
		return err
	} else {
		raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
		var cfg localAIConfig
		if json.Unmarshal(raw, &cfg) != nil {
			return fmt.Errorf("旧配置 %s 格式错误，请修正后重试，原文件未改动", old)
		}
	}
	return createAIDefault(p, raw)
}

func aiPreferences(dir string) string {
	if dir == "" {
		return defaultAIPrompt
	}
	p := promptFile(dir)
	f, err := os.Open(p)
	if err == nil {
		defer f.Close()
		const limit = 16 << 10
		buf, readErr := io.ReadAll(io.LimitReader(f, limit+1))
		text := strings.TrimSpace(strings.TrimPrefix(string(buf), "\uFEFF"))
		if readErr == nil && len(buf) <= limit && text != "" && utf8.ValidString(text) && !strings.ContainsRune(text, 0) {
			return text
		}
	}
	uiLine(style(cYellow, "提示词不可用（请用 UTF-8、非空、最多 16 KiB），本轮使用内置默认值。"))
	return defaultAIPrompt
}

var aiModeNames = [...]string{"", "只读", "深度备份", "微量备份", "目录备份"}
var aiStyleNames = [...]string{"跟随提示词", "极简：只给必要结果", "标准：结果加必要依据", "详细：解释依据和验证过程"}

func (s *localAIScopeState) modeNumber() int {
	if s.readOnly {
		return 1
	}
	if !s.fullAccess {
		return 4
	}
	if s.backupMode == BackupModeMicro {
		return 3
	}
	return 2
}

// Keep conversational context, not stale file reads, tool requests or system instructions.
func aiDialogue(history []llmMessage) []llmMessage {
	var next []llmMessage
	for _, m := range history {
		if m.Role == "user" {
			next = append(next, m)
		}
		if m.Role == "assistant" && len(m.ToolCalls) == 0 {
			if summary, _ := extractAISummary(m.Content); summary != "" {
				next = append(next, llmMessage{Role: "assistant", Content: summary})
			}
		}
	}
	return next
}

func switchAIMode(ctx context.Context, st *localAIScopeState, audit *AuditLogger, choice int) (bool, error) {
	if choice == 0 {
		n, err := chooseAIMode(ctx)
		if err != nil || n == 0 {
			return false, err
		}
		choice = n
	}
	if choice < 1 || choice > 4 {
		return false, errors.New("用法：mode 1 / 2 / 3 / 4")
	}
	if choice == st.modeNumber() && choice != 4 {
		uiLine("当前已经是" + aiModeNames[choice] + "模式。")
		return false, nil
	}
	if choice != 1 || !st.fullAccess {
		note := [...]string{"", "全盘只读", "全盘读写，可执行命令，深度备份", "全盘读写，可执行命令，仅部分小文件备份", "仅指定目录读写，禁止命令，将创建目录快照"}
		ans, err := promptText(ctx, fmt.Sprintf("%s → %s。保留对话，原恢复点归入历史。确认切换？[y/N]", aiModeNames[st.modeNumber()], note[choice]))
		if err != nil {
			return false, err
		}
		if !strings.EqualFold(ans, "y") && !strings.EqualFold(ans, "yes") {
			return false, nil
		}
	}
	next, ok, err := openLocalAIScope(ctx, st.workDir, audit, choice)
	if err != nil || !ok {
		return false, err
	}
	// The outer loop owns st, including its deferred close. Swap only after successful setup.
	next.answerStyle = st.answerStyle
	st.closeBox(audit, "本机 AI 切换权限")
	*st = *next
	return true, nil
}

func showAIStatus(st *localAIScopeState, cfg localAIConfig) {
	uiLine("模型：" + sanitizeSingleLine(cfg.Model) + "  权限：" + aiModeNames[st.modeNumber()] + "  风格：" + aiStyleNames[st.answerStyle])
	if !st.fullAccess {
		uiLine("目录：" + sanitizeSingleLine(st.rootPath))
	}
	if id := st.sessionID(); id != "" {
		uiLine("当前恢复点：" + id)
	}
	uiLine("接口配置：" + sanitizeSingleLine(localAIConfigPath(st.workDir)))
	uiLine("回答偏好：" + sanitizeSingleLine(promptFile(st.workDir)))
}
