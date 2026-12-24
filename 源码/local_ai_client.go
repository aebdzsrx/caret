package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	localAIConfigFileName = "local-ai-config.json"
	localAISummaryMarker  = "[[ASSIST_SUMMARY]]"
	maxLLMToolOutputRunes = 4096
)

type localAIConfig struct {
	Provider string `json:"provider,omitempty"` // "local" | "remote"
	BaseURL  string `json:"base_url"`
	Model    string `json:"model"`
	APIKey   string `json:"api_key,omitempty"`
}

type llmToolFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type llmToolDef struct {
	Type     string          `json:"type"`
	Function llmToolFunction `json:"function"`
}

type llmToolCallFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type llmToolCall struct {
	ID       string          `json:"id"`
	Type     string          `json:"type"`
	Function llmToolCallFunc `json:"function"`
}

type llmMessage struct {
	Role       string        `json:"role"`
	Content    string        `json:"content,omitempty"`
	ToolCalls  []llmToolCall `json:"tool_calls,omitempty"`
	ToolCallID string        `json:"tool_call_id,omitempty"`
	Name       string        `json:"name,omitempty"`
}

type llmChatRequest struct {
	Model       string       `json:"model"`
	Messages    []llmMessage `json:"messages"`
	Tools       []llmToolDef `json:"tools,omitempty"`
	Temperature *float64     `json:"temperature,omitempty"`
	Stream      bool         `json:"stream"`
}

type llmChatChoice struct {
	Index        int        `json:"index"`
	Message      llmMessage `json:"message"`
	FinishReason string     `json:"finish_reason,omitempty"`
}

type llmChatResponse struct {
	ID      string          `json:"id,omitempty"`
	Choices []llmChatChoice `json:"choices"`
	Error   *struct {
		Message string `json:"message"`
		Type    string `json:"type,omitempty"`
		Code    any    `json:"code,omitempty"`
	} `json:"error,omitempty"`
}

type llmChatFn func(ctx context.Context, cfg localAIConfig, messages []llmMessage, tools []llmToolDef) (llmMessage, error)

func localAIConfigPath(workDir string) string {
	dir := strings.TrimSpace(workDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "config", localAIConfigFileName)
}

func loadLocalAIConfig(workDir string) (localAIConfig, error) {
	var cfg localAIConfig
	p := localAIConfigPath(workDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		return cfg, err
	}
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &cfg) != nil {
		return localAIConfig{}, fmt.Errorf("请检查 %s 的 JSON 格式（UTF-8，字段值使用双引号）", p)
	}
	for _, k := range []string{"ASSIST_AI_BASE_URL", "ASSIST_AI_URL"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			if strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/") != strings.TrimRight(v, "/") {
				cfg.APIKey = ""
				cfg.Provider = ""
			}
			cfg.BaseURL = v
			break
		}
	}
	if v := strings.TrimSpace(os.Getenv("ASSIST_AI_MODEL")); v != "" {
		cfg.Model = v
	}
	for _, k := range []string{"ASSIST_AI_API_KEY", "ASSIST_AI_KEY"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			cfg.APIKey = v
			break
		}
	}
	cfg.BaseURL = strings.TrimSpace(cfg.BaseURL)
	cfg.Model = strings.TrimSpace(cfg.Model)
	cfg.APIKey = strings.TrimSpace(cfg.APIKey)
	if cfg.Provider == "" && cfg.BaseURL != "" {
		if isLoopbackBaseURL(cfg.BaseURL) {
			cfg.Provider = "local"
		} else {
			cfg.Provider = "remote"
		}
	}
	return cfg, nil
}

func saveLocalAIConfig(workDir string, cfg localAIConfig) error {
	p := localAIConfigPath(workDir)
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	return writeRollbackJSON(p, cfg)
}

func isLoopbackBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizeChatCompletionsURL(base string) (string, error) {
	raw := strings.TrimSpace(base)
	if raw == "" {
		return "", errors.New("API 地址不能为空")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("无效的 API 地址：%s", base)
	}
	if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "platform.deepseek.com") {
		return "", errors.New("这是 DeepSeek 管理后台，请改填 API 地址 https://api.deepseek.com")
	}
	p := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(p, "/chat/completions"):
	case strings.HasSuffix(p, "/v1"):
		p += "/chat/completions"
	case p == "":
		p = "/v1/chat/completions"
	default:
		p += "/v1/chat/completions"
	}
	u.Path = p
	return u.String(), nil
}

func buildLocalAIHTTPClient(targetURL string, timeout time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if isLoopbackBaseURL(targetURL) {
		transport.Proxy = nil
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
}

func probeLocalOllamaModels(ctx context.Context, base string) []string {
	raw := strings.TrimSpace(base)
	if raw == "" {
		raw = "http://127.0.0.1:11434"
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	u.Path = "/api/tags"
	u.RawQuery = ""
	u.Fragment = ""

	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	resp, err := buildLocalAIHTTPClient(u.String(), 2*time.Second).Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out) != nil {
		return nil
	}
	names := make([]string, 0, len(out.Models))
	for _, m := range out.Models {
		if n := strings.TrimSpace(m.Name); n != "" {
			names = append(names, n)
		}
	}
	return names
}

func callOpenAICompatChat(ctx context.Context, cfg localAIConfig, messages []llmMessage, tools []llmToolDef) (llmMessage, error) {
	endpoint, err := normalizeChatCompletionsURL(cfg.BaseURL)
	if err != nil {
		return llmMessage{}, err
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return llmMessage{}, errors.New("未指定模型名称 model")
	}
	temp := 0.2
	reqBody := llmChatRequest{
		Model:       cfg.Model,
		Messages:    compactMessagesForTurn(messages),
		Tools:       tools,
		Temperature: &temp,
		Stream:      false,
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return llmMessage{}, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return llmMessage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(cfg.APIKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := buildLocalAIHTTPClient(endpoint, 180*time.Second).Do(req)
	if err != nil {
		return llmMessage{}, fmt.Errorf("请求 AI 接口失败：%w", err)
	}
	defer resp.Body.Close()

	rawResp, rErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if rErr != nil {
		return llmMessage{}, fmt.Errorf("读取 AI 响应失败：%w", rErr)
	}
	var parsed llmChatResponse
	if json.Unmarshal(rawResp, &parsed) != nil {
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return llmMessage{}, fmt.Errorf("AI 接口返回 HTTP %d：%s", resp.StatusCode, sanitizeSingleLine(truncateDisplay(string(rawResp), 180)))
		}
		return llmMessage{}, fmt.Errorf("AI 响应不是有效 JSON：%s", sanitizeSingleLine(truncateDisplay(string(rawResp), 180)))
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return llmMessage{}, fmt.Errorf("AI 接口错误 (HTTP %d)：%s", resp.StatusCode, sanitizeSingleLine(parsed.Error.Message))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return llmMessage{}, fmt.Errorf("AI 接口返回 HTTP %d", resp.StatusCode)
	}
	if len(parsed.Choices) == 0 {
		return llmMessage{}, errors.New("AI 未返回任何可用回复（choices 为空）")
	}
	return parsed.Choices[0].Message, nil
}

// stripReasoningBlocks 从模型正文里彻底剥离 <think>...</think> / <thought>...</thought> 等显式思考链，
// 确保屏幕输出绝不堆积大段模型内部推理噪声（reasoning_content 字段已在结构体层直接舍弃）。
func stripReasoningBlocks(text string) string {
	s := strings.ReplaceAll(text, "\r\n", "\n")
	for _, tag := range []struct{ open, close string }{
		{"<think>", "</think>"},
		{"<thought>", "</thought>"},
		{"<thinking>", "</thinking>"},
	} {
		for {
			low := strings.ToLower(s)
			start := strings.Index(low, tag.open)
			if start < 0 {
				break
			}
			afterOpen := start + len(tag.open)
			endRel := strings.Index(low[afterOpen:], tag.close)
			if endRel < 0 {
				s = strings.TrimSpace(s[:start])
				break
			}
			s = strings.TrimSpace(s[:start]) + "\n" + strings.TrimSpace(s[afterOpen+endRel+len(tag.close):])
		}
	}
	return strings.TrimSpace(s)
}

// extractAISummary 清洗全部思维链后优先提取固定摘要标记后的核心结论；未带标记时降级展示洁净正文防止黑屏。
func extractAISummary(rawText string) (string, bool) {
	cleaned := stripReasoningBlocks(rawText)
	if cleaned == "" {
		return "", false
	}
	for _, marker := range []string{localAISummaryMarker, "[ASSIST_SUMMARY]", "【操作总结】"} {
		if idx := strings.LastIndex(cleaned, marker); idx >= 0 {
			tail := strings.TrimSpace(cleaned[idx+len(marker):])
			tail = strings.TrimLeft(tail, ":： \t\n")
			if tail != "" {
				return tail, true
			}
		}
	}
	return cleaned, false
}

// compactMessagesForTurn 保留 system/user 与近期 tool 上下文，静默压缩 2 步之前的陈旧工具输出以防小模型上下文溢出。
func compactMessagesForTurn(msgs []llmMessage) []llmMessage {
	if len(msgs) <= 6 {
		return msgs
	}
	out := make([]llmMessage, len(msgs))
	copy(out, msgs)
	cutoff := len(out) - 4
	for i := 0; i < cutoff; i++ {
		if out[i].Role != "tool" {
			continue
		}
		runes := []rune(out[i].Content)
		if len(runes) <= 900 {
			continue
		}
		out[i].Content = string(runes[:360]) + "\n...[已自动压缩旧步骤上下文]...\n" + string(runes[len(runes)-280:])
	}
	return out
}
