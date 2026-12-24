package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAIPreferencesImportOnce(t *testing.T) {
	for _, k := range []string{"ASSIST_AI_BASE_URL", "ASSIST_AI_URL", "ASSIST_AI_KEY", "ASSIST_AI_API_KEY", "ASSIST_AI_MODEL"} {
		t.Setenv(k, "")
	}
	d := t.TempDir()
	old := filepath.Join(d, localAIConfigFileName)
	raw := []byte("\ufeff" + `{"model":"old","base_url":"https://example.invalid","api_key":"dummy"}`)
	if err := os.WriteFile(old, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareAIConfig(d); err != nil {
		t.Fatal(err)
	}
	c, err := loadLocalAIConfig(d)
	if err != nil || c.Model != "old" || c.APIKey != "dummy" {
		t.Fatal("legacy config not imported")
	}
	files, err := os.ReadDir(filepath.Join(d, "config"))
	if err != nil || len(files) != 2 {
		t.Fatalf("config files %d", len(files))
	}
	c.Model = "new"
	if err := saveLocalAIConfig(d, c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(promptFile(d), []byte("自定义"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareAIConfig(d); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(old)
	c, err = loadLocalAIConfig(d)
	if err != nil || c.Model != "new" || aiPreferences(d) != "自定义" || string(before) != string(raw) {
		t.Fatal("unexpected settings overwrite")
	}
	t.Setenv("ASSIST_AI_BASE_URL", "https://other.invalid")
	c, err = loadLocalAIConfig(d)
	if err != nil || c.APIKey != "" {
		t.Fatal("wrong key for another endpoint")
	}
	if err := os.WriteFile(localAIConfigPath(d), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLocalAIConfig(d); err == nil {
		t.Fatal("invalid JSON accepted")
	}
}

func TestAIPromptRefreshAndScope(t *testing.T) {
	d := t.TempDir()
	if err := prepareAIConfig(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	st, ok, err := openLocalAIScope(ctx, d, nil, 1)
	if err != nil || !ok {
		t.Fatal(err)
	}
	defer st.closeBox(nil, "done")
	var history []llmMessage
	for i, want := range []string{strings.TrimSpace(defaultAIPrompt), "回答测试", strings.TrimSpace(defaultAIPrompt)} {
		if i > 0 {
			data := "\ufeff回答测试"
			if i == 2 {
				data = strings.Repeat("x", 16385)
			}
			if err := os.WriteFile(promptFile(d), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		mock := func(_ context.Context, _ localAIConfig, h []llmMessage, tools []llmToolDef) (llmMessage, error) {
			if len(h) != 2*i+2 || h[0].Role != "system" || !strings.Contains(h[0].Content, want) || !strings.Contains(h[0].Content, "严格只读") {
				t.Fatal("unexpected prompt/history")
			}
			for _, tool := range tools {
				if !isLocalAIReadOnlyTool(tool.Function.Name) {
					t.Fatal(tool.Function.Name)
				}
			}
			return llmMessage{Content: "[[ASSIST_SUMMARY]] 简答"}, nil
		}
		history, _, _, err = runLocalAITurn(ctx, localAIConfig{}, st, nil, history, "看看", mock, nil, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	history = append(history, llmMessage{Role: "assistant", ToolCalls: []llmToolCall{{ID: "test"}}}, llmMessage{Role: "tool", Content: "old"})
	clean := aiDialogue(history)
	if len(clean) != 6 || clean[5].Content != "简答" {
		t.Fatal("stale tool history")
	}
	prev := st.box
	if ok, err := switchAIMode(ctx, st, nil, 9); err == nil || ok || st.box != prev {
		t.Fatal("invalid mode")
	}
}

func TestAIModeDowngrade(t *testing.T) {
	d := t.TempDir()
	st, ok, err := openLocalAIScope(context.Background(), d, nil, 2)
	if err != nil || !ok {
		t.Fatal(err)
	}
	defer st.closeBox(nil, "test")
	old := st.sessionID()
	st.answerStyle = 1
	ok, err = switchAIMode(context.Background(), st, nil, 1)
	if err != nil || !ok || !st.readOnly || st.sessionID() != "" || st.answerStyle != 1 {
		t.Fatal("downgrade", err)
	}
	detail, err := inspectRollbackSessionDetail(d, old)
	if err != nil || detail.Info.Status != SessionStatusClosed {
		t.Fatal("previous session not sealed", err)
	}
	_, _, _, _, err = executeLocalToolCall(context.Background(), st, nil, "write_file", nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "只读") {
		t.Fatal("read-only was not enforced")
	}
}

func TestDeepSeekConsoleIsNotAPI(t *testing.T) {
	for _, addr := range []string{"https://platform.deepseek.com/usage", "PLATFORM.deepseek.com/v1"} {
		if _, err := normalizeChatCompletionsURL(addr); err == nil || !strings.Contains(err.Error(), "https://api.deepseek.com") {
			t.Fatalf("%s: %v", addr, err)
		}
	}
	if got, err := normalizeChatCompletionsURL("https://api.deepseek.com"); err != nil || got != "https://api.deepseek.com/v1/chat/completions" {
		t.Fatalf("%q: %v", got, err)
	}
}
