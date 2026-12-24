package term

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestConsoleCancelPreservesNextLineAndDrainStale(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()

	con := NewFromReader(pr)

	// 1. 模拟待机期间用户误敲了 "1\r\n"（留在容量 1 的缓冲通道内）
	if _, err := pw.Write([]byte("1\r\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)

	// 弹窗前执行 DrainStale 必须清掉陈旧的 "1"，严禁 0ms 自动误授权
	con.DrainStale()

	shortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if got, err := con.Prompt(shortCtx, ""); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded after DrainStale cleared stale input, got=%q err=%v", got, err)
	}

	// 2. 取消后写入真实有效输入 "2\n"，下一次 Prompt 必须完整读到 "2"
	go func() {
		time.Sleep(15 * time.Millisecond)
		_, _ = pw.Write([]byte("2\n"))
	}()
	got, err := con.Prompt(context.Background(), "")
	if err != nil || got != "2" {
		t.Fatalf("expected fresh input '2', got=%q err=%v", got, err)
	}

	// 3. 验证 EOF 被 DrainStale 遇到后仍能粘性传递给后续 Prompt
	_ = pw.Close()
	time.Sleep(20 * time.Millisecond)
	con.DrainStale()
	if _, err := con.Prompt(context.Background(), ""); !errors.Is(err, io.EOF) {
		t.Fatalf("expected sticky io.EOF, got %v", err)
	}
}

func TestConsoleReadsTrailingLineWithoutNewline(t *testing.T) {
	con := NewFromReader(strings.NewReader("exit"))
	got, err := con.Prompt(context.Background(), "")
	if err != nil || got != "exit" {
		t.Fatalf("expected 'exit', got=%q err=%v", got, err)
	}
	if _, err := con.Prompt(context.Background(), ""); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on second read, got %v", err)
	}
}

func TestConsoleBackspace(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"24\b\r\n", "2"},
		{"https://api.deepseek.com/usage\b\b\b\b\bv1\n", "https://api.deepseek.com/v1"},
		{"\b\x7f中😀\x7f文\b国\n", "中国"},
		{"a\b\b\n", ""},
		{"abc^H^?\n", "abc^H^?"},
		{strings.Repeat("a", 4095) + "界\bX", strings.Repeat("a", 4095) + "X"},
		{"尾字\x7f", "尾"},
	} {
		c := NewFromReader(strings.NewReader(tc.input))
		got, err := c.Prompt(context.Background(), "")
		if err != nil || got != tc.want {
			t.Fatalf("got %q, %v; want %q", got, err, tc.want)
		}
		if _, err := c.Prompt(context.Background(), ""); err != io.EOF {
			t.Fatal(err)
		}
	}
}
