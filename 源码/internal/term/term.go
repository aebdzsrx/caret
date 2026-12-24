package term

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// Console 采用单一后台串行读取协程 + 互斥消费锁模型：
// 1. 杜绝后台 exit 监听协程与前台主菜单/权限弹窗并发争抢 <-c.lines 导致的随机吞字；
// 2. 提供 DrainStale() 在弹出安全授权门禁前排空待机期误敲的残留按键，防止 0ms 自动误授权。
type Console struct {
	tty       terminalEditor
	lines     chan lineResult
	promptMu  sync.Mutex
	stickyMu  sync.Mutex
	stickyErr error
}

type lineResult struct {
	text string
	err  error
}

type terminalEditor interface {
	prompt(context.Context, string) (string, error)
	drain()
}

var (
	openEditor    func() terminalEditor
	globalConsole *Console
	consoleOnce   sync.Once
)

func Shared() *Console {
	consoleOnce.Do(func() {
		enableANSIColors()
		if openEditor != nil {
			if editor := openEditor(); editor != nil {
				globalConsole = &Console{tty: editor}
				return
			}
		}
		globalConsole = NewFromReader(os.Stdin)
	})
	return globalConsole
}

// NewFromReader 创建绑定指定输入源的 Console（供生产标准输入与单元测试隔离复用）。
func NewFromReader(r io.Reader) *Console {
	c := &Console{
		lines: make(chan lineResult, 1),
	}
	go c.readerLoop(r)
	return c
}

func (c *Console) readerLoop(r io.Reader) {
	scanner := bufio.NewReaderSize(r, 4096)
	for {
		line, err := scanner.ReadString('\n')
		if len(line) > 0 {
			c.lines <- lineResult{text: applyBackspaces(strings.TrimRight(line, "\r\n"))}
		}
		if err != nil {
			c.lines <- lineResult{err: err}
			return
		}
	}
}

// 部分终端将退格原样交给程序。只处理实际 BS/DEL，保留用户键入的字面量 ^H。
func applyBackspaces(line string) string {
	if !strings.ContainsAny(line, "\b\x7f") {
		return line
	}
	out := make([]rune, 0, len(line))
	for _, r := range line {
		if r == '\b' || r == '\x7f' {
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

func (c *Console) getStickyErr() error {
	c.stickyMu.Lock()
	defer c.stickyMu.Unlock()
	return c.stickyErr
}

func (c *Console) setStickyErr(err error) {
	if err == nil {
		return
	}
	c.stickyMu.Lock()
	if c.stickyErr == nil {
		c.stickyErr = err
	}
	c.stickyMu.Unlock()
}

// DrainStale 排空无人等待期间在缓冲槽内积压的陈旧输入行（如用户待机误敲的回车或数字），
// 但保留底层 EOF/错误状态不丢失。适合在弹出高敏权限确认菜单前调用。
func (c *Console) DrainStale() {
	if c == nil {
		return
	}
	c.promptMu.Lock()
	defer c.promptMu.Unlock()
	if c.tty != nil {
		c.tty.drain()
		return
	}

	for {
		select {
		case res := <-c.lines:
			if res.err != nil {
				c.setStickyErr(res.err)
				return
			}
		default:
			return
		}
	}
}

// Prompt 打印提示符并串行等待用户输入一行文本；当 ctx 被取消时立即无阻塞返回，且绝不跨协程抢夺下一行输入。
func (c *Console) Prompt(ctx context.Context, prompt string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	c.promptMu.Lock()
	defer c.promptMu.Unlock()

	if err := ctx.Err(); err != nil {
		return "", err
	}
	if sErr := c.getStickyErr(); sErr != nil {
		if sErr == io.EOF {
			return "", io.EOF
		}
		return "", sErr
	}

	if c.tty != nil {
		return c.tty.prompt(ctx, prompt)
	}
	if prompt != "" {
		_, _ = fmt.Fprint(os.Stdout, prompt)
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-c.lines:
		if res.err != nil {
			c.setStickyErr(res.err)
			if res.err == io.EOF {
				return "", io.EOF
			}
			return "", res.err
		}
		return res.text, nil
	}
}
