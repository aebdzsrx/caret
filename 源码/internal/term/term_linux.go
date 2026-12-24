package term

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// 只在交互式 Linux 终端启用。重定向、CLI 和 MCP 仍按原始字节流读取。
func init() {
	openEditor = func() terminalEditor {
		var t syscall.Termios
		if ttyMode(syscall.TCGETS, &t) != nil {
			return nil
		}
		var size [4]uint16
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size))); e != 0 {
			return nil
		}
		return &linuxEditor{}
	}
}

func ttyMode(op uintptr, t *syscall.Termios) error {
	for {
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), op, uintptr(unsafe.Pointer(t)))
		if e == 0 {
			return nil
		}
		if e != syscall.EINTR {
			return e
		}
	}
}

type linuxEditor struct{ pending []byte }

func (e *linuxEditor) drain() {
	e.pending = nil
	const tcflsh = 0x540b // Linux amd64 / arm64
	syscall.Syscall(syscall.SYS_IOCTL, os.Stdin.Fd(), tcflsh, syscall.TCIFLUSH)
}

type editLine struct {
	text  []rune
	pos   int
	esc   string
	paste bool
}

func (l *editLine) insert(r rune) {
	l.text = append(l.text, 0)
	copy(l.text[l.pos+1:], l.text[l.pos:])
	l.text[l.pos] = r
	l.pos++
}

// CSI 和 SS3 即使分散在多次 read 中也作为一个按键处理。
func (l *editLine) key(r rune) (done bool, err error) {
	if r == 27 {
		l.esc = "\x1b"
		return
	}
	if l.esc != "" {
		if len(l.esc) == 1 && (r == '[' || r == 'O') {
			l.esc += string(r)
			return
		}
		if r >= 32 && r <= 126 {
			if r < 64 && len(l.esc) < 32 {
				l.esc += string(r)
				return
			}
			seq := l.esc + string(r)
			l.esc = ""
			if seq == "\x1b[201~" {
				l.paste = false
				return
			}
			if l.paste {
				return
			}
			switch seq {
			case "\x1b[200~":
				l.paste = true
			case "\x1b[D", "\x1bOD":
				l.pos = max(0, l.pos-1)
			case "\x1b[C", "\x1bOC":
				l.pos = min(len(l.text), l.pos+1)
			case "\x1b[H", "\x1bOH", "\x1b[1~", "\x1b[7~":
				l.pos = 0
			case "\x1b[F", "\x1bOF", "\x1b[4~", "\x1b[8~":
				l.pos = len(l.text)
			case "\x1b[3~":
				l.delete()
			}
			return
		}
		l.esc = ""
	}
	if l.paste && (r == '\n' || r == '\r' || r == '\t') {
		r = ' '
	}
	if l.paste && unicode.IsControl(r) {
		return
	}
	switch r {
	case '\r', '\n':
		return true, nil
	case 8, 127:
		if l.pos > 0 {
			l.pos--
			l.delete()
		}
	case 1:
		l.pos = 0
	case 5:
		l.pos = len(l.text)
	case 4:
		if len(l.text) == 0 {
			return true, io.EOF
		}
		l.delete()
	case 21:
		l.text = l.text[l.pos:]
		l.pos = 0
	case 11:
		l.text = l.text[:l.pos]
	default:
		if !unicode.IsControl(r) {
			l.insert(r)
		}
	}
	return
}

func (l *editLine) delete() {
	if l.pos < len(l.text) {
		l.text = append(l.text[:l.pos], l.text[l.pos+1:]...)
	}
}

func cell(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana),
		r >= 0x3000 && r <= 0x303f, r >= 0xff01 && r <= 0xff60, r >= 0xffe0 && r <= 0xffe6, r >= 0x1f300 && r <= 0x1faff:
		return 2
	}
	return 1
}

func columns() int {
	var size [4]uint16
	syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size)))
	if size[1] == 0 {
		return 80
	}
	return int(size[1])
}

func promptCells(s string) int {
	w := 0
	for len(s) > 0 {
		if strings.HasPrefix(s, "\x1b[") {
			if i := strings.IndexByte(s, 'm'); i >= 0 {
				s = s[i+1:]
				continue
			}
		}
		r, n := utf8.DecodeRuneInString(s)
		s = s[n:]
		w += cell(r)
	}
	return w
}

// 只重绘一行。长 URL 横向滚动，避免越过行尾后退格擦到提示符。
func (l *editLine) render(prefix string, width int) string {
	start, end := l.pos, l.pos
	used, tail := 0, 0
	for start > 0 {
		w := cell(l.text[start-1])
		if used+w > width {
			break
		}
		start--
		used += w
	}
	for end < len(l.text) {
		w := cell(l.text[end])
		if used+w > width {
			break
		}
		end++
		used += w
		tail += w
	}
	s := "\r" + prefix + string(l.text[start:end]) + "\x1b[K"
	if tail > 0 {
		s += fmt.Sprintf("\x1b[%dD", tail)
	}
	return s
}

func (e *linuxEditor) prompt(ctx context.Context, prompt string) (result string, err error) {
	var old syscall.Termios
	if err = ttyMode(syscall.TCGETS, &old); err != nil {
		return
	}
	t := old
	t.Lflag &^= syscall.ICANON | syscall.ECHO | syscall.ECHONL | syscall.IEXTEN
	t.Lflag |= syscall.ISIG
	t.Oflag |= syscall.OPOST | syscall.ONLCR
	t.Iflag &^= syscall.IXON | syscall.INLCR | syscall.IGNCR | syscall.ISTRIP
	t.Iflag |= syscall.ICRNL
	t.Cc[syscall.VMIN] = 1
	t.Cc[syscall.VTIME] = 0
	t.Cc[syscall.VSUSP] = 0
	if err = ttyMode(syscall.TCSETS, &t); err != nil {
		return
	}
	defer func() {
		if restore := ttyMode(syscall.TCSETS, &old); err == nil {
			err = restore
		}
		fmt.Fprint(os.Stdout, "\x1b[?2004l\n")
	}()
	prefix := prompt[strings.LastIndexByte(prompt, '\n')+1:]
	if promptCells(prefix)+8 >= columns() {
		prompt += "\n> "
		prefix = "> "
	}
	pw := promptCells(prefix)
	fmt.Fprint(os.Stdout, "\x1b[?2004h", prompt)
	var line editLine
	var buf [4096]byte
	for {
		if err = ctx.Err(); err != nil {
			return
		}
		if len(e.pending) == 0 || !utf8.FullRune(e.pending) {
			// ppoll 支持 arm64 和高编号 fd。取消后在 100 ms 内交还输入与终端模式。
			fd := struct {
				fd              int32
				events, revents int16
			}{int32(os.Stdin.Fd()), 1, 0}
			timeout := syscall.NsecToTimespec(int64(100 * time.Millisecond))
			n, _, errno := syscall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&fd)), 1, uintptr(unsafe.Pointer(&timeout)), 0, 0, 0)
			if errno == syscall.EINTR {
				continue
			}
			if errno != 0 {
				return "", errno
			}
			if n == 0 {
				continue
			}
			count, rerr := syscall.Read(int(fd.fd), buf[:])
			if rerr == syscall.EINTR || rerr == syscall.EAGAIN {
				continue
			}
			if rerr != nil {
				return "", rerr
			}
			if count == 0 {
				return "", io.EOF
			}
			e.pending = append(e.pending, buf[:count]...)
		}
		for utf8.FullRune(e.pending) {
			r, n := utf8.DecodeRune(e.pending)
			e.pending = e.pending[n:]
			done, kerr := line.key(r)
			if done {
				fmt.Fprint(os.Stdout, line.render(prefix, max(1, columns()-pw-1)))
				return string(line.text), kerr
			}
		}
		fmt.Fprint(os.Stdout, line.render(prefix, max(1, columns()-pw-1)))
	}
}
