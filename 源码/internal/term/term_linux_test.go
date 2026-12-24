package term

import (
	"context"
	"fmt"

	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestLinuxEdit(t *testing.T) {
	for in, want := range map[string]string{
		"chak\b\b\b\x1b[D\x1b[C":    "c",
		"查找错\x7f字":                  "查找字",
		"ac\x1b[Db":                 "abc",
		"ab坏c\x1bOD\x1bOD\x1b[3~":   "abc",
		"bc\x1b[Ha\x1b[Fd":          "abcd",
		"abc\x1b[A\x1b[B":           "abc",
		"\x1b[200~粘贴\n第二行\x1b[201~": "粘贴 第二行",
		"https://api.deepseek.com/usage" + strings.Repeat("\b", 5) + "v1": "https://api.deepseek.com/v1",
	} {
		var line editLine
		for _, r := range in {
			if done, err := line.key(r); done || err != nil {
				t.Fatal("unexpected submit")
			}
		}
		if string(line.text) != want {
			t.Fatalf("got %q want %q", string(line.text), want)
		}
	}
	var line editLine
	for _, r := range "123456中文" {
		line.key(r)
	}
	if got := line.render("", 5); got != "\r6中文\x1b[K" {
		t.Fatal(got)
	}
}

// 使用独立 PTY，故意把内核擦除键设置为 DEL，复现 BS 被回显成 ^H。
func TestLinuxPTY(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	var id uint32
	for _, op := range []uintptr{syscall.TIOCSPTLCK, syscall.TIOCGPTN} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), op, uintptr(unsafe.Pointer(&id))); e != 0 {
			t.Fatal(e)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", id), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	in, out := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = slave, slave
	defer func() { os.Stdin, os.Stdout = in, out }()
	var initial syscall.Termios
	if err := ttyMode(syscall.TCGETS, &initial); err != nil {
		t.Fatal(err)
	}
	initial.Cc[syscall.VERASE] = 127
	initial.Lflag |= syscall.ICANON | syscall.ECHO | syscall.ECHOCTL
	if err := ttyMode(syscall.TCSETS, &initial); err != nil {
		t.Fatal(err)
	}
	fd := int(master.Fd())
	if err := syscall.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	expect := func(s string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		var got string
		for time.Now().Before(deadline) {
			var buf [1024]byte
			if n, _ := syscall.Read(fd, buf[:]); n > 0 {
				got += string(buf[:n])
			}
			if strings.HasSuffix(got, s) {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("expected %q, got %q", s, got)
	}
	send := func(s string) {
		t.Helper()
		if n, e := syscall.Write(fd, []byte(s)); n != len(s) || e != nil {
			t.Fatal(n, e)
		}
	}
	send("chak\b\b\b\x1b[D\x1b[C")
	expect("chak^H^H^H^[[D^[[C")
	con := &Console{tty: openEditor()}
	if con.tty == nil {
		t.Fatal("no editor")
	}
	con.DrainStale()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan lineResult, 1)
	run := func() { s, e := con.Prompt(ctx, "AI> "); ch <- lineResult{s, e} }
	go run()
	expect("AI> ")
	send("chak")
	expect("\rAI> chak\x1b[K")
	send("\b\b\b")
	expect("\rAI> c\x1b[K")
	send("\x1b[")
	time.Sleep(25 * time.Millisecond)
	send("D")
	expect("\rAI> c\x1b[K\x1b[1D")
	send("\x1b[C")
	expect("\rAI> c\x1b[K")
	send("中文\x7f")
	expect("\rAI> c中\x1b[K")
	send("\r")
	if got := <-ch; got.err != nil || got.text != "c中" {
		t.Fatal(got)
	}
	expect("\x1b[?2004l\r\n")
	restored := func() {
		var now syscall.Termios
		if ttyMode(syscall.TCGETS, &now) != nil || now != initial {
			t.Fatal("tty not restored")
		}
	}
	restored()
	go run()
	expect("AI> ")
	cancel()
	if got := <-ch; got.err != context.Canceled {
		t.Fatal(got)
	}
	restored()

}
