//go:build windows

package term

import (
	"os"
	"syscall"
)

const enableVirtualTerminalProcessing = 0x0004

func enableANSIColors() {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode := kernel32.NewProc("SetConsoleMode")
	setConsoleCP := kernel32.NewProc("SetConsoleCP")
	setConsoleOutputCP := kernel32.NewProc("SetConsoleOutputCP")

	// 确保 Windows 控制台输入输出编码为 UTF-8 (CP 65001)，完美支持中文输入、退格与拖拽路径
	_, _, _ = setConsoleCP.Call(65001)
	_, _, _ = setConsoleOutputCP.Call(65001)

	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		h := syscall.Handle(f.Fd())
		var mode uint32
		if syscall.GetConsoleMode(h, &mode) == nil {
			_, _, _ = setConsoleMode.Call(uintptr(h), uintptr(mode|enableVirtualTerminalProcessing))
		}
	}
}

// EnableLineEditing 在启动输入协程前恢复控制台原生行编辑。管道不改模式。
func EnableLineEditing() func() {
	const (
		processedInput       = 0x0001
		lineInput            = 0x0002
		echoInput            = 0x0004
		virtualTerminalInput = 0x0200
	)
	h := syscall.Handle(os.Stdin.Fd())
	var old uint32
	if syscall.GetConsoleMode(h, &old) != nil {
		return func() {}
	}
	mode := (old | processedInput | lineInput | echoInput) &^ virtualTerminalInput
	if mode == old {
		return func() {}
	}
	set := syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")
	if ok, _, _ := set.Call(uintptr(h), uintptr(mode)); ok == 0 {
		return func() {}
	}
	return func() { set.Call(uintptr(h), uintptr(old)) }
}
