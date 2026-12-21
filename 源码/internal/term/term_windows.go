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
