//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

const (
	winJobObjectExtendedLimitInfo    = 9
	winJobLimitKillOnJobClose        = 0x00002000
	winProcessTerminate              = 0x0001
	winProcessSetQuota               = 0x0100
	winCodePageACP                   = 0
	winCodePageOEM                   = 1
	winMultiByteErrInvalidChars      = 0x00000008
)

var (
	procCreateJobObjectW         = winK32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = winK32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = winK32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = winK32.NewProc("TerminateJobObject")
	procMultiByteToWideChar      = winK32.NewProc("MultiByteToWideChar")
)

type winJobBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type winIOCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type winJobExtendedLimitInfo struct {
	BasicLimitInformation winJobBasicLimitInfo
	IoInfo                winIOCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// configureProcessGroup 在 Windows 下通过内核级 Job Object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) 纳管整个子进程树：
// 无论是超时取消、B 端输入 exit 撤销授权，还是父 powershell.exe 正常退出后留下后台孤儿孙进程，
// 收尾关闭 Job 句柄时均由 Windows 内核 100% 瞬时清零整棵派生进程树，若极端受限环境无法绑定 Job 则自动回退 taskkill /T /F。
func configureProcessGroup(cmd *exec.Cmd) (attachAfterStart func(), cleanup func()) {
	var jobHandle syscall.Handle
	r1, _, _ := procCreateJobObjectW.Call(0, 0)
	if r1 != 0 {
		h := syscall.Handle(r1)
		var info winJobExtendedLimitInfo
		info.BasicLimitInformation.LimitFlags = winJobLimitKillOnJobClose
		ok, _, _ := procSetInformationJobObject.Call(
			uintptr(h),
			uintptr(winJobObjectExtendedLimitInfo),
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
		)
		if ok != 0 {
			jobHandle = h
		} else {
			_ = syscall.CloseHandle(h)
		}
	}

	var assigned atomic.Bool
	var closeOnce sync.Once

	killFallback := func() {
		if cmd.Process == nil {
			return
		}
		_ = exec.Command("taskkill.exe", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
		_ = cmd.Process.Kill()
	}

	cmd.Cancel = func() error {
		if jobHandle != 0 && assigned.Load() {
			r, _, _ := procTerminateJobObject.Call(uintptr(jobHandle), 1)
			if r != 0 {
				return nil
			}
		}
		killFallback()
		return nil
	}

	attach := func() {
		if jobHandle == 0 || cmd.Process == nil {
			return
		}
		pHandle, err := syscall.OpenProcess(winProcessTerminate|winProcessSetQuota, false, uint32(cmd.Process.Pid))
		if err != nil {
			return
		}
		defer syscall.CloseHandle(pHandle)
		ok, _, _ := procAssignProcessToJobObject.Call(uintptr(jobHandle), uintptr(pHandle))
		if ok != 0 {
			assigned.Store(true)
		}
	}

	clean := func() {
		closeOnce.Do(func() {
			if jobHandle != 0 {
				if assigned.Load() {
					_, _, _ = procTerminateJobObject.Call(uintptr(jobHandle), 1)
				}
				_ = syscall.CloseHandle(jobHandle)
				jobHandle = 0
			}
		})
	}

	return attach, clean
}

func winMultiByteToUTF8(codePage uint32, flags uint32, raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", true
	}
	r1, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
		0,
	)
	need := int(r1)
	if need <= 0 {
		return "", false
	}
	wide := make([]uint16, need)
	r2, _, _ := procMultiByteToWideChar.Call(
		uintptr(codePage),
		uintptr(flags),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		uintptr(unsafe.Pointer(&wide[0])),
		uintptr(need),
	)
	if int(r2) <= 0 {
		return "", false
	}
	return string(utf16.Decode(wide[:int(r2)])), true
}

// decodePlatformExecBytes 自动识别并将 Windows 传统原生工具（如 ipconfig / ping / netstat / tasklist）
// 输出的系统本地代码页（如中文 CP936 GBK）无损解码为标准 UTF-8，彻底消除远程命令中文乱码。
func decodePlatformExecBytes(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	if s, ok := winMultiByteToUTF8(winCodePageACP, winMultiByteErrInvalidChars, raw); ok && utf8.ValidString(s) {
		return s
	}
	if s, ok := winMultiByteToUTF8(winCodePageOEM, winMultiByteErrInvalidChars, raw); ok && utf8.ValidString(s) {
		return s
	}
	if s, ok := winMultiByteToUTF8(winCodePageACP, 0, raw); ok {
		return s
	}
	return string(raw)
}

// decodePlatformStreamChunk 将流式非 UTF-8 字节块（如中文 Windows GBK 输出）安全转码为 UTF-8，并暂存末尾可能劈裂的单字节 DBCS 前导码。
func decodePlatformStreamChunk(combined []byte) (emit []byte, pending []byte) {
	if len(combined) == 0 {
		return nil, nil
	}
	if s, ok := winMultiByteToUTF8(winCodePageACP, winMultiByteErrInvalidChars, combined); ok && utf8.ValidString(s) {
		return []byte(s), nil
	}
	if s, ok := winMultiByteToUTF8(winCodePageOEM, winMultiByteErrInvalidChars, combined); ok && utf8.ValidString(s) {
		return []byte(s), nil
	}
	if combined[len(combined)-1] >= 0x81 {
		prefix := combined[:len(combined)-1]
		rem := append([]byte(nil), combined[len(combined)-1:]...)
		if len(prefix) == 0 {
			return nil, rem
		}
		if s, ok := winMultiByteToUTF8(winCodePageACP, winMultiByteErrInvalidChars, prefix); ok && utf8.ValidString(s) {
			return []byte(s), rem
		}
		if s, ok := winMultiByteToUTF8(winCodePageOEM, winMultiByteErrInvalidChars, prefix); ok && utf8.ValidString(s) {
			return []byte(s), rem
		}
	}
	return []byte(decodePlatformExecBytes(combined)), nil
}
