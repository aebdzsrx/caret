//go:build windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

type winMemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func readPlatformMemoryAndLoad() (memTotal, memAvail uint64, loadAvg string) {
	var ms winMemoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 == 0 {
		return 0, 0, ""
	}
	return ms.TotalPhys, ms.AvailPhys, ""
}

func readPlatformDiskSpace(targetPath string) (totalBytes, freeBytes uint64) {
	p := targetPath
	if p == "" || p == "." {
		p = `C:\`
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if vol := filepath.VolumeName(p); len(vol) == 2 && vol[1] == ':' {
		root := vol + `\`
		// 若默认工作目录恰好位于网络映射盘，避免阻塞握手授权超时
		if winDriveType(root) == winDriveRemote {
			return 0, 0
		}
	}
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		p = filepath.Dir(p)
	}
	if tot, free, ok := queryWinDriveSpace(p); ok {
		return tot, free
	}
	if vol := filepath.VolumeName(p); vol != "" {
		if tot, free, ok := queryWinDriveSpace(vol + `\`); ok {
			return tot, free
		}
	}
	return 0, 0
}

func filetimeToUint64(ft syscall.Filetime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

func readPlatformCPUTimes() (idle, total uint64, ok bool) {
	var idleFT, kernelFT, userFT syscall.Filetime
	r1, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idleFT)),
		uintptr(unsafe.Pointer(&kernelFT)),
		uintptr(unsafe.Pointer(&userFT)),
	)
	if r1 == 0 {
		return 0, 0, false
	}
	idleVal := filetimeToUint64(idleFT)
	// Win32 GetSystemTimes 返回的 KernelTime 已包含 IdleTime，总时长为 Kernel + User
	totalVal := filetimeToUint64(kernelFT) + filetimeToUint64(userFT)
	if totalVal == 0 {
		return 0, 0, false
	}
	return idleVal, totalVal, true
}
