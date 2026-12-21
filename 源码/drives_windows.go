//go:build windows

package main

import (
	"math"
	"syscall"
	"unsafe"
)

const (
	winDriveRemovable = 2
	winDriveFixed     = 3
	winDriveRemote    = 4
	winDriveCDROM     = 5
	winDriveRAMDisk   = 6
)

var (
	winK32                   = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDrives     = winK32.NewProc("GetLogicalDrives")
	procGetDriveTypeW        = winK32.NewProc("GetDriveTypeW")
	procGetDiskFreeSpaceExW  = winK32.NewProc("GetDiskFreeSpaceExW")
	procGlobalMemoryStatusEx = winK32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = winK32.NewProc("GetSystemTimes")
)

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func queryWinDriveSpace(rootPath string) (totalBytes, freeBytes uint64, ok bool) {
	p, err := syscall.UTF16PtrFromString(rootPath)
	if err != nil {
		return 0, 0, false
	}
	var freeAvail, total, totalFree uint64
	r1, _, _ := procGetDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r1 == 0 {
		return 0, 0, false
	}
	return total, freeAvail, true
}

func winDriveType(rootPath string) uint32 {
	p, err := syscall.UTF16PtrFromString(rootPath)
	if err != nil {
		return 0
	}
	dt, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(p)))
	return uint32(dt)
}

func listWindowsDrives() []FileItem {
	mask, _, _ := procGetLogicalDrives.Call()
	if mask == 0 {
		item := FileItem{Name: "C:", Path: "C:", Kind: "drive"}
		if tot, free, ok := queryWinDriveSpace(`C:\`); ok {
			item.TotalBytes = clampUint64ToInt64(tot)
			item.FreeBytes = clampUint64ToInt64(free)
		}
		return []FileItem{item}
	}
	var drives []FileItem
	for i := uint(0); i < 26; i++ {
		if (mask & (1 << i)) != 0 {
			letter := byte('A' + i)
			name := string(letter) + ":"
			root := name + `\`
			item := FileItem{
				Name: name,
				Path: name,
				Kind: "drive",
			}
			// 仅对本机固定磁盘、RAMDisk 与非软驱移动盘同步读取容量；
			// 跳过离线 SMB 网络映射盘(DRIVE_REMOTE)与光驱(DRIVE_CDROM)，杜绝断网映射盘阻塞 15s+。
			dt := winDriveType(root)
			if dt == winDriveFixed || dt == winDriveRAMDisk || (dt == winDriveRemovable && letter > 'B') {
				if tot, free, ok := queryWinDriveSpace(root); ok {
					item.TotalBytes = clampUint64ToInt64(tot)
					item.FreeBytes = clampUint64ToInt64(free)
				}
			}
			drives = append(drives, item)
		}
	}
	return drives
}
