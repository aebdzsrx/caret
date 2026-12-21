//go:build !windows && !linux

package main

func readPlatformMemoryAndLoad() (memTotal, memAvail uint64, loadAvg string) {
	return 0, 0, ""
}

func readPlatformDiskSpace(targetPath string) (totalBytes, freeBytes uint64) {
	return 0, 0
}

func readPlatformCPUTimes() (idle, total uint64, ok bool) {
	return 0, 0, false
}
