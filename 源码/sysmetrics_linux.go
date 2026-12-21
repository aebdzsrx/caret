//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func readPlatformMemoryAndLoad() (memTotal, memAvail uint64, loadAvg string) {
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		var freeKB, buffersKB, cachedKB, sreclaimKB uint64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, pErr := strconv.ParseUint(fields[1], 10, 64)
			if pErr != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				memTotal = val * 1024
			case "MemAvailable:":
				memAvail = val * 1024
			case "MemFree:":
				freeKB = val
			case "Buffers:":
				buffersKB = val
			case "Cached:":
				cachedKB = val
			case "SReclaimable:":
				sreclaimKB = val
			}
		}
		if memAvail == 0 && freeKB > 0 {
			memAvail = (freeKB + buffersKB + cachedKB + sreclaimKB) * 1024
		}
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) >= 3 {
			loadAvg = fields[0] + " " + fields[1] + " " + fields[2]
		}
	}
	return memTotal, memAvail, loadAvg
}

func readPlatformDiskSpace(targetPath string) (totalBytes, freeBytes uint64) {
	p := targetPath
	if p == "" {
		p = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		parent := filepath.Dir(p)
		if parent == "" || syscall.Statfs(parent, &st) != nil {
			if syscall.Statfs("/", &st) != nil {
				return 0, 0
			}
		}
	}
	if st.Bsize <= 0 {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	return uint64(st.Blocks) * bsize, uint64(st.Bavail) * bsize
}

func readPlatformCPUTimes() (idle, total uint64, ok bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	firstLine, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	// 仅累加前 8 项（user, nice, system, idle, iowait, irq, softirq, steal）；guest/guest_nice 已含在 user/nice 中
	limit := min(len(fields)-1, 8)
	var vals [8]uint64
	for i := 0; i < limit; i++ {
		v, pErr := strconv.ParseUint(fields[i+1], 10, 64)
		if pErr != nil {
			return 0, 0, false
		}
		vals[i] = v
		total += v
	}
	if total == 0 {
		return 0, 0, false
	}
	idle = vals[3] + vals[4] // idle + iowait
	return idle, total, true
}
