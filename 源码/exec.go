// X-platform process-group and Win32 Job Object command executor.
package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultExecTimeout = 60 * time.Second
	maxExecTimeout     = 600 * time.Second
	maxExecOutputBytes = 1 << 20 // 单次命令保留最大 1 MiB 输出（前 20% + 后 80% 环形滚动保留）
	maxExecStreamBytes = 4 << 20 // 实时流式回调受控推送上限 4 MiB，防无限刷屏打爆链路
)

type ExecRequest struct {
	Command     string   `json:"command"`
	WorkDir     string   `json:"work_dir,omitempty"`
	TimeoutSec  int      `json:"timeout_sec,omitempty"`
	RawOutput   bool     `json:"raw_output,omitempty"`
	BackupPaths []string `json:"backup_paths,omitempty"`
}

type ExecReply struct {
	Command      string         `json:"command"`
	WorkDir      string         `json:"work_dir"`
	ExitCode     int            `json:"exit_code"`
	Stdout       string         `json:"stdout"`
	Stderr       string         `json:"stderr"`
	TimedOut     bool           `json:"timed_out,omitempty"`
	Truncated    bool           `json:"truncated,omitempty"`
	StreamCapped bool           `json:"stream_capped,omitempty"`
	DurationMs   int64          `json:"duration_ms"`
	Backup       *BackupTxReply `json:"backup,omitempty"`
}

type SysInfoReply struct {
	OS                   string     `json:"os"`
	Arch                 string     `json:"arch"`
	Distro               string     `json:"distro,omitempty"`
	Hostname             string     `json:"hostname"`
	CPUs                 int        `json:"cpus"`
	Scope                string     `json:"scope"`
	SandboxMode          string     `json:"sandbox_mode,omitempty"`
	VirtualRoot          string     `json:"virtual_root,omitempty"`
	PathRule             string     `json:"path_rule,omitempty"`
	ExecAllowed          bool       `json:"exec_allowed"`
	BackupMode           string     `json:"backup_mode,omitempty"`
	BackupSessionID      string     `json:"backup_session_id,omitempty"`
	BackupProtectedFiles int        `json:"backup_protected_files,omitempty"`
	BackupBytes          int64      `json:"backup_bytes,omitempty"`
	BackupGuide          string     `json:"backup_guide,omitempty"`
	DefaultDir           string     `json:"default_dir"`
	LANIPs               []string   `json:"lan_ips,omitempty"`
	GlobalIPv6s          []string   `json:"global_ipv6s,omitempty"`
	Drives               []FileItem `json:"drives,omitempty"`
	ServerTime           string     `json:"server_time"`
	MemTotalBytes        uint64     `json:"mem_total_bytes,omitempty"`
	MemAvailBytes        uint64     `json:"mem_avail_bytes,omitempty"`
	DiskTotalBytes       uint64     `json:"disk_total_bytes,omitempty"`
	DiskFreeBytes        uint64     `json:"disk_free_bytes,omitempty"`
	LoadAvg              string     `json:"load_avg,omitempty"`
	CPUUsagePct          *float64   `json:"cpu_usage_pct,omitempty"`
	CPUWindowMs          int64      `json:"cpu_window_ms,omitempty"`
}

func describePathContract(fullAccess bool, peerOS string) (sandboxMode, virtualRoot, pathRule string) {
	if !fullAccess {
		return "single_folder", ".", "当前为单文件夹沙箱模式：所有远端路径参数必须传相对于虚拟根 '.' 的相对路径（如 '.'、'readme.txt'、'src/main.go'），严禁拼接 default_dir 宿主机绝对路径前缀。"
	}
	if strings.EqualFold(peerOS, "windows") {
		return "full_access", "/", "当前为 Windows 全盘模式：列磁盘驱动器请传 '/' 或 '.'；读写具体文件或目录必须以盘符开头（如 'C:/Users/...' 或 'D:/project'）。"
	}
	return "full_access", "/", "当前为全盘模式：请传入以 '/' 开头的绝对路径（如 '/etc/hosts'、'/var/log'）。"
}

var (
	cpuSampleMu sync.Mutex
	cpuLastSnap struct {
		idle      uint64
		total     uint64
		at        time.Time
		valid     bool
		cachedPct float64
		cachedWin int64
		hasCached bool
	}
)

// sampleCPUUsage 采用互斥锁保护的惰性快照差分计算实时 CPU 使用率，绝不启动常驻后台轮询协程：
// - 若距上次采样 200ms <= dt <= 15s：直接 0ms 差分算出该窗口平均 CPU% 并推进基线；
// - 若距上次采样 dt < 200ms 且已有近期值：直接复用近期采样值，避免高频调用反复阻塞；
// - 首次调用或快照已超过 15s 过期：执行一次 80ms 轻量短窗口采样并刷新基线。
func sampleCPUUsage() (*float64, int64) {
	cpuSampleMu.Lock()
	defer cpuSampleMu.Unlock()

	curIdle, curTotal, ok := readPlatformCPUTimes()
	if !ok {
		return nil, 0
	}
	now := time.Now()

	computePct := func(prevIdle, prevTotal, nextIdle, nextTotal uint64) (float64, bool) {
		if nextTotal <= prevTotal || nextIdle < prevIdle {
			return 0, false
		}
		dTotal := nextTotal - prevTotal
		dIdle := min(nextIdle-prevIdle, dTotal)
		busy := float64(dTotal-dIdle) * 100.0 / float64(dTotal)
		busy = math.Round(busy*100.0) / 100.0
		if busy < 0 {
			busy = 0
		} else if busy > 100 {
			busy = 100
		}
		return busy, true
	}

	if cpuLastSnap.valid {
		dt := now.Sub(cpuLastSnap.at)
		if dt >= 200*time.Millisecond && dt <= 15*time.Second {
			if pct, valid := computePct(cpuLastSnap.idle, cpuLastSnap.total, curIdle, curTotal); valid {
				winMs := max(1, dt.Milliseconds())
				cpuLastSnap.idle = curIdle
				cpuLastSnap.total = curTotal
				cpuLastSnap.at = now
				cpuLastSnap.cachedPct = pct
				cpuLastSnap.cachedWin = winMs
				cpuLastSnap.hasCached = true
				val := pct
				return &val, winMs
			}
		} else if dt < 200*time.Millisecond && cpuLastSnap.hasCached {
			val := cpuLastSnap.cachedPct
			return &val, cpuLastSnap.cachedWin
		}
	}

	t0 := now
	time.Sleep(80 * time.Millisecond)
	nextIdle, nextTotal, ok2 := readPlatformCPUTimes()
	t1 := time.Now()
	if !ok2 {
		cpuLastSnap.idle = curIdle
		cpuLastSnap.total = curTotal
		cpuLastSnap.at = t0
		cpuLastSnap.valid = true
		return nil, 0
	}

	cpuLastSnap.idle = nextIdle
	cpuLastSnap.total = nextTotal
	cpuLastSnap.at = t1
	cpuLastSnap.valid = true

	pct, valid := computePct(curIdle, curTotal, nextIdle, nextTotal)
	if !valid {
		return nil, 0
	}
	winMs := max(1, t1.Sub(t0).Milliseconds())
	cpuLastSnap.cachedPct = pct
	cpuLastSnap.cachedWin = winMs
	cpuLastSnap.hasCached = true
	val := pct
	return &val, winMs
}

func CollectSysInfo(box *FSBox) SysInfoReply {
	host, _ := os.Hostname()
	eps := CollectLocalEndpoints()
	info := SysInfoReply{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Distro:      detectOSPrettyName(),
		Hostname:    host,
		CPUs:        runtime.NumCPU(),
		LANIPs:      eps.LANIPv4,
		GlobalIPv6s: eps.GlobalIPv6,
		ServerTime:  time.Now().Format("2006-01-02 15:04:05"),
	}
	diskTarget := "."
	if box != nil {
		info.Scope = box.ScopeSummary()
		info.ExecAllowed = box.ExecAllowed()
		info.DefaultDir = box.DefaultWorkDir()
		info.SandboxMode, info.VirtualRoot, info.PathRule = describePathContract(box.IsFullAccess(), info.OS)
		info.BackupMode = box.BackupMode()
		info.BackupSessionID = box.BackupSessionID()
		info.BackupGuide = describeBackupGuide(info.BackupMode)
		if box.fullBackup != nil {
			prot, bBytes, _, _ := box.fullBackup.Stats()
			info.BackupProtectedFiles = prot
			info.BackupBytes = bBytes
		}
		if info.DefaultDir != "" {
			diskTarget = info.DefaultDir
		}
	} else {
		info.SandboxMode, info.VirtualRoot, info.PathRule = describePathContract(true, info.OS)
		if runtime.GOOS == "windows" {
			diskTarget = `C:\`
		} else {
			diskTarget = "/"
		}
	}
	if runtime.GOOS == "windows" && (box == nil || box.IsFullAccess()) {
		info.Drives = listWindowsDrives()
	}

	memTot, memAvail, loadAvg := readPlatformMemoryAndLoad()
	info.MemTotalBytes = memTot
	info.MemAvailBytes = memAvail
	info.LoadAvg = loadAvg

	diskTot, diskFree := readPlatformDiskSpace(diskTarget)
	info.DiskTotalBytes = diskTot
	info.DiskFreeBytes = diskFree

	info.CPUUsagePct, info.CPUWindowMs = sampleCPUUsage()
	return info
}

func detectOSPrettyName() string {
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"' `+"\r")
				}
			}
		}
		return "Linux"
	}
	if runtime.GOOS == "windows" {
		return "Windows"
	}
	return runtime.GOOS
}

// RunScopedCommand 在已获全盘授权的 B 端执行远程诊断命令：
// 通过平台级进程组 / Win32 Job Object 兜底清理整棵子孙进程树，并对非 UTF-8 本地编码输出（如中文 Windows GBK）自动转码。
func RunScopedCommand(parent context.Context, box *FSBox, req ExecRequest, streamOut func([]byte)) (ExecReply, error) {
	if box == nil || !box.ExecAllowed() {
		return ExecReply{}, errors.New("单文件夹受限模式已禁用远程命令执行")
	}
	cmdText := strings.TrimSpace(req.Command)
	if cmdText == "" {
		return ExecReply{}, errors.New("执行命令不能为空")
	}

	workDir, err := box.ResolveExecWorkDir(req.WorkDir)
	if err != nil {
		return ExecReply{}, fmt.Errorf("命令工作目录无效：%w", err)
	}

	timeout := defaultExecTimeout
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
		if timeout > maxExecTimeout {
			timeout = maxExecTimeout
		}
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		// 使用换行分隔编码初始化与用户脚本，兼容多行脚本、注释与各种原生工具输出
		wrapped := "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8\n" + cmdText
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", wrapped)
	} else {
		shell := "/bin/sh"
		if _, sErr := os.Stat("/bin/bash"); sErr == nil {
			shell = "/bin/bash"
		}
		cmd = exec.CommandContext(ctx, shell, "-c", cmdText)
	}

	attachProcGroup, cleanupProcGroup := configureProcessGroup(cmd)
	defer cleanupProcGroup()

	// 若子孙进程未随父 shell 退出并继续持有 stdout/stderr，最多等待 3 秒即强制关闭管道并由 defer cleanupProcGroup 瞬杀孤儿进程。
	cmd.WaitDelay = 3 * time.Second
	cmd.Dir = workDir

	var stdoutBuf, stderrBuf cappedBuffer
	stdoutBuf.limit = maxExecOutputBytes
	stderrBuf.limit = maxExecOutputBytes

	if streamOut != nil {
		stdoutBuf.onChunk = streamOut
		stderrBuf.onChunk = streamOut
	}

	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	start := time.Now()
	if startErr := cmd.Start(); startErr != nil {
		return ExecReply{Command: cmdText, WorkDir: workDir}, fmt.Errorf("命令启动失败：%w", startErr)
	}
	attachProcGroup()
	runErr := cmd.Wait()
	stdoutBuf.FlushStream()
	stderrBuf.FlushStream()
	cleanupProcGroup()
	elapsed := time.Since(start).Milliseconds()

	reply := ExecReply{
		Command:      cmdText,
		WorkDir:      workDir,
		Stdout:       CompressExecOutput(stdoutBuf.String(), req.RawOutput),
		Stderr:       CompressExecOutput(stderrBuf.String(), req.RawOutput),
		Truncated:    stdoutBuf.IsTruncated() || stderrBuf.IsTruncated(),
		StreamCapped: stdoutBuf.IsStreamCapped() || stderrBuf.IsStreamCapped(),
		DurationMs:   elapsed,
	}

	if parent.Err() != nil && errors.Is(parent.Err(), context.Canceled) {
		return reply, parent.Err()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		reply.TimedOut = true
		reply.ExitCode = -1
		return reply, nil
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			reply.ExitCode = exitErr.ExitCode()
			return reply, nil
		}
		if errors.Is(runErr, exec.ErrWaitDelay) {
			return reply, nil
		}
		return reply, fmt.Errorf("命令执行异常：%w", runErr)
	}
	return reply, nil
}

// cappedBuffer 采用「头部 20% 固定保留 + 尾部 80% 环形滚动保留」策略，确保超长编译/日志输出始终完整保留末尾报错堆栈；
// 同时严格在释放互斥锁之后再触发流式回调 onChunk，并对流式推送块做 UTF-8 多字节字符边界对齐与本地编码转码，杜绝中文跨块乱码。
type cappedBuffer struct {
	mu            sync.Mutex
	limit         int
	head          []byte
	tailRing      []byte
	tailStart     int
	tailLen       int
	totalWritten  int64
	streamedBytes int64
	streamCapped  bool
	truncated     bool
	utf8Pending   []byte
	onChunk       func([]byte)
}

func (c *cappedBuffer) IsTruncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.truncated
}

func (c *cappedBuffer) IsStreamCapped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streamCapped
}

func isIncompleteUTF8Prefix(rem []byte) bool {
	if len(rem) == 0 || len(rem) > 3 {
		return false
	}
	b0 := rem[0]
	var need int
	switch {
	case b0 >= 0xC2 && b0 <= 0xDF:
		need = 2
	case b0 >= 0xE0 && b0 <= 0xEF:
		need = 3
	case b0 >= 0xF0 && b0 <= 0xF4:
		need = 4
	default:
		return false
	}
	if len(rem) >= need {
		return false
	}
	for i := 1; i < len(rem); i++ {
		if (rem[i] & 0xC0) != 0x80 {
			return false
		}
	}
	if len(rem) >= 2 {
		b1 := rem[1]
		if (b0 == 0xE0 && b1 < 0xA0) ||
			(b0 == 0xED && b1 > 0x9F) ||
			(b0 == 0xF0 && b1 < 0x90) ||
			(b0 == 0xF4 && b1 > 0x8F) {
			return false
		}
	}
	return true
}

func prepareSafeStreamChunk(combined []byte) (emit []byte, pending []byte) {
	if len(combined) == 0 {
		return nil, nil
	}
	if utf8.Valid(combined) {
		return append([]byte(nil), combined...), nil
	}
	maxTrim := min(3, len(combined))
	for trimLen := 1; trimLen <= maxTrim; trimLen++ {
		split := len(combined) - trimLen
		prefix := combined[:split]
		rem := combined[split:]
		if utf8.Valid(prefix) && isIncompleteUTF8Prefix(rem) {
			var out []byte
			if len(prefix) > 0 {
				out = append([]byte(nil), prefix...)
			}
			return out, append([]byte(nil), rem...)
		}
	}
	return decodePlatformStreamChunk(combined)
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if origLen == 0 {
		return 0, nil
	}

	var chunkToPush []byte
	var fn func([]byte)

	c.mu.Lock()
	limit := c.limit
	if limit <= 0 {
		limit = maxExecOutputBytes
	}
	headCap := max(1, limit/5) // 前 20%
	tailCap := limit - headCap // 后 80%

	c.totalWritten += int64(origLen)
	rest := p
	if len(c.head) < headCap {
		takeHead := min(len(rest), headCap-len(c.head))
		c.head = append(c.head, rest[:takeHead]...)
		rest = rest[takeHead:]
	}

	if len(rest) > 0 {
		if tailCap <= 0 {
			c.truncated = true
		} else {
			if c.tailRing == nil {
				c.tailRing = make([]byte, tailCap)
			}
			if len(rest) >= tailCap {
				if c.tailLen > 0 || len(rest) > tailCap {
					c.truncated = true
				}
				copy(c.tailRing, rest[len(rest)-tailCap:])
				c.tailStart = 0
				c.tailLen = tailCap
			} else {
				writePos := (c.tailStart + c.tailLen) % tailCap
				first := min(len(rest), tailCap-writePos)
				copy(c.tailRing[writePos:], rest[:first])
				if first < len(rest) {
					copy(c.tailRing[0:], rest[first:])
				}
				if c.tailLen+len(rest) > tailCap {
					overflow := c.tailLen + len(rest) - tailCap
					c.tailStart = (c.tailStart + overflow) % tailCap
					c.tailLen = tailCap
					c.truncated = true
				} else {
					c.tailLen += len(rest)
				}
			}
		}
	}

	if c.onChunk != nil && !c.streamCapped {
		fn = c.onChunk
		remStream := maxExecStreamBytes - c.streamedBytes
		if remStream > 0 {
			pushLen := int(min(int64(len(p)), remStream))
			var combined []byte
			if len(c.utf8Pending) > 0 {
				combined = make([]byte, 0, len(c.utf8Pending)+pushLen)
				combined = append(combined, c.utf8Pending...)
				combined = append(combined, p[:pushLen]...)
			} else {
				combined = p[:pushLen]
			}
			chunkToPush, c.utf8Pending = prepareSafeStreamChunk(combined)
			c.streamedBytes += int64(pushLen)
			if int64(len(p)) > remStream {
				c.streamCapped = true
				c.utf8Pending = nil
			}
		} else {
			c.streamCapped = true
			c.utf8Pending = nil
		}
	}
	c.mu.Unlock()

	if fn != nil && len(chunkToPush) > 0 {
		fn(chunkToPush)
	}
	return origLen, nil
}

// FlushStream 在命令结束时排空可能暂存的最多 3 字节末尾残余，确保无尾字遗漏。
func (c *cappedBuffer) FlushStream() {
	c.mu.Lock()
	fn := c.onChunk
	var rem []byte
	if fn != nil && !c.streamCapped && len(c.utf8Pending) > 0 {
		rem = []byte(decodePlatformExecBytes(c.utf8Pending))
		c.utf8Pending = nil
	}
	c.mu.Unlock()
	if fn != nil && len(rem) > 0 {
		fn(rem)
	}
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	headCopy := append([]byte(nil), c.head...)
	var tailCopy []byte
	if c.tailLen > 0 && len(c.tailRing) > 0 {
		tailCopy = make([]byte, c.tailLen)
		first := min(c.tailLen, len(c.tailRing)-c.tailStart)
		copy(tailCopy, c.tailRing[c.tailStart:c.tailStart+first])
		if first < c.tailLen {
			copy(tailCopy[first:], c.tailRing[:c.tailLen-first])
		}
	}
	truncated := c.truncated
	total := c.totalWritten
	c.mu.Unlock()

	if !truncated {
		full := make([]byte, 0, len(headCopy)+len(tailCopy))
		full = append(full, headCopy...)
		full = append(full, tailCopy...)
		return strings.ReplaceAll(decodePlatformExecBytes(full), "\r\n", "\n")
	}

	var headStr, tailStr string
	if utf8.Valid(trimIncompleteUTF8Tail(headCopy)) {
		headStr = string(trimIncompleteUTF8Tail(headCopy))
	} else {
		headStr = decodePlatformExecBytes(headCopy)
	}
	trimmedTail := trimIncompleteUTF8Head(tailCopy)
	if utf8.Valid(trimmedTail) {
		tailStr = string(trimmedTail)
	} else {
		tailStr = decodePlatformExecBytes(tailCopy)
	}

	omitted := max(0, total-int64(len(headCopy))-int64(len(tailCopy)))
	marker := fmt.Sprintf("\n...[已省略中间 %d 字节输出]...\n", omitted)

	var b strings.Builder
	b.Grow(len(headStr) + len(marker) + len(tailStr))
	b.WriteString(headStr)
	b.WriteString(marker)
	b.WriteString(tailStr)
	return strings.ReplaceAll(b.String(), "\r\n", "\n")
}

func trimIncompleteUTF8Head(b []byte) []byte {
	i := 0
	for i < len(b) && i < 3 && (b[i]&0xC0) == 0x80 {
		i++
	}
	return b[i:]
}

// CompressExecOutput 对命令输出执行单遍 O(N) 终端降噪：
// 当 !raw 时，剥离 ANSI 光标/CSI/OSC 控制序列、处理行内裸 \r 进度条覆写（保留最后一次有效覆写），
// 并将连续完全相同的重复行超过 3 行时折叠为 `<上一行重复 N 次>`。
func CompressExecOutput(s string, raw bool) string {
	if s == "" {
		return ""
	}
	if raw {
		return strings.ReplaceAll(s, "\r\n", "\n")
	}

	trailingNewline := strings.HasSuffix(s, "\n")
	var out strings.Builder
	out.Grow(min(len(s), 64*1024))

	wroteAnyLine := false
	emitRawLine := func(line string) {
		if wroteAnyLine {
			out.WriteByte('\n')
		}
		out.WriteString(line)
		wroteAnyLine = true
	}

	var prevLine string
	hasPrev := false
	repeatCount := 0

	flushRun := func() {
		if !hasPrev {
			return
		}
		if repeatCount <= 3 {
			for range repeatCount {
				emitRawLine(prevLine)
			}
		} else if prevLine == "" {
			emitRawLine("")
			emitRawLine("")
		} else {
			emitRawLine(prevLine)
			emitRawLine(fmt.Sprintf("<上一行重复 %d 次>", repeatCount-1))
		}
	}

	feedCleanedLine := func(line string) {
		if hasPrev && line == prevLine {
			repeatCount++
			return
		}
		flushRun()
		prevLine = line
		hasPrev = true
		repeatCount = 1
	}

	var lineBuf []byte
	pendingCR := false

	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '\x1b' {
			if i+1 >= len(s) {
				i++
				continue
			}
			next := s[i+1]
			switch next {
			case '[':
				i += 2
				for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
			case ']':
				i += 2
				for i < len(s) {
					if s[i] == '\x07' {
						i++
						break
					}
					if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
			default:
				i += 2
			}
			continue
		}

		if ch == '\r' {
			if i+1 < len(s) && s[i+1] == '\n' {
				feedCleanedLine(string(lineBuf))
				lineBuf = lineBuf[:0]
				pendingCR = false
				i += 2
				continue
			}
			pendingCR = true
			i++
			continue
		}

		if ch == '\n' {
			feedCleanedLine(string(lineBuf))
			lineBuf = lineBuf[:0]
			pendingCR = false
			i++
			continue
		}

		if pendingCR {
			lineBuf = lineBuf[:0]
			pendingCR = false
		}
		lineBuf = append(lineBuf, ch)
		i++
	}

	if len(lineBuf) > 0 || !trailingNewline {
		feedCleanedLine(string(lineBuf))
	}
	flushRun()

	if trailingNewline && wroteAnyLine {
		out.WriteByte('\n')
	} else if trailingNewline && !wroteAnyLine {
		return "\n"
	}
	return out.String()
}
