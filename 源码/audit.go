package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

const (
	defaultAuditMaxBytes int64 = 10 << 20 // 单个审计日志文件上限 10 MiB，超限自动轮转
	maxAuditBackups            = 5        // 最多保留 .1 ~ .5 共 5 个历史轮转分卷
)

const sensitiveKeyPattern = `(?:[a-z0-9_.-]*[_-])?(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key)`

var auditSensitiveKeyRe = regexp.MustCompile(`(?i)^` + sensitiveKeyPattern + `$`)

// 审计日志会被长期留存，命令行、JSON 参数及扩展键值对里的口令/令牌/密钥不能原样落盘。
var auditRedactors = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`(?i)("?` + sensitiveKeyPattern + `"?\s*[=:]\s*")([^"]*)(")`), `${1}***${3}`},
	{regexp.MustCompile(`(?i)('?` + sensitiveKeyPattern + `'?\s*[=:]\s*')([^']*)(')`), `${1}***${3}`},
	{regexp.MustCompile(`(?i)(` + sensitiveKeyPattern + `)(\s*[=:]\s*)([^\s"']+)`), `${1}${2}***`},
	{regexp.MustCompile(`(?i)(--?` + sensitiveKeyPattern + `)(\s+")([^"]*)(")`), `${1}${2}***${4}`},
	{regexp.MustCompile(`(?i)(--?` + sensitiveKeyPattern + `)(\s+')([^']*)(')`), `${1}${2}***${4}`},
	{regexp.MustCompile(`(?i)(--?` + sensitiveKeyPattern + `)(\s+)([^\s"']+)`), `${1}${2}***`},
	{regexp.MustCompile(`(?i)(authorization\s*:\s*(?:bearer|basic)\s+)([^\s"']+)`), `${1}***`},
	{regexp.MustCompile(`(://[^/\s:@]+:)([^@/\s]+)(@)`), `${1}***${3}`},
	{regexp.MustCompile(`(?i)(^|\s)(-p)([^\s"'=]{6,})`), `${1}${2}***`},
}

func redactSensitive(s string) string {
	for _, r := range auditRedactors {
		s = r.re.ReplaceAllString(s, r.repl)
	}
	return s
}

func redactExtraMap(extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return nil
	}
	out := make(map[string]string, len(extra))
	for k, v := range extra {
		if auditSensitiveKeyRe.MatchString(k) {
			out[k] = "***"
		} else {
			out[k] = redactSensitive(v)
		}
	}
	return out
}

// AuditLogger 将所有关键连接、权限选择、文件增删改查、命令执行与大文件传输落盘至专属日志文件，并内置容量上限轮转。
type AuditLogger struct {
	mu           sync.Mutex
	file         *os.File
	filePath     string
	logDir       string
	curDay       string
	writtenBytes int64
	maxBytes     int64
	echoFunc     func(string)
}

type AuditRecord struct {
	Time   string            `json:"time"`
	Role   string            `json:"role"`
	Action string            `json:"action"`
	Target string            `json:"target,omitempty"`
	Detail string            `json:"detail,omitempty"`
	OK     bool              `json:"ok"`
	Extra  map[string]string `json:"extra,omitempty"`
}

func OpenAuditLogger(logDir, role string, echo func(string)) (*AuditLogger, error) {
	if err := os.MkdirAll(logDir, 0700); err != nil {
		return nil, fmt.Errorf("无法创建日志目录：%w", err)
	}
	day := time.Now().Format("20060102")
	name := fmt.Sprintf("audit-%s.log", day)
	fullPath := filepath.Join(logDir, name)
	f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, fmt.Errorf("无法打开操作审计日志文件：%w", err)
	}
	var curSize int64
	if st, sErr := f.Stat(); sErr == nil {
		curSize = st.Size()
	}
	l := &AuditLogger{
		file:         f,
		filePath:     fullPath,
		logDir:       logDir,
		curDay:       day,
		writtenBytes: curSize,
		maxBytes:     defaultAuditMaxBytes,
		echoFunc:     echo,
	}
	l.Record(role, "session_init", "", "启动协助进程并初始化操作日志", true, nil)
	return l, nil
}

func (l *AuditLogger) Path() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.filePath
}

// rotateLocked 在持有 l.mu 的前提下关闭当前日志文件（兼容 Windows 独占句柄重命名）并依次轮转 .1 ~ .5。
func (l *AuditLogger) rotateLocked() {
	if l.filePath == "" {
		return
	}
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}

	oldest := fmt.Sprintf("%s.%d", l.filePath, maxAuditBackups)
	_ = os.Remove(oldest)
	for i := maxAuditBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", l.filePath, i)
		dst := fmt.Sprintf("%s.%d", l.filePath, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Rename(src, dst)
		}
	}
	if _, err := os.Stat(l.filePath); err == nil {
		firstBak := l.filePath + ".1"
		_ = os.Remove(firstBak)
		_ = os.Rename(l.filePath, firstBak)
	}

	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		f, _ = os.OpenFile(l.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	}
	l.file = f
	l.writtenBytes = 0
	if f != nil {
		if st, sErr := f.Stat(); sErr == nil {
			l.writtenBytes = st.Size()
		}
	}
}

func (l *AuditLogger) switchDayIfNeededLocked(now time.Time) {
	if l.logDir == "" {
		return
	}
	day := now.Format("20060102")
	if day == l.curDay || l.curDay == "" {
		return
	}
	nextPath := filepath.Join(l.logDir, fmt.Sprintf("audit-%s.log", day))
	f, err := os.OpenFile(nextPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
	}
	l.file = f
	l.filePath = nextPath
	l.curDay = day
	l.writtenBytes = 0
	if st, sErr := f.Stat(); sErr == nil {
		l.writtenBytes = st.Size()
	}
}

func (l *AuditLogger) Record(role, action, target, detail string, ok bool, extra map[string]string) {
	if l == nil {
		return
	}
	target = redactSensitive(target)
	detail = redactSensitive(detail)
	cleanExtra := redactExtraMap(extra)
	nowTime := time.Now()
	now := nowTime.Format("2006-01-02 15:04:05")
	rec := AuditRecord{
		Time:   now,
		Role:   role,
		Action: action,
		Target: target,
		Detail: detail,
		OK:     ok,
		Extra:  cleanExtra,
	}
	encoded, _ := json.Marshal(rec)

	statusTag := "成功"
	if !ok {
		statusTag = "拒绝/失败"
	}
	safeTarget := sanitizeSingleLine(target)
	safeDetail := sanitizeSingleLine(detail)

	humanLine := fmt.Sprintf("[%s] [%s] [%s] %s", now, sanitizeSingleLine(role), statusTag, sanitizeSingleLine(action))
	if safeTarget != "" {
		humanLine += " | 目标: " + safeTarget
	}
	if safeDetail != "" {
		humanLine += " | " + safeDetail
	}
	fullEntry := fmt.Sprintf("%s | JSON=%s\n", humanLine, string(encoded))

	l.mu.Lock()
	l.switchDayIfNeededLocked(nowTime)
	limit := l.maxBytes
	if limit <= 0 {
		limit = defaultAuditMaxBytes
	}
	if l.file != nil && l.writtenBytes > 0 && l.writtenBytes+int64(len(fullEntry)) > limit {
		l.rotateLocked()
	}
	if l.file != nil {
		n, _ := l.file.WriteString(fullEntry)
		l.writtenBytes += int64(n)
	}
	echo := l.echoFunc
	l.mu.Unlock()

	if echo != nil && action != "session_init" {
		echo(humanLine)
	}
}

func (l *AuditLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
}
