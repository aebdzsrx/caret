package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	defaultReadLinesSpan   = 200
	maxReadLinesSpan       = 2000
	maxReadLinesHashFile   = 32 << 20 // <= 32 MiB 顺带计算全文件 SHA-256 供 EditEx 乐观锁闭环使用
	maxSingleLineScanBytes = 4 << 20  // 单行上限 4 MiB，兼容超长压缩 JS/JSON 行且防无换行炸弹

	defaultSearchMaxResults = 100
	maxSearchMaxResults     = 500
	maxSearchFileSize       = 8 << 20 // 搜索自动跳过 > 8 MiB 的巨型文件
	maxSearchScannedFiles   = 25_000
	maxSearchSnippetRunes   = 320

	maxArchiveSingleFile = 2 << 30 // 单文件解包上限 2 GiB
	maxArchiveTotalBytes = 8 << 30 // 整包累计解包上限 8 GiB
	maxArchiveEntries    = 50_000  // 单归档最大条目数
	maxArchiveDepth      = 64      // 最大目录嵌套层级
)

type ReadLinesRequest struct {
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	HashOnly  bool   `json:"hash_only,omitempty"`
}

type ReadLinesReply struct {
	Path            string `json:"path"`
	StartLine       int    `json:"start_line"`
	EndLine         int    `json:"end_line"`
	TotalLines      int    `json:"total_lines"`
	TotalLinesKnown bool   `json:"total_lines_known"`
	HasMore         bool   `json:"has_more"`
	Content         string `json:"content"`
	SHA256          string `json:"sha256,omitempty"`
}

type SearchRequest struct {
	Path          string `json:"path"`
	Query         string `json:"query"`
	IsRegex       bool   `json:"is_regex,omitempty"`
	CaseSensitive bool   `json:"case_sensitive,omitempty"`
	MaxResults    int    `json:"max_results,omitempty"`
}

type SearchMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type SearchReply struct {
	Matches      []SearchMatch `json:"matches"`
	Truncated    bool          `json:"truncated"`
	ScannedFiles int           `json:"scanned_files"`
}

// ReadLines 按行号闭区间 [StartLine, EndLine]（1-based）流式读取 UTF-8 文本文件，不触发整文件内存膨胀。
func (b *FSBox) ReadLines(req ReadLinesRequest) (ReadLinesReply, error) {
	if b == nil {
		return ReadLinesReply{}, errors.New("文件沙箱未初始化")
	}
	startLine := req.StartLine
	if startLine <= 0 {
		startLine = 1
	}
	endLine := req.EndLine
	if endLine <= 0 {
		endLine = startLine + defaultReadLinesSpan - 1
	}
	if endLine < startLine {
		return ReadLinesReply{}, errors.New("end_line 不能小于 start_line")
	}
	if endLine-startLine+1 > maxReadLinesSpan {
		endLine = startLine + maxReadLinesSpan - 1
	}

	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(req.Path)
	if err != nil {
		return ReadLinesReply{}, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot || rel == "." {
		return ReadLinesReply{}, errors.New("目标是目录，无法按行读取")
	}

	native := filepath.FromSlash(rel)
	fi, err := root.Lstat(native)
	if err != nil {
		return ReadLinesReply{}, formatTargetAccessError("文件", disp, err)
	}
	if fi.IsDir() {
		return ReadLinesReply{}, errors.New("目标是文件夹，请使用列目录指令")
	}
	if !fi.Mode().IsRegular() {
		return ReadLinesReply{}, errors.New("不支持按行读取符号链接或特殊设备文件")
	}

	f, err := root.Open(native)
	if err != nil {
		return ReadLinesReply{}, err
	}
	defer f.Close()

	openedFi, sErr := f.Stat()
	if sErr != nil || !openedFi.Mode().IsRegular() {
		return ReadLinesReply{}, errors.New("不支持按行读取符号链接或特殊设备文件")
	}

	size := openedFi.Size()
	if req.HashOnly {
		if size > MaxStreamEditSize {
			return ReadLinesReply{}, fmt.Errorf("文件超过 %d MiB 编辑上限", MaxStreamEditSize>>20)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, MaxStreamEditSize+1))
		if err != nil {
			return ReadLinesReply{}, err
		}
		if after, err := f.Stat(); err != nil || n != size || after.Size() != size || !after.ModTime().Equal(fi.ModTime()) {
			return ReadLinesReply{}, errors.New("读取期间目标文件已变化，请重试")
		}
		return ReadLinesReply{Path: disp, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
	}
	if size == 0 {
		emptySum := sha256.Sum256(nil)
		return ReadLinesReply{
			Path:            disp,
			StartLine:       startLine,
			EndLine:         0,
			TotalLines:      0,
			TotalLinesKnown: true,
			HasMore:         false,
			Content:         "",
			SHA256:          hex.EncodeToString(emptySum[:]),
		}, nil
	}

	// 探测文件头部拦截二进制文件
	probeLen := int(min(size, 8192))
	probe := make([]byte, probeLen)
	nProbe, pErr := f.ReadAt(probe, 0)
	if pErr != nil && pErr != io.EOF {
		return ReadLinesReply{}, pErr
	}
	probe = probe[:nProbe]
	if bytes.IndexByte(probe, 0) >= 0 || !utf8.Valid(trimIncompleteUTF8Tail(probe)) {
		return ReadLinesReply{}, errors.New("该文件为二进制或非 UTF-8 文本文件，不支持按行读取")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return ReadLinesReply{}, err
	}

	computeFullHash := size <= maxReadLinesHashFile
	hasher := sha256.New()
	var src io.Reader = f
	if computeFullHash {
		src = io.TeeReader(f, hasher)
	}
	br := bufio.NewReaderSize(src, 64*1024)

	var outBuilder strings.Builder
	curLine := 0
	actualStart := 0
	actualEnd := 0
	hitByteCap := false

	for {
		line, done, rErr := readTextLineBounded(br, maxSingleLineScanBytes)
		if rErr != nil {
			return ReadLinesReply{}, rErr
		}
		if done {
			break
		}
		curLine++
		if curLine >= startLine && curLine <= endLine && !hitByteCap {
			addLen := len(line)
			if actualStart > 0 {
				addLen++ // '\n'
			}
			if actualStart > 0 && outBuilder.Len()+addLen > MaxReadChunk {
				hitByteCap = true
			} else {
				if actualStart == 0 {
					actualStart = curLine
				}
				if outBuilder.Len() > 0 || curLine > actualStart {
					outBuilder.WriteByte('\n')
				}
				outBuilder.WriteString(line)
				actualEnd = curLine
			}
		}
		// 超大文件（>32MiB）在读满目标区间并多探 1 行确认 HasMore 后立即停止，避免全盘扫描数 GB 日志
		if !computeFullHash && (curLine > endLine || (hitByteCap && curLine > actualEnd)) {
			return ReadLinesReply{
				Path:       disp,
				StartLine:  actualStart,
				EndLine:    actualEnd,
				TotalLines: 0,
				HasMore:    true,
				Content:    outBuilder.String(),
			}, nil
		}
	}

	if actualStart == 0 {
		actualStart = startLine
	}
	hasMore := actualEnd > 0 && actualEnd < curLine
	if startLine > curLine {
		hasMore = false
	}
	hexSum := ""
	if computeFullHash {
		hexSum = hex.EncodeToString(hasher.Sum(nil))
	}
	return ReadLinesReply{
		Path:            disp,
		StartLine:       actualStart,
		EndLine:         actualEnd,
		TotalLines:      curLine,
		TotalLinesKnown: true,
		HasMore:         hasMore,
		Content:         outBuilder.String(),
		SHA256:          hexSum,
	}, nil
}

// readTextLineBounded 读取单行 UTF-8 文本并剥离行尾 \r\n；当到达 EOF 且无剩余字符时返回 done=true。
func readTextLineBounded(br *bufio.Reader, maxLineBytes int) (string, bool, error) {
	slice, err := br.ReadSlice('\n')
	if err == nil {
		return trimCRLFBytes(slice), false, nil
	}
	if err == io.EOF {
		if len(slice) == 0 {
			return "", true, nil
		}
		return trimCRLFBytes(slice), false, nil
	}
	if err != bufio.ErrBufferFull {
		return "", false, err
	}

	var buf bytes.Buffer
	buf.Write(slice)
	for {
		more, mErr := br.ReadSlice('\n')
		if buf.Len()+len(more) > maxLineBytes {
			return "", false, fmt.Errorf("单行文本长度超过 %d MiB 安全上限", maxLineBytes>>20)
		}
		buf.Write(more)
		if mErr == nil {
			return trimCRLFBytes(buf.Bytes()), false, nil
		}
		if mErr == io.EOF {
			return trimCRLFBytes(buf.Bytes()), false, nil
		}
		if mErr != bufio.ErrBufferFull {
			return "", false, mErr
		}
	}
}

func trimCRLFBytes(b []byte) string {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	if len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	return string(b)
}

// Search 在 *os.Root 受限沙箱内递归检索文本内容（支持字面量与 RE2 线性正则，自动跳过符号链接、运行目录与二进制大文件）。
func (b *FSBox) Search(ctx context.Context, req SearchRequest) (SearchReply, error) {
	if b == nil {
		return SearchReply{}, errors.New("文件沙箱未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if req.Query == "" {
		return SearchReply{}, errors.New("搜索关键词 query 不能为空")
	}
	maxRes := req.MaxResults
	if maxRes <= 0 {
		maxRes = defaultSearchMaxResults
	}
	if maxRes > maxSearchMaxResults {
		maxRes = maxSearchMaxResults
	}

	var re *regexp.Regexp
	var needle string
	if req.IsRegex {
		pattern := req.Query
		if !req.CaseSensitive {
			pattern = "(?i)" + pattern
		}
		compiled, cErr := regexp.Compile(pattern)
		if cErr != nil {
			return SearchReply{}, fmt.Errorf("无效的正则表达式：%w", cErr)
		}
		re = compiled
	} else if req.CaseSensitive {
		needle = req.Query
	} else {
		needle = strings.ToLower(req.Query)
	}

	matchLine := func(line string) (int, bool) {
		if re != nil {
			loc := re.FindStringIndex(line)
			if loc == nil {
				return 0, false
			}
			return loc[0], true
		}
		if req.CaseSensitive {
			idx := strings.Index(line, needle)
			return idx, idx >= 0
		}
		idx := strings.Index(strings.ToLower(line), needle)
		return idx, idx >= 0
	}

	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	targetPath := req.Path
	if strings.TrimSpace(targetPath) == "" {
		targetPath = "."
	}
	root, closeRoot, rel, disp, hostBase, isWinRoot, err := b.resolveRoot(targetPath)
	if err != nil {
		return SearchReply{}, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot {
		return SearchReply{}, errors.New("Windows 全盘模式下请指定具体盘符或目录路径进行搜索（如 C:/Users/project）")
	}

	rootBase := root.Name()
	_ = hostBase

	reply := SearchReply{
		Matches: []SearchMatch{},
	}

	nativeStart := filepath.FromSlash(rel)
	startInfo, err := root.Lstat(nativeStart)
	if err != nil {
		return SearchReply{}, formatTargetAccessError("搜索路径", disp, err)
	}
	if startInfo.Mode()&os.ModeSymlink != 0 {
		return SearchReply{}, errors.New("禁止对符号链接目标执行搜索")
	}

	searchSingleFile := func(fileRelSlash, fileDisp string, fi os.FileInfo) error {
		if !fi.Mode().IsRegular() || fi.Size() == 0 || fi.Size() > maxSearchFileSize {
			return nil
		}
		f, oErr := root.Open(filepath.FromSlash(fileRelSlash))
		if oErr != nil {
			return nil
		}
		defer f.Close()

		probeLen := int(min(fi.Size(), 4096))
		probe := make([]byte, probeLen)
		n, rErr := f.ReadAt(probe, 0)
		if (rErr != nil && rErr != io.EOF) || n == 0 {
			return nil
		}
		probe = probe[:n]
		if bytes.IndexByte(probe, 0) >= 0 || !utf8.Valid(trimIncompleteUTF8Tail(probe)) {
			return nil
		}
		if _, sErr := f.Seek(0, io.SeekStart); sErr != nil {
			return nil
		}

		reply.ScannedFiles++
		br := bufio.NewReaderSize(f, 32*1024)
		lineNo := 0
		for {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			line, done, lErr := readTextLineBounded(br, maxSingleLineScanBytes)
			if lErr != nil || done {
				break
			}
			lineNo++
			if hitIdx, ok := matchLine(line); ok {
				reply.Matches = append(reply.Matches, SearchMatch{
					Path: fileDisp,
					Line: lineNo,
					Text: clipSearchSnippet(line, hitIdx),
				})
				if len(reply.Matches) >= maxRes {
					reply.Truncated = true
					return nil
				}
			}
		}
		return nil
	}

	if !startInfo.IsDir() {
		if err := searchSingleFile(rel, disp, startInfo); err != nil {
			return SearchReply{}, err
		}
		return reply, nil
	}

	var walkDir func(curRel, curDisp string, depth int) error
	walkDir = func(curRel, curDisp string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxArchiveDepth {
			return nil
		}
		df, oErr := root.Open(filepath.FromSlash(curRel))
		if oErr != nil {
			return nil
		}
		entries, rErr := df.ReadDir(-1)
		_ = df.Close()
		if rErr != nil {
			return nil
		}

		sort.Slice(entries, func(i, j int) bool {
			return strings.ToLower(entries[i].Name()) < strings.ToLower(entries[j].Name())
		})

		prefix := strings.TrimSuffix(curDisp, "/")
		if prefix == "." {
			prefix = ""
		}

		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := e.Name()
			if depth > 0 && name == ".git" {
				continue
			}
			if e.Type()&fs.ModeSymlink != 0 {
				continue
			}
			childRel := joinRel(curRel, name)
			childHost := filepath.Join(rootBase, filepath.FromSlash(childRel))
			if b.isWorkDirRoot(childHost) || b.isBlockedAssistWorkDir(childHost) {
				continue
			}
			childDisp := name
			if prefix != "" {
				if prefix == "/" {
					childDisp = "/" + name
				} else {
					childDisp = prefix + "/" + name
				}
			}

			fi, sErr := root.Lstat(filepath.FromSlash(childRel))
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if fi.IsDir() {
				if err := walkDir(childRel, childDisp, depth+1); err != nil {
					return err
				}
			} else if fi.Mode().IsRegular() {
				if reply.ScannedFiles >= maxSearchScannedFiles {
					reply.Truncated = true
					return nil
				}
				if err := searchSingleFile(childRel, childDisp, fi); err != nil {
					return err
				}
			}
			if reply.Truncated {
				return nil
			}
		}
		return nil
	}

	if err := walkDir(rel, disp, 0); err != nil {
		return SearchReply{}, err
	}
	return reply, nil
}

func clipSearchSnippet(line string, byteHitIdx int) string {
	if utf8.RuneCountInString(line) <= maxSearchSnippetRunes {
		return line
	}
	if byteHitIdx < 0 || byteHitIdx > len(line) {
		byteHitIdx = 0
	}
	hitRuneIdx := utf8.RuneCountInString(line[:byteHitIdx])
	runes := []rune(line)
	half := maxSearchSnippetRunes / 2
	start := max(0, hitRuneIdx-half)
	end := min(len(runes), start+maxSearchSnippetRunes)
	if end-start < maxSearchSnippetRunes {
		start = max(0, end-maxSearchSnippetRunes)
	}
	out := string(runes[start:end])
	if start > 0 {
		out = "..." + out
	}
	if end < len(runes) {
		out = out + "..."
	}
	return out
}

// PackTarGz 在 *os.Root 沙箱与 treeMu.RLock() 保护下将指定目录（或单文件）打包为流式 tar.gz，跳过一切符号链接、特殊设备文件与运行目录。
func (b *FSBox) PackTarGz(ctx context.Context, rawSrcPath string, w io.Writer) (int, error) {
	return b.packTarGz(ctx, rawSrcPath, w, false)
}

func (b *FSBox) packTarGz(ctx context.Context, rawSrcPath string, w io.Writer, project bool) (int, error) {
	if b == nil {
		return 0, errors.New("文件沙箱未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	b.treeMu.RLock()
	defer b.treeMu.RUnlock()

	src := rawSrcPath
	if strings.TrimSpace(src) == "" {
		src = "."
	}
	root, closeRoot, rel, disp, _, isWinRoot, err := b.resolveRoot(src)
	if err != nil {
		return 0, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot {
		return 0, errors.New("Windows 全盘模式下请指定具体盘符下的目录或文件进行打包")
	}
	rootBase := root.Name()
	skipDir := func(rootRelSlash string) bool {
		p := filepath.Join(rootBase, filepath.FromSlash(rootRelSlash))
		return b.isWorkDirRoot(p) || b.isBlockedAssistWorkDir(p)
	}
	return packRootTarGz(ctx, root, rel, disp, w, project, skipDir)
}

// UnpackTarGz 在独占 treeMu.Lock() 与 *os.Root 内核级隔离下解包 tar.gz 数据流，严防路径穿越、软硬链接逃逸与解压炸弹。
func (b *FSBox) UnpackTarGz(ctx context.Context, rawDestDir string, r io.Reader) (int, error) {
	if b == nil {
		return 0, errors.New("文件沙箱未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if b.fullBackup != nil {
		if err := b.checkRollbackPathsForAction("archive.upload", []string{rawDestDir}); err != nil {
			return 0, err
		}
		return b.unpackTarGz(ctx, rawDestDir, r)
	}
	var files int
	err := b.mutateWithRollback("archive.upload", []string{rawDestDir}, func() error {
		var err error
		files, err = b.unpackTarGz(ctx, rawDestDir, r)
		return err
	})
	return files, err
}

func (b *FSBox) unpackTarGz(ctx context.Context, rawDestDir string, r io.Reader) (files int, retErr error) {
	b.treeMu.Lock()
	defer b.treeMu.Unlock()

	dest := rawDestDir
	if strings.TrimSpace(dest) == "" {
		dest = "."
	}
	root, closeRoot, rel, _, _, isWinRoot, err := b.resolveRoot(dest)
	if err != nil {
		return 0, err
	}
	if closeRoot {
		defer root.Close()
	}
	if isWinRoot {
		return 0, errors.New("Windows 全盘模式下请指定具体盘符下的目录作为解压目标")
	}
	rootBase := root.Name()
	checkTarget := func(destRelSlash string) error {
		hostTarget := filepath.Join(rootBase, filepath.FromSlash(destRelSlash))
		if b.isProtectedRollbackTarget(hostTarget) {
			if !b.fullAccess {
				return errAssistWorkDirProtected
			}
			return errors.New("该操作会影响 B 端的回滚存档")
		}
		return nil
	}
	s := b.fullBackup
	if s == nil {
		return unpackRootTarGz(ctx, root, rel, r, false, b.rollback != nil, checkTarget)
	}
	var pending *archiveIntent
	if s.Mode() == BackupModeDeepTx {
		// Remove any incomplete trailing record from a prior failed append before continuing.
		if err := s.startArchive(); err != nil {
			return 0, err
		}
	}
	defer func() { retErr = errors.Join(retErr, s.finishArchive(files, pending)) }()
	before := func(destRel string, after fullFileSnap) error {
		host := filepath.Join(rootBase, filepath.FromSlash(destRel))
		if s.Mode() == BackupModeDeepTx {
			var err error
			pending, err = s.beforeArchivePublish(b.abortDone(), host, after)
			return err
		}
		return s.BeforeSingleHostTarget(b.abortDone(), host, filepath.ToSlash(host), false)
	}
	after := func(destRel string, snap fullFileSnap) {
		if pending != nil {
			s.afterArchivePublish(*pending)
			pending = nil
		} else {
			host := filepath.Join(rootBase, filepath.FromSlash(destRel))
			s.AfterSingleHostTarget(b.abortDone(), host, filepath.ToSlash(host), snap.SHA, false, false)
		}
	}
	return unpackRootTarGzWithHooks(ctx, root, rel, r, false, b.rollback != nil, checkTarget, before, after)
}

// PackLocalDirTarGz 将本机目录（或单文件）通过 *os.Root 锁定安全打包为流式 tar.gz（供操控端上传目录使用）。
func PackLocalDirTarGz(ctx context.Context, localDir string, w io.Writer) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleaned := CleanUserPath(localDir)
	if cleaned == "" {
		return 0, errors.New("本地源目录路径不能为空")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return 0, err
	}
	st, err := os.Lstat(abs)
	if err != nil {
		return 0, fmt.Errorf("本地源路径不存在：%w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("拒绝直接打包符号链接路径")
	}
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return 0, errors.New("本地源路径必须是目录或普通文件")
		}
		parentDir := filepath.Dir(abs)
		baseName := filepath.Base(abs)
		rRoot, oErr := os.OpenRoot(parentDir)
		if oErr != nil {
			return 0, oErr
		}
		defer rRoot.Close()
		return packRootTarGz(ctx, rRoot, baseName, abs, w, false, nil)
	}

	rRoot, err := os.OpenRoot(abs)
	if err != nil {
		return 0, fmt.Errorf("无法锁定本地源目录：%w", err)
	}
	defer rRoot.Close()
	return packRootTarGz(ctx, rRoot, ".", abs, w, false, nil)
}

// UnpackLocalDirTarGz 使用 *os.Root 锁定本地目标目录安全解包 tar.gz（保留薄包装供操控端与测试复用）。
func UnpackLocalDirTarGz(ctx context.Context, localDestDir string, r io.Reader) (int, error) {
	return unpackLocalDirTarGz(ctx, localDestDir, r, false)
}

func unpackLocalDirTarGz(ctx context.Context, localDestDir string, r io.Reader, project bool) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cleaned := CleanUserPath(localDestDir)
	if cleaned == "" {
		return 0, errors.New("本地解压目标目录不能为空")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return 0, err
	}
	if st, lErr := os.Lstat(abs); lErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return 0, fmt.Errorf("本地解压目标 %s 已存在但不是普通目录", abs)
		}
	} else if errors.Is(lErr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(abs, 0755); mkErr != nil {
			return 0, fmt.Errorf("无法创建本地解压目录：%w", mkErr)
		}
	} else {
		return 0, lErr
	}

	rRoot, err := os.OpenRoot(abs)
	if err != nil {
		return 0, fmt.Errorf("无法锁定本地解压目标目录：%w", err)
	}
	defer rRoot.Close()
	return unpackRootTarGz(ctx, rRoot, ".", r, project, false, nil)
}

func packRootTarGz(ctx context.Context, root *os.Root, baseRel, disp string, w io.Writer, project bool, skipDir func(string) bool) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	nativeBase := filepath.FromSlash(baseRel)
	baseInfo, err := root.Lstat(nativeBase)
	if err != nil {
		return 0, fmt.Errorf("待打包目标不存在：%s", disp)
	}
	if baseInfo.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("禁止打包符号链接目标")
	}
	if project && !baseInfo.IsDir() {
		return 0, errors.New("代码协助需要选择远端文件夹")
	}
	if !baseInfo.IsDir() && !baseInfo.Mode().IsRegular() {
		return 0, errors.New("待打包目标必须是目录或普通文件")
	}

	gzw, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return 0, err
	}
	tw := tar.NewWriter(gzw)
	fileCount := 0

	writeRegFile := func(rootRelSlash, archivePath string, fi os.FileInfo) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		f, oErr := root.Open(filepath.FromSlash(rootRelSlash))
		if oErr != nil {
			return oErr
		}
		defer f.Close()

		curInfo, sErr := f.Stat()
		if sErr != nil {
			return sErr
		}
		if project && !os.SameFile(fi, curInfo) {
			return fmt.Errorf("拉取时远端文件已被替换：%s", archivePath)
		}
		if !curInfo.Mode().IsRegular() {
			return nil
		}
		size := curInfo.Size()
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     archivePath,
			Size:     size,
			Mode:     int64(curInfo.Mode().Perm() & 0777),
			ModTime:  curInfo.ModTime(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if size > 0 {
			copied, cErr := copyWithContext(ctx, tw, io.LimitReader(f, size))
			if cErr != nil {
				return cErr
			}
			if copied < size {
				return fmt.Errorf("打包时源文件被截短，已取消本次归档：%s", sanitizeSingleLine(archivePath))
			}
		}
		if project {
			updated, err := f.Stat()
			if err != nil {
				return err
			}
			if updated.Size() != size || !updated.ModTime().Equal(curInfo.ModTime()) {
				return fmt.Errorf("拉取时远端文件已被修改：%s", archivePath)
			}
		}
		fileCount++
		return nil
	}

	if !baseInfo.IsDir() {
		archName := path.Base(strings.ReplaceAll(baseRel, "\\", "/"))
		if err := writeRegFile(baseRel, archName, baseInfo); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			return fileCount, err
		}
		if err := tw.Close(); err != nil {
			_ = gzw.Close()
			return fileCount, err
		}
		if err := gzw.Close(); err != nil {
			return fileCount, err
		}
		return fileCount, nil
	}

	entriesSeen := 0
	var walkPack func(curRootRel, curArchPrefix string, depth int) error
	walkPack = func(curRootRel, curArchPrefix string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxArchiveDepth {
			return errors.New("目录嵌套层级超出归档安全上限")
		}
		df, oErr := root.Open(filepath.FromSlash(curRootRel))
		if oErr != nil {
			return oErr
		}
		entries, rErr := df.ReadDir(-1)
		_ = df.Close()
		if rErr != nil {
			return rErr
		}

		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})

		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if e.Type()&fs.ModeSymlink != 0 || (project && (strings.EqualFold(e.Name(), ".git") || (e.IsDir() && isProjectIgnoredDirName(e.Name())))) {
				continue
			}
			name := e.Name()
			childRootRel := joinRel(curRootRel, name)
			if skipDir != nil && skipDir(childRootRel) {
				continue
			}
			entriesSeen++
			if entriesSeen > maxArchiveEntries {
				return fmt.Errorf("归档条目数超出 %d 上限", maxArchiveEntries)
			}
			childArch := name
			if curArchPrefix != "" {
				childArch = curArchPrefix + "/" + name
			}

			fi, sErr := root.Lstat(filepath.FromSlash(childRootRel))
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if fi.IsDir() {
				hdr := &tar.Header{
					Typeflag: tar.TypeDir,
					Name:     childArch + "/",
					Mode:     0755,
					ModTime:  fi.ModTime(),
				}
				if err := tw.WriteHeader(hdr); err != nil {
					return err
				}
				if err := walkPack(childRootRel, childArch, depth+1); err != nil {
					return err
				}
			} else if fi.Mode().IsRegular() {
				if err := writeRegFile(childRootRel, childArch, fi); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walkPack(baseRel, "", 0); err != nil {
		_ = tw.Close()
		_ = gzw.Close()
		return fileCount, err
	}
	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		return fileCount, err
	}
	if err := gzw.Close(); err != nil {
		return fileCount, err
	}
	return fileCount, nil
}

func unpackRootTarGz(ctx context.Context, root *os.Root, baseRel string, r io.Reader, project, strictRollback bool, checkTarget func(string) error) (int, error) {
	return unpackRootTarGzWithHooks(ctx, root, baseRel, r, project, strictRollback, checkTarget, nil, nil)
}

func unpackRootTarGzWithHooks(ctx context.Context, root *os.Root, baseRel string, r io.Reader, project, strictRollback bool, checkTarget func(string) error, beforeEntry func(string, fullFileSnap) error, afterEntry func(string, fullFileSnap)) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	makeDirs := func(rel string) error {
		if beforeEntry == nil {
			return mkdirAllInRoot(root, rel)
		}
		if _, err := root.Lstat(filepath.FromSlash(rel)); !errors.Is(err, fs.ErrNotExist) {
			return mkdirAllInRoot(root, rel)
		}
		snap := fullFileSnap{Existed: true, IsDir: true}
		if err := beforeEntry(rel, snap); err != nil {
			return err
		}
		if err := mkdirAllInRoot(root, rel); err != nil {
			return err
		}
		afterEntry(rel, snap)
		return nil
	}
	if baseRel != "." && baseRel != "" {
		nativeBase := filepath.FromSlash(baseRel)
		if st, err := root.Lstat(nativeBase); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return 0, errors.New("解压目标路径已存在但不是普通目录")
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if err := makeDirs(baseRel); err != nil {
				return 0, fmt.Errorf("无法创建解压目标目录：%w", err)
			}
		} else {
			return 0, err
		}
	}

	gzr, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("无效的 gzip 归档流：%w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	var totalWritten int64
	entryCount := 0
	fileCount := 0

	for {
		if err := ctx.Err(); err != nil {
			return fileCount, err
		}
		hdr, hErr := tr.Next()
		if hErr == io.EOF {
			break
		}
		if hErr != nil {
			return fileCount, fmt.Errorf("读取 tar 归档头失败：%w", hErr)
		}

		// 忽略标准 PAX 扩展元数据头
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		entryCount++
		if entryCount > maxArchiveEntries {
			return fileCount, fmt.Errorf("归档条目数超出 %d 安全上限，拒绝解包", maxArchiveEntries)
		}

		cleanEntry, isRootSelf, vErr := sanitizeTarEntryPath(hdr.Name)
		if vErr != nil {
			return fileCount, vErr
		}
		if project {
			if cleanEntry != strings.TrimSuffix(hdr.Name, "/") {
				return fileCount, fmt.Errorf("项目路径无法原样保存：%s", sanitizeSingleLine(hdr.Name))
			}
			if err := validateProjectPath(cleanEntry); err != nil {
				return fileCount, err
			}
		} else if !isRootSelf && runtime.GOOS == "windows" {
			if err := validateProjectPath(cleanEntry); err != nil {
				return fileCount, err
			}
		}
		if !isRootSelf {
			destRelSlash := joinRel(baseRel, cleanEntry)
			if checkTarget != nil {
				if err := checkTarget(destRelSlash); err != nil {
					return fileCount, err
				}
			}
			if strictRollback {
				if _, err := rollbackLocalPath(cleanEntry); err != nil {
					return fileCount, err
				}
				if err := checkProjectParents(root, filepath.FromSlash(destRelSlash), false); err != nil && !errors.Is(err, os.ErrNotExist) {
					return fileCount, fmt.Errorf("归档条目的父目录无法安全写入：%w", err)
				}
			}
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if isRootSelf {
				continue
			}
			destDirSlash := joinRel(baseRel, cleanEntry)
			nativeDir := filepath.FromSlash(destDirSlash)
			if st, lErr := root.Lstat(nativeDir); lErr == nil {
				if project || st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
					return fileCount, fmt.Errorf("归档目录条目与现有非目录文件冲突：%s", cleanEntry)
				}
				continue
			}
			if err := makeDirs(destDirSlash); err != nil {
				return fileCount, fmt.Errorf("创建归档子目录 %s 失败：%w", cleanEntry, err)
			}

		case tar.TypeReg, tar.TypeRegA:
			if isRootSelf {
				return fileCount, errors.New("归档包含指向根目录本身的非法文件条目")
			}
			if hdr.Size < 0 || hdr.Size > maxArchiveSingleFile {
				return fileCount, fmt.Errorf("归档文件 %s 大小超出 %d GiB 单文件上限", cleanEntry, maxArchiveSingleFile>>30)
			}
			if totalWritten+hdr.Size > maxArchiveTotalBytes {
				return fileCount, fmt.Errorf("归档累计解压体积超出 %d GiB 安全上限，已中止防解压炸弹", maxArchiveTotalBytes>>30)
			}

			destFileSlash := joinRel(baseRel, cleanEntry)
			parentSlash := path.Dir(destFileSlash)
			if err := makeDirs(parentSlash); err != nil {
				return fileCount, fmt.Errorf("创建父目录失败：%w", err)
			}

			nativeFinal := filepath.FromSlash(destFileSlash)
			if existing, lErr := root.Lstat(nativeFinal); lErr == nil {
				if project || !existing.Mode().IsRegular() {
					return fileCount, fmt.Errorf("拒绝覆盖符号链接、目录或特殊文件：%s", cleanEntry)
				}
			} else if !errors.Is(lErr, os.ErrNotExist) {
				return fileCount, lErr
			}

			// 剥离 setuid/setgid/sticky 特权位，并确保属主至少具备读写权限防只读锁死
			perm := (os.FileMode(hdr.Mode) & 0755) | 0600
			seq := tempWriteSeq.Add(1)
			tmpSlash := fmt.Sprintf(".assist-untar-%d-%d", os.Getpid(), seq)
			if parentSlash != "." {
				tmpSlash = parentSlash + "/" + tmpSlash
			}
			nativeTmp := filepath.FromSlash(tmpSlash)

			tf, oErr := root.OpenFile(nativeTmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
			if oErr != nil {
				return fileCount, fmt.Errorf("创建解压临时文件失败：%w", oErr)
			}
			var dst io.Writer = tf
			snap := fullFileSnap{Existed: true, Mode: perm, Size: hdr.Size}
			var digest hash.Hash
			if beforeEntry != nil {
				digest = sha256.New()
				dst = io.MultiWriter(tf, digest)
			}
			n, cErr := copyWithContext(ctx, dst, io.LimitReader(tr, hdr.Size+1))
			if cErr == nil && digest != nil {
				snap.SHA = hex.EncodeToString(digest.Sum(nil))
				if info, err := tf.Stat(); err == nil {
					snap.Modified, snap.Mode = info.ModTime().UTC(), info.Mode()
				}
			}
			closeErr := tf.Close()
			if cErr != nil || closeErr != nil || n != hdr.Size {
				_ = root.Remove(nativeTmp)
				if cErr != nil {
					return fileCount, cErr
				}
				if closeErr != nil {
					return fileCount, closeErr
				}
				return fileCount, fmt.Errorf("归档文件 %s 数据长度与头部声明不符", cleanEntry)
			}

			if beforeEntry != nil {
				if err := beforeEntry(destFileSlash, snap); err != nil {
					_ = root.Remove(nativeTmp)
					return fileCount, err
				}
			}
			if rErr := root.Rename(nativeTmp, nativeFinal); rErr != nil {
				_ = root.Remove(nativeTmp)
				return fileCount, fmt.Errorf("落盘归档文件 %s 失败：%w", cleanEntry, rErr)
			}
			if afterEntry != nil {
				afterEntry(destFileSlash, snap)
			}
			totalWritten += n
			fileCount++

		case tar.TypeSymlink, tar.TypeLink:
			return fileCount, fmt.Errorf("安全策略拒绝解包符号链接或硬链接条目：%s", sanitizeSingleLine(hdr.Name))

		default:
			return fileCount, fmt.Errorf("安全策略拒绝解包特殊文件类型 (%d)：%s", hdr.Typeflag, sanitizeSingleLine(hdr.Name))
		}
	}
	return fileCount, nil
}

func sanitizeTarEntryPath(rawName string) (clean string, isRootSelf bool, err error) {
	if strings.ContainsRune(rawName, 0) {
		return "", false, errors.New("归档路径包含空字节")
	}
	norm := strings.ReplaceAll(strings.TrimSpace(rawName), "\\", "/")
	if norm == "" || norm == "." || norm == "./" {
		return ".", true, nil
	}
	if strings.HasPrefix(norm, "/") {
		return "", false, fmt.Errorf("拒绝解包包含绝对路径的归档条目：%s", sanitizeSingleLine(rawName))
	}
	if len(norm) >= 2 && norm[1] == ':' {
		return "", false, fmt.Errorf("拒绝解包包含盘符的归档条目：%s", sanitizeSingleLine(rawName))
	}
	norm = strings.TrimSuffix(norm, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", false, fmt.Errorf("拒绝解包包含上级目录穿越(..)的归档条目：%s", sanitizeSingleLine(rawName))
		}
	}
	cleaned := path.Clean(norm)
	if cleaned == "." {
		return ".", true, nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || !fs.ValidPath(cleaned) {
		return "", false, fmt.Errorf("非法的归档相对路径：%s", sanitizeSingleLine(rawName))
	}
	if strings.Count(cleaned, "/")+1 > maxArchiveDepth {
		return "", false, fmt.Errorf("归档路径层级超过 %d 层上限", maxArchiveDepth)
	}
	return cleaned, false, nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var written int64
	for {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			if nw < 0 || nr < nw {
				nw = 0
				if ew == nil {
					ew = errors.New("invalid write result")
				}
			}
			written += int64(nw)
			if ew != nil {
				return written, ew
			}
			if nr != nw {
				return written, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				break
			}
			return written, er
		}
	}
	return written, nil
}
