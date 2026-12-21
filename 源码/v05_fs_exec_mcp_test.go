package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func buildMaliciousTarGz(hdr *tar.Header, payload []byte) []byte {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	hdrCopy := *hdr
	if hdrCopy.Typeflag == tar.TypeReg {
		hdrCopy.Size = int64(len(payload))
	}
	_ = tw.WriteHeader(&hdrCopy)
	if len(payload) > 0 {
		_, _ = tw.Write(payload)
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

// ⑨ FSBox 两级锁（含 Windows 大小写折叠键）、>4MiB 流式 EditEx、ReadLines、Search、tar.gz 防逃逸及 audit.go 五分卷轮转
func TestFSBoxLocksStreamEditSearchTarSecurityAndAuditRotation(t *testing.T) {
	dir := t.TempDir()
	box, err := OpenFSBox(false, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()

	// 1. 验证 normLockKey 在 Windows 下的大小写与斜杠归一化，以及引用计数归零自动释放
	k1, err := box.normLockKey("SubDir/MyFile.TXT")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := box.normLockKey(`subdir\myfile.txt`)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && k1 != k2 {
		t.Fatalf("Windows lock keys must fold case identically: %q vs %q", k1, k2)
	}

	u1, err := box.acquireFileLock("SubDir/MyFile.TXT")
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(chan struct{})
	acquired2 := make(chan struct{})
	go func() {
		close(blocked)
		target := "SubDir/MyFile.TXT"
		if runtime.GOOS == "windows" {
			target = `subdir\myfile.txt`
		}
		u2, lErr := box.acquireFileLock(target)
		if lErr == nil {
			close(acquired2)
			u2()
		}
	}()
	<-blocked
	time.Sleep(25 * time.Millisecond)
	select {
	case <-acquired2:
		t.Fatal("second acquireFileLock on same normalized path did not block!")
	default:
	}
	u1()
	select {
	case <-acquired2:
	case <-time.After(time.Second):
		t.Fatal("second acquireFileLock did not unblock after release")
	}
	box.pathMu.Lock()
	remLocks := len(box.pathLocks)
	box.pathMu.Unlock()
	if remLocks != 0 {
		t.Fatalf("expected pathLocks map to clean up zero-ref entries, remaining=%d", remLocks)
	}

	// 并发测试：单文件 Edit 与父目录 Move/Delete 互斥不崩溃不产生脏文件
	_ = os.MkdirAll(filepath.Join(dir, "race_dir"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "race_dir", "item.txt"), []byte("alpha=1\nbeta=2\n"), 0644)
	var cwg sync.WaitGroup
	cwg.Add(2)
	go func() {
		defer cwg.Done()
		for range 10 {
			_, _ = box.EditEx(EditRequest{Path: "race_dir/item.txt", Target: "alpha=1", Replacement: "alpha=1", ReplaceAll: true})
		}
	}()
	go func() {
		defer cwg.Done()
		_ = box.Move("race_dir", "race_dir_moved")
		_ = box.Delete("race_dir_moved", true)
	}()
	cwg.Wait()

	// 2. > 4 MiB（4.4 MiB，目标串刻意跨越 64KiB 读取块边界）流式 EditEx 乐观锁与唯一性测试
	chunkBoundaryPad := strings.Repeat("a", 65530) // 65530 bytes -> 紧接着放 14B target 刚好跨过 65536 边界！
	tailPad := strings.Repeat("b", 4400*1024)
	bigContent := chunkBoundaryPad + "<<BOUNDARY_1>>" + tailPad + "<<DUP>>" + "middle" + "<<DUP>>"
	bigHostPath := filepath.Join(dir, "huge_stream.txt")
	if err := os.WriteFile(bigHostPath, []byte(bigContent), 0644); err != nil {
		t.Fatal(err)
	}
	origSum := sha256.Sum256([]byte(bigContent))
	origHex := hex.EncodeToString(origSum[:])

	// 2a) 错误的 ExpectedSHA256 必须拒绝修改
	if _, err := box.EditEx(EditRequest{
		Path:           "huge_stream.txt",
		Target:         "<<BOUNDARY_1>>",
		Replacement:    "<<REPLACED>>",
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil {
		t.Fatal("expected optimistic lock mismatch error on wrong ExpectedSHA256")
	}

	// 2b) ExpectUnique=true 遇到 2 处匹配必须拒绝并返回准确 TotalMatches=2
	uRep, err := box.EditEx(EditRequest{
		Path:           "huge_stream.txt",
		Target:         "<<DUP>>",
		Replacement:    "<<ONE>>",
		ExpectUnique:   true,
		ExpectedSHA256: origHex,
	})
	if err == nil || uRep.TotalMatches != 2 {
		t.Fatalf("expected ExpectUnique rejection with TotalMatches=2, got rep=%+v err=%v", uRep, err)
	}

	// 2c) 正确的 ExpectedSHA256 + 跨 64KiB 块边界唯一匹配流式替换
	okRep, err := box.EditEx(EditRequest{
		Path:           "huge_stream.txt",
		Target:         "<<BOUNDARY_1>>",
		Replacement:    "<<STREAM_EDIT_OK>>",
		ExpectUnique:   true,
		ExpectedSHA256: origHex,
	})
	if err != nil || okRep.Replaced != 1 || okRep.TotalMatches != 1 {
		t.Fatalf("stream EditEx across chunk boundary failed: rep=%+v err=%v", okRep, err)
	}
	afterDisk, err := os.ReadFile(bigHostPath)
	if err != nil {
		t.Fatal(err)
	}
	afterSum := sha256.Sum256(afterDisk)
	if hex.EncodeToString(afterSum[:]) != okRep.SHA256 || !bytes.Contains(afterDisk, []byte("<<STREAM_EDIT_OK>>")) {
		t.Fatal("stream EditEx disk content or returned SHA256 mismatch")
	}
	_ = os.Remove(bigHostPath)

	// 3. ReadLines 与 Search 验证
	sampleLines := "第一行 hello\n第二行 PANIC_CODE_42\n第三行 结尾\n"
	if _, err := box.Write("src/app.log", []byte(sampleLines), 0, true); err != nil {
		t.Fatal(err)
	}
	rlRep, err := box.ReadLines(ReadLinesRequest{Path: "src/app.log", StartLine: 2, EndLine: 3})
	if err != nil || rlRep.TotalLines != 3 || !strings.Contains(rlRep.Content, "PANIC_CODE_42") || len(rlRep.SHA256) != 64 {
		t.Fatalf("ReadLines unexpected: rep=%+v err=%v", rlRep, err)
	}
	sRep, err := box.Search(context.Background(), SearchRequest{Path: "src", Query: `panic_code_\d+`, IsRegex: true, CaseSensitive: false})
	if err != nil || len(sRep.Matches) != 1 || sRep.Matches[0].Line != 2 {
		t.Fatalf("Search unexpected: rep=%+v err=%v", sRep, err)
	}

	// 4. tar.gz 正常打包解包 + 软硬链接/路径穿越/设备节点 100% 拦截验证
	var validTar bytes.Buffer
	packedCnt, err := box.PackTarGz(context.Background(), "src", &validTar)
	if err != nil || packedCnt != 1 {
		t.Fatalf("PackTarGz failed: cnt=%d err=%v", packedCnt, err)
	}
	unpackedCnt, err := box.UnpackTarGz(context.Background(), "restored", bytes.NewReader(validTar.Bytes()))
	if err != nil || unpackedCnt != 1 {
		t.Fatalf("UnpackTarGz failed: cnt=%d err=%v", unpackedCnt, err)
	}

	evilCases := []struct {
		name string
		hdr  *tar.Header
	}{
		{"dotdot_traversal", &tar.Header{Name: "../../escaped.txt", Typeflag: tar.TypeReg, Mode: 0644}},
		{"abs_path", &tar.Header{Name: "/etc/passwd", Typeflag: tar.TypeReg, Mode: 0644}},
		{"win_drive", &tar.Header{Name: "C:/Windows/win.ini", Typeflag: tar.TypeReg, Mode: 0644}},
		{"symlink_entry", &tar.Header{Name: "sub/link", Linkname: "../../outside", Typeflag: tar.TypeSymlink, Mode: 0777}},
		{"hardlink_entry", &tar.Header{Name: "sub/hlink", Linkname: "../app.log", Typeflag: tar.TypeLink, Mode: 0644}},
		{"char_device", &tar.Header{Name: "sub/devzero", Typeflag: tar.TypeChar, Mode: 0600}},
	}
	for _, tc := range evilCases {
		rawEvil := buildMaliciousTarGz(tc.hdr, []byte("evil"))
		if _, err := box.UnpackTarGz(context.Background(), "evil_out", bytes.NewReader(rawEvil)); err == nil {
			t.Fatalf("UnpackTarGz failed to block malicious archive case %s!", tc.name)
		}
		if _, err := UnpackLocalDirTarGz(context.Background(), filepath.Join(dir, "local_evil_out"), bytes.NewReader(rawEvil)); err == nil {
			t.Fatalf("UnpackLocalDirTarGz failed to block malicious archive case %s!", tc.name)
		}
	}

	// 5. AuditLogger 10MiB 机制（测试缩容至 1500B）五分卷轮转与引号密钥脱敏
	auditDir := filepath.Join(dir, "audit_rot")
	al, err := OpenAuditLogger(auditDir, "RotTest", nil)
	if err != nil {
		t.Fatal(err)
	}
	al.mu.Lock()
	al.maxBytes = 1500
	al.mu.Unlock()

	for i := range 45 {
		al.Record("A", "exec", "cmd", fmt.Sprintf(`run %02d --api_key='TopSecretKey999' {"token":"JsonSecret888"} %s`, i, strings.Repeat("x", 180)), true, nil)
	}
	baseLog := al.Path()
	al.Close()

	for i := 1; i <= 5; i++ {
		bak := fmt.Sprintf("%s.%d", baseLog, i)
		st, sErr := os.Stat(bak)
		if sErr != nil || st.Size() == 0 {
			t.Fatalf("expected rotated backup %s to exist, err=%v", bak, sErr)
		}
		rawBak, _ := os.ReadFile(bak)
		if bytes.Contains(rawBak, []byte("TopSecretKey999")) || bytes.Contains(rawBak, []byte("JsonSecret888")) {
			t.Fatalf("rotated audit log leaked unredacted secrets!")
		}
	}
	if _, err := os.Stat(baseLog + ".6"); err == nil {
		t.Fatal("audit rotation exceeded maxAuditBackups=5 (.6 should not exist)")
	}
}

// ⑩ exec.go 锁外 onChunk、头 20% + 尾 80% 环形截断缓冲、CompressExecOutput 降噪及实时 SysInfo 体征非空校验
func TestExecRingBufferUnlockedCallbackOutputCleanAndSysMetrics(t *testing.T) {
	// 1. 验证 cappedBuffer 头 20% + 尾 80% 环形保留、UTF-8 边界保护以及 onChunk 在锁外调用（回调内调 String() 不死锁）
	var cb cappedBuffer
	cb.limit = 1000
	var callbackSnapshots int
	cb.onChunk = func(b []byte) {
		// 若 Write 持有 cb.mu 调用 onChunk，此处 cb.String() 获取 cb.mu 将立即死锁！
		_ = cb.String()
		callbackSnapshots++
	}

	headMarker := "HEAD_START_中文头部固定保留_"
	tailMarker := "_TAIL_END_堆栈末尾关键报错信息！"
	_, _ = cb.Write([]byte(headMarker))
	for i := range 25 {
		_, _ = cb.Write([]byte(fmt.Sprintf("middle-rolling-chunk-%02d-中文多字节流测试-%s\n", i, strings.Repeat("中", 30))))
	}
	_, _ = cb.Write([]byte(tailMarker))

	out := cb.String()
	if !cb.IsTruncated() || callbackSnapshots == 0 {
		t.Fatalf("expected truncated buffer and non-zero callbacks, truncated=%v cb=%d", cb.IsTruncated(), callbackSnapshots)
	}
	if !utf8.ValidString(out) {
		t.Fatal("cappedBuffer produced invalid UTF-8 string on multi-byte boundary!")
	}
	if !strings.HasPrefix(out, headMarker) || !strings.HasSuffix(out, tailMarker) || !strings.Contains(out, "已省略中间") {
		t.Fatalf("20%% head + 80%% tail ring retention broken: out=%q", out)
	}

	// 2. 验证 CompressExecOutput：剥离 ANSI、\r 进度覆写、重复行折叠及 raw=true 原样保留
	noisy := "\x1b[31mStep 1\x1b[0m\r\nProgress 10%\rProgress 60%\rProgress 100%\r\nretry...\nretry...\nretry...\nretry...\nretry...\nDone\n"
	cleaned := CompressExecOutput(noisy, false)
	if strings.Contains(cleaned, "\x1b") || strings.Contains(cleaned, "Progress 10%") || !strings.Contains(cleaned, "Progress 100%") {
		t.Fatalf("ANSI strip or CR progress collapse failed: %q", cleaned)
	}
	if !strings.Contains(cleaned, "retry...\n<上一行重复 4 次>") {
		t.Fatalf("duplicate line folding (>3) failed: %q", cleaned)
	}
	rawKept := CompressExecOutput("a\rb\r\n", true)
	if rawKept != "a\rb\n" {
		t.Fatalf("raw=true should preserve bare CR and ANSI: got %q", rawKept)
	}

	// 3. 验证实时 SysInfoReply 体征（内存、磁盘、惰性 CPU% 首次采样 + 缓存复用 + 窗口差分）
	dir := t.TempDir()
	box, err := OpenFSBox(false, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()

	info1 := CollectSysInfo(box)
	if info1.MemTotalBytes == 0 || info1.DiskTotalBytes == 0 {
		t.Fatalf("expected non-zero memory and disk metrics on %s: %+v", runtime.GOOS, info1)
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		if info1.CPUUsagePct == nil || *info1.CPUUsagePct < 0 || *info1.CPUUsagePct > 100 || info1.CPUWindowMs <= 0 {
			t.Fatalf("expected valid CPUUsagePct and CPUWindowMs, got pct=%v win=%d", info1.CPUUsagePct, info1.CPUWindowMs)
		}
		// 直接对 sampleCPUUsage() 验证 <200ms 近期缓存命中（不睡 80ms）与 >200ms 惰性窗口差分（同样不睡 80ms）
		t0 := time.Now()
		pctCached, winCached := sampleCPUUsage()
		if d := time.Since(t0); d > 25*time.Millisecond || pctCached == nil || winCached <= 0 {
			t.Fatalf("expected cached instant CPU sample (<25ms), took %v pct=%v win=%d", d, pctCached, winCached)
		}
		time.Sleep(220 * time.Millisecond)
		t1 := time.Now()
		pctDelta, winDelta := sampleCPUUsage()
		if d := time.Since(t1); d > 25*time.Millisecond || pctDelta == nil || winDelta < 180 {
			t.Fatalf("expected lazy delta CPU sample (<25ms, win>=180ms), took %v pct=%v win=%d", d, pctDelta, winDelta)
		}
	}
	// 同时验证 CollectSysInfo 命中 CollectLocalEndpoints 2s TTL 缓存后快速返回且切片克隆隔离
	tSys := time.Now()
	info2 := CollectSysInfo(box)
	if d := time.Since(tSys); d > 250*time.Millisecond || info2.MemTotalBytes == 0 || info2.DiskTotalBytes == 0 {
		t.Fatalf("CollectSysInfo cached call unexpected: took %v info=%+v", d, info2)
	}
}

// ⑪ 原生 /mcp JSON-RPC 2.0 服务全流程（拦截 Origin 403、双鉴权方式、initialize/initialized/ping/tools/list 与 tools/call）
func TestNativeMCPServerEndToEnd15ToolsAndSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	workRoot := t.TempDir()
	localSide := t.TempDir()

	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		// 使用全盘模式以便同时闭环测试 exec_command 工具（所有文件路径严格指向 workRoot 临时子目录）
		box, err := OpenFSBox(true, "")
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()

	cSess, sSess := makeConnectedSessionPair(t)
	ackRouter := NewChunkAckRouter()
	ctrl.BindSession(sSess, nil)
	cSess.SetPullDataHandler(dispatchPullDataFrame)
	cSess.Start(nil, nil, ackRouter.Dispatch)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{
		Mode:         "assist",
		ClientID:     "mcp-cid",
		AttemptSeq:   1,
		Capabilities: LocalCapabilities(),
	}, &grant, 3*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant failed: %v", err)
	}
	cSess.SetPeerCapabilities(grant.Capabilities)

	ref := NewSessionRef(cSess, ackRouter, nil)
	ai, err := StartAIServerWithRef(ctx, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ai.Close()

	baseMCP := "http://" + ai.Addr + "/mcp"
	tokenMCP := ai.MCPURL()

	// 1. 安全防线：Origin 头必须返回 403 Forbidden；无 Token 请求 /mcp 必须返回 401 Unauthorized
	reqOrigin, _ := http.NewRequest(http.MethodPost, tokenMCP, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqOrigin.Header.Set("Origin", "https://malicious.site")
	respOrigin, err := http.DefaultClient.Do(reqOrigin)
	if err != nil || respOrigin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin on /mcp, got %v", respOrigin)
	}
	_ = respOrigin.Body.Close()

	reqNoAuth, _ := http.NewRequest(http.MethodPost, baseMCP, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	respNoAuth, err := http.DefaultClient.Do(reqNoAuth)
	if err != nil || respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on /mcp, got %v", respNoAuth)
	}
	_ = respNoAuth.Body.Close()

	postMCP := func(urlStr string, useBearer bool, body any) (*http.Response, []byte) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		if useBearer {
			req.Header.Set("Authorization", "Bearer "+ai.Token)
		}
		resp, dErr := http.DefaultClient.Do(req)
		if dErr != nil {
			t.Fatalf("MCP HTTP call failed: %v", dErr)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, b
	}

	// 2. initialize（走 Bearer 方式）+ notifications/initialized（返 202）+ ping + tools/list（走 /mcp/<token> 方式）
	respInit, rawInit := postMCP(baseMCP, true, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26"},
	})
	if respInit.StatusCode != http.StatusOK || !bytes.Contains(rawInit, []byte(`"protocolVersion":"2025-03-26"`)) {
		t.Fatalf("initialize failed: status=%d body=%s", respInit.StatusCode, string(rawInit))
	}

	respNotif, rawNotif := postMCP(tokenMCP, false, map[string]any{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	})
	if respNotif.StatusCode != http.StatusAccepted || len(bytes.TrimSpace(rawNotif)) != 0 {
		t.Fatalf("expected 202 Accepted empty body for notification, got status=%d body=%q", respNotif.StatusCode, string(rawNotif))
	}

	respPing, _ := postMCP(tokenMCP, false, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"})
	if respPing.StatusCode != http.StatusOK {
		t.Fatalf("ping failed: %d", respPing.StatusCode)
	}

	respList, rawList := postMCP(tokenMCP, false, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
	if respList.StatusCode != http.StatusOK {
		t.Fatalf("tools/list failed: %d", respList.StatusCode)
	}
	var listEnv struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawList, &listEnv); err != nil || len(listEnv.Result.Tools) != 18 {
		t.Fatalf("expected 18 MCP tools (including bootstrap and backup_tx), got %d (err=%v)", len(listEnv.Result.Tools), err)
	}

	callTool := func(name string, args map[string]any) string {
		t.Helper()
		resp, raw := postMCP(tokenMCP, false, map[string]any{
			"jsonrpc": "2.0",
			"id":      99,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      name,
				"arguments": args,
			},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tool %s HTTP status=%d body=%s", name, resp.StatusCode, string(raw))
		}
		var env struct {
			Result mcpCallToolResult `json:"result"`
			Error  *jsonRPCError     `json:"error"`
		}
		if err := json.Unmarshal(raw, &env); err != nil || env.Error != nil || env.Result.IsError || len(env.Result.Content) == 0 {
			t.Fatalf("tool %s failed: raw=%s", name, string(raw))
		}
		return env.Result.Content[0].Text
	}

	rPath := func(rel string) string {
		return filepath.ToSlash(filepath.Join(workRoot, rel))
	}

	// 3. 逐一闭环实调全部 15 个 MCP 工具！
	_ = callTool("sysinfo", map[string]any{})
	_ = callTool("mkdir", map[string]any{"path": rPath("proj/sub")})
	_ = callTool("write_file", map[string]any{"path": rPath("proj/sub/conf.txt"), "text": "ver=1\nmode=dev\n"})

	rlTxt := callTool("read_lines", map[string]any{"path": rPath("proj/sub/conf.txt"), "start_line": 1, "end_line": 10})
	var rlOut ReadLinesReply
	_ = json.Unmarshal([]byte(rlTxt), &rlOut)
	if len(rlOut.SHA256) != 64 {
		t.Fatalf("read_lines missing sha256: %s", rlTxt)
	}

	_ = callTool("edit_file", map[string]any{
		"path":            rPath("proj/sub/conf.txt"),
		"target":          "mode=dev",
		"replacement":     "mode=prod",
		"expect_unique":   true,
		"expected_sha256": rlOut.SHA256,
	})
	rfTxt := callTool("read_file", map[string]any{"path": rPath("proj/sub/conf.txt")})
	if !strings.Contains(rfTxt, "mode=prod") {
		t.Fatalf("read_file after edit mismatch: %s", rfTxt)
	}

	srchTxt := callTool("search_files", map[string]any{"path": rPath("proj"), "query": "mode=prod"})
	if !strings.Contains(srchTxt, "conf.txt") {
		t.Fatalf("search_files missed conf.txt: %s", srchTxt)
	}

	_ = callTool("list_files", map[string]any{"path": rPath("proj/sub")})
	_ = callTool("move_path", map[string]any{"src": rPath("proj/sub/conf.txt"), "dst": rPath("proj/sub/prod.txt")})

	execOut := callTool("exec_command", map[string]any{"command": "echo mcp_exec_verified", "work_dir": rPath("proj")})
	if !strings.Contains(execOut, "mcp_exec_verified") {
		t.Fatalf("exec_command unexpected output: %s", execOut)
	}

	localUpFile := filepath.Join(localSide, "up.bin")
	_ = os.WriteFile(localUpFile, []byte("upload-via-mcp-payload"), 0644)
	_ = callTool("upload_file", map[string]any{"local_path": localUpFile, "remote_path": rPath("proj/up.bin")})

	localDownFile := filepath.Join(localSide, "down.bin")
	_ = callTool("download_file", map[string]any{"remote_path": rPath("proj/up.bin"), "local_path": localDownFile})
	if got, _ := os.ReadFile(localDownFile); string(got) != "upload-via-mcp-payload" {
		t.Fatalf("download_file content mismatch: %q", string(got))
	}

	localSrcDir := filepath.Join(localSide, "dir_to_push")
	_ = os.MkdirAll(filepath.Join(localSrcDir, "nested"), 0755)
	_ = os.WriteFile(filepath.Join(localSrcDir, "nested", "hello.md"), []byte("# MCP Dir Sync"), 0644)
	_ = callTool("upload_dir", map[string]any{"local_dir": localSrcDir, "remote_dir": rPath("proj/synced_dir")})

	localPulledDir := filepath.Join(localSide, "dir_pulled")
	_ = callTool("download_dir", map[string]any{"remote_dir": rPath("proj/synced_dir"), "local_dir": localPulledDir})
	if got, _ := os.ReadFile(filepath.Join(localPulledDir, "nested", "hello.md")); string(got) != "# MCP Dir Sync" {
		t.Fatalf("download_dir content mismatch: %q", string(got))
	}

	_ = callTool("delete_path", map[string]any{"path": rPath("proj"), "recursive": true})
}

// ⑫ 逐字节劈裂中文流式 UTF-8 保护、Windows 本地 GBK 自动转码、非超时后台孤儿进程树回收及 write 引号保留测试
func TestExecUTF8SplitStreamGBKDecodeAndOrphanCleanup(t *testing.T) {
	// 1. 逐单字节喂入多字节中文 UTF-8 流，验证每次 onChunk 回调均 100% 为合法 UTF-8（零 \ufffd 乱码）且拼接无损
	const wantStream = "终端远程协助v0.5.0流式UTF-8边界零乱码验证！\n第二行正常结束。"
	rawUTF8 := []byte(wantStream)
	var streamRebuilt strings.Builder
	var sb cappedBuffer
	sb.limit = 4096
	sb.onChunk = func(chunk []byte) {
		if !utf8.Valid(chunk) {
			t.Errorf("streamed chunk contains broken UTF-8 bytes: %x", chunk)
		}
		streamRebuilt.Write(chunk)
	}
	for i := range rawUTF8 {
		_, _ = sb.Write(rawUTF8[i : i+1])
	}
	sb.FlushStream()
	if streamRebuilt.String() != wantStream {
		t.Fatalf("stream rebuilt=%q, want %q", streamRebuilt.String(), wantStream)
	}

	// 2. 验证 write 命令参数切割不剥离正文引号，以及预编译平台目录识别
	pArg, bodyArg := splitPathAndRawContent(`"sub dir/conf.json" "{\"enabled\":true}"`)
	if pArg != "sub dir/conf.json" || bodyArg != `"{\"enabled\":true}"` {
		t.Fatalf("splitPathAndRawContent stripped content quotes: path=%q body=%q", pArg, bodyArg)
	}
	if !isReleasePlatformDir("windows-amd64") || !isReleasePlatformDir("linux-arm64") || isReleasePlatformDir("custom") {
		t.Fatal("isReleasePlatformDir classification unexpected")
	}

	// 3. Windows GBK 原生字节解码验证 + 父进程正常退出后的后台孤儿孙进程树 Job Object / PGID 瞬时清零测试
	if runtime.GOOS == "windows" {
		// CP936 GBK "中文" = 0xD6 0xD0 0xCE 0xC4（非合法 UTF-8 序列）
		gbkSample := []byte{0xd6, 0xd0, 0xce, 0xc4}
		decoded := decodePlatformExecBytes(gbkSample)
		if !utf8.ValidString(decoded) || len(decoded) == 0 {
			t.Fatalf("expected valid UTF-8 from GBK bytes, got %q", decoded)
		}
	}

	fullBox, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	defer fullBox.Close()

	// 父 shell 派生持有管道或脱管的后台长睡眠子进程后立即退出，验证 WaitDelay + JobObject/PGID 在 <=5s 内干净回收不挂死
	t0 := time.Now()
	var orphanCmd string
	if runtime.GOOS == "windows" {
		orphanCmd = `Start-Process -WindowStyle Hidden -FilePath "ping.exe" -ArgumentList "-n","25","127.0.0.1"; Write-Output "parent_done"`
	} else {
		orphanCmd = `(sleep 25 >/dev/null 2>&1 &); echo parent_done`
	}
	rep, err := RunScopedCommand(context.Background(), fullBox, ExecRequest{
		Command:    orphanCmd,
		WorkDir:    t.TempDir(),
		TimeoutSec: 20,
	}, nil)
	if err != nil || !strings.Contains(rep.Stdout, "parent_done") {
		t.Fatalf("orphan parent command failed: err=%v rep=%+v", err, rep)
	}
	if elapsed := time.Since(t0); elapsed > 10*time.Second {
		t.Fatalf("RunScopedCommand hung waiting for background child: %v", elapsed)
	}
}

// ⑬ AI 会话自发现文件、GET /v1/bootstrap、write_file 防静默清零、单目录路径纠错/404 归位、assist-local 全入口隔离与 --mcp-stdio 桥接回归测试
func TestAISessionBootstrapStrictWriteAssistLocalIsolationAndStdioBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	sharedDir := t.TempDir()
	workDirA := t.TempDir()
	workDirB := filepath.Join(sharedDir, "assist-local")
	for _, sub := range []string{"tools", "logs", "bin", "rollback"} {
		if err := os.MkdirAll(filepath.Join(workDirB, sub), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDirB, sub, "secret.dat"), []byte("B_INTERNAL_SECRET"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sharedDir, "config.yaml"), []byte("port: 8080\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, sharedDir)
		if err != nil {
			return nil, false, err
		}
		box.rollbackWorkDir = workDirB
		return box, true, nil
	}, nil)
	defer ctrl.Close()

	cSess, sSess := makeConnectedSessionPair(t)
	ackRouter := NewChunkAckRouter()
	ctrl.BindSession(sSess, nil)
	cSess.SetPullDataHandler(dispatchPullDataFrame)
	cSess.Start(nil, nil, ackRouter.Dispatch)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "guard-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &grant, 3*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant failed: %v", err)
	}

	ref := NewSessionRef(cSess, ackRouter, nil)
	ai, err := startAIServerWithMeta(ctx, ref, nil, workDirA, buildAISessionMeta("https://relay.example.com", grant))
	if err != nil {
		t.Fatal(err)
	}

	// 1. 验证 ai-session.json 原子落盘与探活
	sessFile := filepath.Join(workDirA, aiSessionFileName)
	if _, err := os.Stat(sessFile); err != nil {
		t.Fatalf("expected ai-session.json to exist: %v", err)
	}
	disc, ok := loadAndProbeActiveSession(ctx, workDirA)
	if !ok || disc.Addr != ai.Addr || disc.SandboxMode != "single_folder" || disc.ExecAllowed {
		t.Fatalf("unexpected discovery record: ok=%v disc=%+v", ok, disc)
	}

	// 2. 验证 GET / 与 GET /v1/bootstrap 返回全景自引导（含 relay_guide、path_rule、root_files 且隐藏了 assist-local）
	stBoot, rawBoot, err := callActiveSessionHTTP(ctx, disc, http.MethodGet, "/v1/bootstrap", nil)
	if err != nil || stBoot != http.StatusOK {
		t.Fatalf("GET /v1/bootstrap failed: status=%d err=%v body=%s", stBoot, err, string(rawBoot))
	}
	if !bytes.Contains(rawBoot, []byte(`"relay_guide"`)) || !bytes.Contains(rawBoot, []byte(`"config.yaml"`)) || bytes.Contains(rawBoot, []byte(`"name": "assist-local"`)) {
		t.Fatalf("bootstrap payload missing expected fields or leaked assist-local: %s", string(rawBoot))
	}

	// 3. 验证 write_file 误传 "content" 或缺省 text/b64 必须返回 400 且绝不清空原文件
	stBadWrite, rawBadWrite, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, "/v1/files/write", `{"path":"config.yaml","content":"wiped"}`)
	if stBadWrite != http.StatusBadRequest || !bytes.Contains(rawBadWrite, []byte(`\"text\"`)) {
		t.Fatalf("expected 400 pointing to text field, got %d: %s", stBadWrite, string(rawBadWrite))
	}
	stEmptyWrite, _, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, "/v1/files/write", `{"path":"config.yaml"}`)
	if stEmptyWrite != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing text/b64, got %d", stEmptyWrite)
	}
	diskAfter, _ := os.ReadFile(filepath.Join(sharedDir, "config.yaml"))
	if string(diskAfter) != "port: 8080\n" {
		t.Fatalf("config.yaml was modified/truncated on rejected write: %q", string(diskAfter))
	}

	// 4. 验证误传 sysinfo.default_dir 宿主机前缀返回明确相对路径提示，且不存在的文件返回 404（非 403）
	badHostPath, _ := json.Marshal(map[string]string{"path": filepath.Join(sharedDir, "config.yaml")})
	stPrefix, rawPrefix, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, "/v1/files/read_lines", badHostPath)
	if stPrefix != http.StatusBadRequest || !bytes.Contains(rawPrefix, []byte(`config.yaml`)) {
		t.Fatalf("expected 400 relative path hint, got %d: %s", stPrefix, string(rawPrefix))
	}
	st404, _, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, "/v1/files/read_lines", `{"path":"no_such_file.txt"}`)
	if st404 != http.StatusNotFound {
		t.Fatalf("expected 404 Not Found for missing file, got %d", st404)
	}

	// 5. 验证单目录沙箱下 assist-local 全子目录（tools/logs/bin/rollback）读写删列全入口 403 封锁
	for _, route := range []string{"/v1/files/list", "/v1/files/read", "/v1/files/read_lines", "/v1/files/mkdir", "/v1/files/delete"} {
		st, _, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, route, `{"path":"assist-local/tools/secret.dat"}`)
		if st != http.StatusForbidden {
			t.Fatalf("route %s failed to block assist-local/tools with 403, got %d", route, st)
		}
	}
	stW, _, _ := callActiveSessionHTTP(ctx, disc, http.MethodPost, "/v1/files/write", `{"path":"assist-local/tools/cloudflared.exe","text":"evil"}`)
	if stW != http.StatusForbidden {
		t.Fatalf("write_file failed to block assist-local/tools with 403, got %d", stW)
	}

	// 6. 验证单目录沙箱下 MCP tools/list 自动隐藏 exec_command（16 项），以及 --mcp-stdio 在线转发（含首包 UTF-8 BOM 剥离） + 关闭后离线自引导
	var stdioIn bytes.Buffer
	stdioIn.WriteString("\xef\xbb\xbf" + `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}` + "\n")
	var stdioOut bytes.Buffer
	if err := serveMCPStdioStream(ctx, RuntimePaths{WorkDir: workDirA}, &stdioIn, &stdioOut); err != nil {
		t.Fatalf("online stdio bridge failed: %v", err)
	}
	if bytes.Contains(stdioOut.Bytes(), []byte(`"error"`)) || bytes.Contains(stdioOut.Bytes(), []byte(`"exec_command"`)) || !bytes.Contains(stdioOut.Bytes(), []byte(`"bootstrap"`)) {
		t.Fatalf("single-folder MCP tools/list with UTF-8 BOM should succeed, include bootstrap, and hide exec_command: %s", stdioOut.String())
	}

	_ = ai.Close()
	if _, err := os.Stat(sessFile); !os.IsNotExist(err) {
		t.Fatalf("expected ai-session.json removed on Close, err=%v", err)
	}

	var offIn, offOut bytes.Buffer
	offIn.WriteString(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"bootstrap","arguments":{}}}` + "\n")
	if err := serveMCPStdioStream(ctx, RuntimePaths{WorkDir: workDirA, RelayURL: "https://relay.example.com"}, &offIn, &offOut); err != nil {
		t.Fatalf("offline stdio bridge failed: %v", err)
	}
	if !bytes.Contains(offOut.Bytes(), []byte(`\"active\": false`)) || !bytes.Contains(offOut.Bytes(), []byte(`relay_guide`)) {
		t.Fatalf("unexpected offline stdio bootstrap output: %s", offOut.String())
	}
}
