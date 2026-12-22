package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestV06RelayConfigPriorityAndBootstrapCodeEntrypoints(t *testing.T) {
	t.Setenv("ASSIST_RELAY_URL", "https://env-relay.example.com")
	t.Setenv("ASSIST_RELAY_TOKEN", "env-secret-token")

	if got := ResolveEffectiveRelayURL(""); got != "https://env-relay.example.com" {
		t.Fatalf("env relay URL = %q", got)
	}
	if got := ResolveEffectiveRelayURL("https://cli-relay.example.com"); got != "https://cli-relay.example.com" {
		t.Fatalf("cli relay URL override = %q", got)
	}
	if got := ResolveEffectiveRelayToken(); got != "env-secret-token" {
		t.Fatalf("env relay token = %q", got)
	}

	rg := buildRelayGuide("disconnected", "https://cli-relay.example.com")
	for _, key := range []string{
		"builtin_default_config",
		"cli_flag_and_runtime",
		"client_ws_dialer",
		"transport_race_engine",
		"proxy_and_ws_upgrade",
		"relay_server_daemon",
	} {
		if strings.TrimSpace(rg.CodeEntrypoints[key]) == "" {
			t.Fatalf("relay_guide.code_entrypoints missing key %q", key)
		}
	}
	if !strings.Contains(rg.CodeEntrypoints["builtin_default_config"], "relay_config.go") {
		t.Fatalf("unexpected builtin_default_config entrypoint: %s", rg.CodeEntrypoints["builtin_default_config"])
	}
}

func TestV06Option1DeepTxEndToEndAICollaborationAndFailClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	targetRoot := t.TempDir()
	workDirB := t.TempDir()
	workDirA := t.TempDir()
	localSrc := t.TempDir()

	writeHost := func(base, rel, content string) string {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return full
	}

	appConf := writeHost(targetRoot, "app.yaml", "version: v0\n")
	shellFile := writeHost(targetRoot, "scripts/env.txt", "ORIG_SHELL_VAL")
	untouchedFile := writeHost(targetRoot, "critical.db", "DO_NOT_CORRUPT_ORIG_DATA")
	moveSrcFile := writeHost(targetRoot, "pkg/old.txt", "pkg-body")
	delDirFile := writeHost(targetRoot, "obsolete/sub/data.txt", "to-be-deleted")
	uploadTarget := writeHost(targetRoot, "bin/tool.bin", "old-binary-v0")
	_ = moveSrcFile
	_ = delDirFile

	var fb *fullBackupSession
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(true, "")
		if err != nil {
			return nil, false, err
		}
		box.rollbackWorkDir = workDirB
		fb, err = newFullBackupSession(workDirB, box, BackupModeDeepTx)
		if err != nil {
			_ = box.Close()
			return nil, false, err
		}
		box.fullBackup = fb
		return box, true, nil
	}, nil)
	defer ctrl.Close()

	clientSess, serverSess := makeConnectedSessionPair(t)
	ctrl.BindSession(serverSess, nil)
	router := NewChunkAckRouter()
	clientSess.Start(nil, nil, router.Dispatch)

	var grant AccessGrant
	if err := clientSess.CallContext(ctx, "session.request_access", AccessRequest{
		ClientInfo:   "v06-test",
		Mode:         "assist",
		ClientID:     "v06-deep-client",
		AttemptSeq:   1,
		Capabilities: LocalCapabilities(),
	}, &grant, 5*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant failed: %+v err=%v", grant, err)
	}
	if !grant.SysInfo.ExecAllowed || grant.SysInfo.BackupMode != BackupModeDeepTx {
		t.Fatalf("expected ExecAllowed=true and BackupMode=deep_tx, got %+v", grant.SysInfo)
	}
	clientSess.SetPeerCapabilities(grant.Capabilities)

	ref := NewSessionRef(clientSess, router, nil)
	ai, err := startAIServerWithMeta(ctx, ref, nil, workDirA, buildAISessionMeta("", grant))
	if err != nil {
		t.Fatal(err)
	}
	defer ai.Close()

	httpClient := newLocalLoopbackHTTPClient(15 * time.Second)
	callREST := func(method, route string, payload any) (int, []byte) {
		t.Helper()
		var body *bytes.Reader
		if payload != nil {
			raw, _ := json.Marshal(payload)
			body = bytes.NewReader(raw)
		} else {
			body = bytes.NewReader(nil)
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://"+ai.Addr+route, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = ai.Addr
		req.Header.Set("Authorization", "Bearer "+ai.Token)
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// 1. 验证 bootstrap 暴露 backup_mode=deep_tx
	stBoot, rawBoot := callREST(http.MethodGet, "/v1/bootstrap", nil)
	if stBoot != http.StatusOK || !bytes.Contains(rawBoot, []byte(`"backup_mode":"deep_tx"`)) {
		t.Fatalf("bootstrap missing deep_tx: status=%d body=%s", stBoot, string(rawBoot))
	}

	virt := func(p string) string { return filepath.ToSlash(p) }

	// 2. 高频连续覆写同一文件 5 次：验证首触留底去重，originals/ 仅存 1 份初版 "version: v0\n"
	for i := 1; i <= 5; i++ {
		st, raw := callREST(http.MethodPost, "/v1/files/write", map[string]any{
			"path": virt(appConf),
			"text": fmt.Sprintf("version: v%d\n", i),
		})
		if st != http.StatusOK {
			t.Fatalf("write #%d failed: %d %s", i, st, string(raw))
		}
	}
	origEntries, err := os.ReadDir(fb.originals)
	if err != nil || len(origEntries) != 1 {
		t.Fatalf("expected exactly 1 deduplicated original after 5 writes, got %d (err=%v)", len(origEntries), err)
	}

	// 3. AI 先调 backup_tx 预声明 shellFile，再调 exec_command 通过原生命令改写文件 + 通过 backup_paths 声明命令新建文件
	stTx, rawTx := callREST(http.MethodPost, "/v1/backup/tx", map[string]any{
		"action": "prepare",
		"paths":  []string{virt(shellFile)},
		"note":   "修改环境变量脚本前锁定基线",
	})
	if stTx != http.StatusOK {
		t.Fatalf("backup_tx prepare failed: %d %s", stTx, string(rawTx))
	}
	var txRep BackupTxReply
	if err := json.Unmarshal(rawTx, &txRep); err != nil || !txRep.OK || txRep.NewlyProtectedFiles != 1 {
		t.Fatalf("unexpected backup_tx reply: %+v err=%v", txRep, err)
	}

	newCmdFile := filepath.Join(targetRoot, "cmd_generated", "out.txt")
	var shellCmd string
	if runtime.GOOS == "windows" {
		shellCmd = fmt.Sprintf(
			"[IO.File]::WriteAllText('%s', 'SHELL_MUTATED'); New-Item -ItemType Directory -Force -Path '%s' | Out-Null; [IO.File]::WriteAllText('%s', 'CMD_NEW')",
			strings.ReplaceAll(shellFile, "'", "''"),
			strings.ReplaceAll(filepath.Dir(newCmdFile), "'", "''"),
			strings.ReplaceAll(newCmdFile, "'", "''"),
		)
	} else {
		shellCmd = fmt.Sprintf("printf 'SHELL_MUTATED' > %q && mkdir -p %q && printf 'CMD_NEW' > %q", shellFile, filepath.Dir(newCmdFile), newCmdFile)
	}
	stExec, rawExec := callREST(http.MethodPost, "/v1/exec", map[string]any{
		"command":      shellCmd,
		"backup_paths": []string{virt(newCmdFile)},
	})
	if stExec != http.StatusOK {
		t.Fatalf("exec_command failed: %d %s", stExec, string(rawExec))
	}

	// 4. 目录移动、递归删除、大文件上传（零 .assist.bak 污染）与目录归档解包
	stMv, rawMv := callREST(http.MethodPost, "/v1/files/move", map[string]any{
		"src": virt(filepath.Join(targetRoot, "pkg")),
		"dst": virt(filepath.Join(targetRoot, "moved_pkg", "inner")),
	})
	if stMv != http.StatusOK {
		t.Fatalf("move failed: %d %s", stMv, string(rawMv))
	}
	stDel, rawDel := callREST(http.MethodPost, "/v1/files/delete", map[string]any{
		"path":      virt(filepath.Join(targetRoot, "obsolete")),
		"recursive": true,
	})
	if stDel != http.StatusOK {
		t.Fatalf("delete failed: %d %s", stDel, string(rawDel))
	}

	localUpFile := writeHost(localSrc, "new-tool.bin", "new-binary-v1-content")
	stUp, rawUp := callREST(http.MethodPost, "/v1/transfer/upload", map[string]any{
		"local_path":  localUpFile,
		"remote_path": virt(uploadTarget),
	})
	if stUp != http.StatusOK {
		t.Fatalf("upload failed: %d %s", stUp, string(rawUp))
	}
	if _, err := os.Lstat(uploadTarget + ".assist.bak"); !os.IsNotExist(err) {
		t.Fatalf("expected no .assist.bak clutter in deep_tx mode, got err=%v", err)
	}

	localPatchDir := filepath.Join(localSrc, "patch_dir")
	writeHost(localPatchDir, "sub/added.txt", "from-tar-upload")
	remoteUnpackDir := filepath.Join(targetRoot, "unpacked_dir")
	stArc, rawArc := callREST(http.MethodPost, "/v1/archive/upload_dir", map[string]any{
		"local_dir":  localPatchDir,
		"remote_dir": virt(remoteUnpackDir),
	})
	if stArc != http.StatusOK {
		t.Fatalf("upload_dir failed: %d %s", stArc, string(rawArc))
	}

	// 5. 验证深度备份 Fail-Closed：当运行盘剩余空间不足 128MiB 余量时，必须在触碰原文件前拒绝写入！
	fb.mu.Lock()
	fb.freeSpaceFn = func(string) (uint64, uint64) {
		return 10 << 30, 32 << 20 // 仅剩 32 MiB < 原件 + 128 MiB
	}
	fb.mu.Unlock()

	stFail, rawFail := callREST(http.MethodPost, "/v1/files/write", map[string]any{
		"path": virt(untouchedFile),
		"text": "SHOULD_NEVER_OVERWRITE",
	})
	if stFail == http.StatusOK || !bytes.Contains(rawFail, []byte("Fail-Closed")) {
		t.Fatalf("expected Fail-Closed rejection on low disk space, got status=%d body=%s", stFail, string(rawFail))
	}
	gotUntouched, err := os.ReadFile(untouchedFile)
	if err != nil || string(gotUntouched) != "DO_NOT_CORRUPT_ORIG_DATA" {
		t.Fatalf("Fail-Closed violated! original file became %q (err=%v)", string(gotUntouched), err)
	}

	fb.mu.Lock()
	fb.freeSpaceFn = readPlatformDiskSpace
	fb.mu.Unlock()

	sessionID := fb.ID()
	_ = ai.Close()
	ctrl.Close()

	// 6. 注入一个损坏的历史 session-corrupt 目录，验证 listRollbackSessions 自动容错不崩溃
	corruptDir := filepath.Join(workDirB, "rollback", "session-corrupt-broken")
	_ = os.MkdirAll(corruptDir, 0700)
	_ = os.WriteFile(filepath.Join(corruptDir, "session.json"), []byte("{invalid-json"), 0600)

	sessions, err := listRollbackSessions(workDirB)
	if err != nil || len(sessions) != 1 || sessions[0].ID != sessionID || sessions[0].BackupMode != BackupModeDeepTx {
		t.Fatalf("listRollbackSessions unexpected: %+v err=%v", sessions, err)
	}

	// 7. 执行一键完整恢复并逐项校验无损回退
	if err := restoreRollbackSession(workDirB, sessionID); err != nil {
		t.Fatalf("restoreRollbackSession(deep_tx) failed: %v", err)
	}

	expectedRestored := map[string]string{
		appConf:      "version: v0\n",
		shellFile:    "ORIG_SHELL_VAL",
		untouchedFile: "DO_NOT_CORRUPT_ORIG_DATA",
		filepath.Join(targetRoot, "pkg", "old.txt"):               "pkg-body",
		filepath.Join(targetRoot, "obsolete", "sub", "data.txt"):  "to-be-deleted",
		uploadTarget: "old-binary-v0",
	}
	for p, want := range expectedRestored {
		got, rErr := os.ReadFile(p)
		if rErr != nil || string(got) != want {
			t.Fatalf("after deep_tx restore %s = %q (err=%v), want %q", p, string(got), rErr, want)
		}
	}

	for _, shouldNotExist := range []string{
		filepath.Join(targetRoot, "cmd_generated"),
		filepath.Join(targetRoot, "moved_pkg"),
		remoteUnpackDir,
	} {
		if _, sErr := os.Lstat(shouldNotExist); !os.IsNotExist(sErr) {
			t.Fatalf("expected session-created path %s to be cleaned up, got err=%v", shouldNotExist, sErr)
		}
	}
}

func TestV06Option2MicroBackupFailOpenAndExternalConflictForce(t *testing.T) {
	targetRoot := t.TempDir()
	workDirB := t.TempDir()

	smallCfg := filepath.Join(targetRoot, "nginx.conf")
	bigAsset := filepath.Join(targetRoot, "big.pak")

	if err := os.WriteFile(smallCfg, []byte("worker_processes 2;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	bigOrig := bytes.Repeat([]byte("A"), int(microBackupMaxSingleBytes)+256*1024) // ~2.25 MiB > 2 MiB
	if err := os.WriteFile(bigAsset, bigOrig, 0644); err != nil {
		t.Fatal(err)
	}

	box, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	box.rollbackWorkDir = workDirB
	fb, err := newFullBackupSession(workDirB, box, BackupModeMicro)
	if err != nil {
		_ = box.Close()
		t.Fatal(err)
	}
	box.fullBackup = fb

	// 1. 修改 <=2MiB 小配置文件（应被自动纳入微量备份）
	if err := box.mutateWithRollback("fs.write", []string{filepath.ToSlash(smallCfg)}, func() error {
		_, wErr := box.Write(filepath.ToSlash(smallCfg), []byte("worker_processes 8;\n"), 0, true)
		return wErr
	}); err != nil {
		t.Fatalf("micro small write failed: %v", err)
	}

	// 2. 修改 >2MiB 大文件（Fail-Open：必须跳过备份且绝不阻塞写入）
	bigNew := bytes.Repeat([]byte("B"), int(microBackupMaxSingleBytes)+128*1024)
	if err := box.mutateWithRollback("fs.write", []string{filepath.ToSlash(bigAsset)}, func() error {
		_, wErr := box.Write(filepath.ToSlash(bigAsset), bigNew, 0, true)
		return wErr
	}); err != nil {
		t.Fatalf("micro big write should Fail-Open, got err: %v", err)
	}

	prot, bBytes, _, _ := fb.Stats()
	if prot != 1 || bBytes != int64(len("worker_processes 2;\n")) {
		t.Fatalf("expected micro backup to store only smallCfg (1 file), got prot=%d bytes=%d", prot, bBytes)
	}
	sessionID := fb.ID()
	_ = box.Close()

	// 3. 模拟会话结束后用户手工外部修改了 nginx.conf：默认恢复必须拦截冲突，传 force=true 则成功回退初版
	if err := os.WriteFile(smallCfg, []byte("worker_processes 16; # manual post-session edit\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := restoreRollbackSession(workDirB, sessionID); err == nil || !strings.Contains(err.Error(), "FORCE") {
		t.Fatalf("expected post-session external edit conflict error mentioning FORCE, got: %v", err)
	}
	if err := restoreRollbackSessionWithForce(workDirB, sessionID, true); err != nil {
		t.Fatalf("force restore failed: %v", err)
	}

	gotSmall, err := os.ReadFile(smallCfg)
	if err != nil || string(gotSmall) != "worker_processes 2;\n" {
		t.Fatalf("restored smallCfg = %q (err=%v)", string(gotSmall), err)
	}
	gotBig, err := os.ReadFile(bigAsset)
	if err != nil || !bytes.Equal(gotBig, bigNew) {
		t.Fatalf("unbacked >2MiB file in micro mode must remain intact at new content, len=%d err=%v", len(gotBig), err)
	}
}

func TestV06VerifiedBinaryDownloadSHA256(t *testing.T) {
	payload := []byte("fake-cloudflared-binary-payload-v2026.12.0")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	toolsDir := t.TempDir()
	// 预先放一个模拟遗留临时文件验证 cleanupStaleCFDownloads
	if err := os.WriteFile(filepath.Join(toolsDir, ".cf-tmp-1234-stale.exe"), []byte("junk"), 0644); err != nil {
		t.Fatal(err)
	}
	cleanupStaleCFDownloads(toolsDir)
	if _, err := os.Stat(filepath.Join(toolsDir, ".cf-tmp-1234-stale.exe")); !os.IsNotExist(err) {
		t.Fatalf("expected stale .cf-tmp file to be cleaned up")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. 校验正确 SHA-256 应成功落位，且不触发额外残留文件
	postCalled := false
	dest, err := downloadVerifiedBinary(ctx, srv.Client(), srv.URL+"/ok", wantHex, toolsDir, "cloudflared-test.exe", func(p string) error {
		postCalled = true
		return nil
	})
	if err != nil {
		t.Fatalf("expected valid SHA256 download to succeed, got: %v", err)
	}
	if !postCalled {
		t.Fatal("expected postVerify callback to run after SHA-256 verification")
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded bytes mismatch: err=%v len=%d", err, len(gotBytes))
	}

	// 2. 校验错误 SHA-256 必须拒执行、返回错误并彻底清理临时文件
	badDir := t.TempDir()
	badPostCalled := false
	wrongHex := strings.Repeat("0", 64)
	if _, err := downloadVerifiedBinary(ctx, srv.Client(), srv.URL+"/bad", wrongHex, badDir, "cloudflared-bad.exe", func(p string) error {
		badPostCalled = true
		return nil
	}); err == nil {
		t.Fatal("expected mismatched SHA256 download to fail")
	}
	if badPostCalled {
		t.Fatal("postVerify must NOT execute when SHA-256 verification fails!")
	}
	leftovers, err := os.ReadDir(badDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected badDir to have zero leftover files, got %d", len(leftovers))
	}
}

func TestV07ProjectSmartIgnoreAndLocalScan(t *testing.T) {
	ctx := t.Context()
	rootDir := t.TempDir()
	projDir := filepath.Join(rootDir, "web-app")
	writeFile := func(base, rel, body string) {
		t.Helper()
		p := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	writeFile(projDir, "package.json", "{}\n")
	writeFile(projDir, "src/index.ts", "export const ok = true;\n")
	writeFile(projDir, ".git/config", "git-only")
	writeFile(projDir, "node_modules/pkg/index.js", "heavy-dep")
	writeFile(projDir, ".venv/lib/site.py", "venv-only")
	writeFile(projDir, "__pycache__/a.pyc", "pyc-only")
	writeFile(projDir, "dist/bundle.js", "build-only")
	writeFile(projDir, "target/debug/app.bin", "rust-target")

	box, err := OpenFSBox(false, rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()

	listTarFiles := func(raw []byte) []string {
		t.Helper()
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer gr.Close()
		tr := tar.NewReader(gr)
		var out []string
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if hdr.Typeflag == tar.TypeReg {
				out = append(out, hdr.Name)
			}
		}
		slices.Sort(out)
		return out
	}

	// 1. project=true 必须跳过依赖与构建黑洞目录，仅留纯源码
	var projBuf bytes.Buffer
	if _, err := box.packTarGz(ctx, "web-app", &projBuf, true); err != nil {
		t.Fatalf("project packTarGz failed: %v", err)
	}
	projEntries := listTarFiles(projBuf.Bytes())
	wantProj := []string{"package.json", "src/index.ts"}
	if !slices.Equal(projEntries, wantProj) {
		t.Fatalf("project tar entries = %v, want %v", projEntries, wantProj)
	}

	// 2. 普通目录打包（project=false）必须保留 node_modules 与 dist
	var rawBuf bytes.Buffer
	if _, err := box.PackTarGz(ctx, "web-app", &rawBuf); err != nil {
		t.Fatalf("regular PackTarGz failed: %v", err)
	}
	rawEntries := listTarFiles(rawBuf.Bytes())
	if !slices.Contains(rawEntries, "node_modules/pkg/index.js") || !slices.Contains(rawEntries, "dist/bundle.js") {
		t.Fatalf("regular PackTarGz must preserve full directory contents, got %v", rawEntries)
	}

	// 3. 本地副本在 seed 与 changes 扫描阶段均自动忽略本地新建依赖目录
	wsDir := t.TempDir()
	writeFile(wsDir, "src/index.ts", "v1")
	snap := projectSnapshot{RemoteDir: "web-app", PeerID: "peer1"}
	if err := snap.seed(ctx, wsDir); err != nil {
		t.Fatal(err)
	}
	writeFile(wsDir, "node_modules/newpkg/a.js", "local-dep")
	writeFile(wsDir, ".venv/bin/python", "local-venv")
	writeFile(wsDir, "dist/out.js", "local-dist")
	writeFile(wsDir, "src/new.ts", "v2")

	changes, err := snap.changes(ctx, wsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != "src/new.ts" {
		t.Fatalf("expected only src/new.ts change after ignoring dependency dirs, got %+v", changes)
	}
}

func TestV07EditorEnvParseAndTailExtract(t *testing.T) {
	// 1. 解析含空格引号与 Windows 反斜杠路径的编辑器命令
	cmdWin, argsWin := parseEditorCommand(`"D:\Dev Tools\VS Code\Code.exe" --new-window --wait`)
	if cmdWin != `D:\Dev Tools\VS Code\Code.exe` || !slices.Equal(argsWin, []string{"--new-window", "--wait"}) {
		t.Fatalf("parseEditorCommand Windows mismatch: cmd=%q args=%v", cmdWin, argsWin)
	}
	cmdUnix, argsUnix := parseEditorCommand(`'/usr/local/bin/cursor' -r`)
	if cmdUnix != "/usr/local/bin/cursor" || !slices.Equal(argsUnix, []string{"-r"}) {
		t.Fatalf("parseEditorCommand Unix mismatch: cmd=%q args=%v", cmdUnix, argsUnix)
	}

	// 2. 终端交互编辑器判定
	for _, tty := range []string{"vim", "/usr/bin/nano", `C:\tools\nvim.exe`, "vi"} {
		if !isTerminalTTYEditor(tty) {
			t.Errorf("expected %q to be detected as TTY editor", tty)
		}
	}
	for _, gui := range []string{"Code.exe", "cursor", "notepad++.exe", "notepad.exe"} {
		if isTerminalTTYEditor(gui) {
			t.Errorf("expected %q NOT to be detected as TTY editor", gui)
		}
	}

	// 3. detectProjectIDEs 在空 Go 目录也至少提供系统保底打开方式
	goDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module demo\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ides, err := detectProjectIDEs(goDir)
	if err != nil || len(ides) == 0 {
		t.Fatalf("expected detectProjectIDEs fallback option, got %+v err=%v", ides, err)
	}

	// 4. extractTailLines 精确处理半行截断、不足行数和 CRLF
	if got := extractTailLines("partial_prefix\nline1\nline2\nline3\n", true, 2); !slices.Equal(got, []string{"line2", "line3"}) {
		t.Fatalf("extractTailLines partial got %v", got)
	}
	if got := extractTailLines("partial_prefix\nonly_one\n", true, 5); !slices.Equal(got, []string{"only_one"}) {
		t.Fatalf("extractTailLines short partial got %v", got)
	}
	if got := extractTailLines("a\r\nb\r\nc", false, 2); !slices.Equal(got, []string{"b", "c"}) {
		t.Fatalf("extractTailLines CRLF got %v", got)
	}
}

func TestV07InteractiveEditorSelectDefaultAndFallback(t *testing.T) {
	// 1. Windows 环境下探测列表必须始终包含记事本兜底项
	if runtime.GOOS == "windows" {
		detected := detectLocalFileEditors()
		hasNotepad := false
		for _, opt := range detected {
			if opt.ID == localEditorNotepadID && strings.TrimSpace(opt.Exe) != "" {
				hasNotepad = true
				break
			}
		}
		if !hasNotepad {
			t.Fatalf("expected detectLocalFileEditors to always include notepad fallback on Windows, got %+v", detected)
		}
	}

	// 2. 默认编辑器持久化读写、清理及损坏 JSON 容错
	workDir := t.TempDir()
	prefSample := localEditorOption{ID: "cursor", Label: "Cursor", Exe: `/fake/cursor`}
	if err := saveDefaultEditorPref(workDir, prefSample); err != nil {
		t.Fatalf("saveDefaultEditorPref failed: %v", err)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != "cursor" || loaded.Label != "Cursor" {
		t.Fatalf("loadDefaultEditorPref mismatch: %+v", loaded)
	}
	if err := os.WriteFile(editorPrefPath(workDir), []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != "" {
		t.Fatalf("corrupt editor-pref.json should gracefully fallback to empty, got %+v", loaded)
	}
	if err := clearDefaultEditorPref(workDir); err != nil {
		t.Fatalf("clearDefaultEditorPref failed: %v", err)
	}

	// 准备模拟环境：VS Code、Cursor 与 记事本兜底
	mockDetector := func() []localEditorOption {
		return []localEditorOption{
			{ID: "vscode", Label: "VS Code", Exe: `/mock/code`},
			{ID: "cursor", Label: "Cursor", Exe: `/mock/cursor`},
			{ID: localEditorNotepadID, Label: "记事本 (Windows Notepad · 系统兜底)", Exe: `/mock/notepad.exe`},
		}
	}
	scriptedPrompt := func(inputs ...string) editorPromptFn {
		idx := 0
		return func(ctx context.Context, _ string) (string, error) {
			if idx >= len(inputs) {
				return "", fmt.Errorf("unexpected extra prompt call at index %d", idx)
			}
			val := inputs[idx]
			idx++
			return val, nil
		}
	}

	ctx := t.Context()
	targetFile := filepath.Join(t.TempDir(), "app.conf")

	// 3. 首次选择 VS Code 并设默认 -> 下次打开直接走默认，零询问
	var launchedIDs []string
	okLauncher := func(opt localEditorOption, _ string) error {
		launchedIDs = append(launchedIDs, opt.ID)
		return nil
	}
	chosen, launched, err := selectAndOpenLocalFileEditorWith(ctx, workDir, targetFile, false, mockDetector, okLauncher, scriptedPrompt("1", "y"))
	if err != nil || !launched || chosen.ID != "vscode" {
		t.Fatalf("initial pick mismatch: chosen=%+v launched=%v err=%v", chosen, launched, err)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != "vscode" {
		t.Fatalf("expected vscode saved as default, got %+v", loaded)
	}

	chosen, launched, err = selectAndOpenLocalFileEditorWith(ctx, workDir, targetFile, false, mockDetector, okLauncher, func(context.Context, string) (string, error) {
		t.Fatal("should not prompt when saved default editor succeeds")
		return "", nil
	})
	if err != nil || !launched || chosen.ID != "vscode" {
		t.Fatalf("saved default fast path mismatch: chosen=%+v launched=%v err=%v", chosen, launched, err)
	}

	// 4. 默认打开失败 -> 自动重询 -> 改选 Cursor 也失败 -> 再次重询 -> 选记事本成功并覆盖默认
	launchedIDs = nil
	onlyNotepadLauncher := func(opt localEditorOption, _ string) error {
		launchedIDs = append(launchedIDs, opt.ID)
		if opt.ID == localEditorNotepadID {
			return nil
		}
		return errors.New("simulated launch failure")
	}
	chosen, launched, err = selectAndOpenLocalFileEditorWith(ctx, workDir, targetFile, false, mockDetector, onlyNotepadLauncher, scriptedPrompt("2", "3", "y"))
	if err != nil || !launched || chosen.ID != localEditorNotepadID {
		t.Fatalf("fallback after default+choice failure mismatch: chosen=%+v launched=%v err=%v", chosen, launched, err)
	}
	if !slices.Equal(launchedIDs, []string{"vscode", "cursor", localEditorNotepadID}) {
		t.Fatalf("expected sequential launch attempts [vscode cursor notepad], got %v", launchedIDs)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != localEditorNotepadID {
		t.Fatalf("expected default updated to notepad, got %+v", loaded)
	}

	// 5. 强制重选时选单次失败后再按 0 手动打开，不得破坏原有已保存的默认偏好
	chosen, launched, err = selectAndOpenLocalFileEditorWith(ctx, workDir, targetFile, true, mockDetector, onlyNotepadLauncher, scriptedPrompt("1", "0"))
	if err != nil || launched || chosen.ID != localEditorManualID {
		t.Fatalf("manual fallback after one-off failure mismatch: chosen=%+v launched=%v err=%v", chosen, launched, err)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != localEditorNotepadID {
		t.Fatalf("manual cancel should preserve existing default notepad, got %+v", loaded)
	}

	// 6. forceAsk 下按 d 清除默认 -> 重绘菜单选记事本且输入 n 不设默认 -> 配置必须保持清空
	chosen, launched, err = selectAndOpenLocalFileEditorWith(ctx, workDir, targetFile, true, mockDetector, okLauncher, scriptedPrompt("d", "3", "n"))
	if err != nil || !launched || chosen.ID != localEditorNotepadID {
		t.Fatalf("clear default then pick mismatch: chosen=%+v launched=%v err=%v", chosen, launched, err)
	}
	if loaded := loadDefaultEditorPref(workDir); loaded.EditorID != "" {
		t.Fatalf("expected default cleared after d + n, got %+v", loaded)
	}
}

func TestV07SpawnDetachedImmediateFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		if err := spawnDetachedEditor("cmd.exe", []string{"/c", "exit", "1"}); err == nil {
			t.Fatal("expected immediate non-zero exit from cmd.exe to report launch failure")
		}
	} else {
		if err := spawnDetachedEditor("sh", []string{"-c", "exit 1"}); err == nil {
			t.Fatal("expected immediate non-zero exit from sh to report launch failure")
		}
	}
	missing := filepath.Join(t.TempDir(), "nonexistent-editor-binary")
	if err := spawnDetachedEditor(missing, []string{"file.txt"}); err == nil {
		t.Fatal("expected missing editor executable to return error")
	}
}
