package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEndpointFullRollbackMutationRoutes(t *testing.T) {
	shared, workDir, local := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(root, name, text string) string {
		t.Helper()
		filename := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(filename), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		return filename
	}
	originals := map[string]string{
		"doc": "old", "moving": "basename", "deleted/nested": "nested",
		"upload": "original upload", "project-delete": "original deleted",
		"project-edit": "original project", "archive/replace": "original archive",
	}
	for name, value := range originals {
		write(shared, name, value)
	}
	ctx := t.Context()
	var rollback *rollbackSession
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, shared)
		if err != nil {
			return nil, false, err
		}
		rollback, err = newRollbackSession(workDir, box)
		box.rollback = rollback
		box.rollbackWorkDir = workDir
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()
	client, server := makeConnectedSessionPair(t)
	ctrl.BindSession(server, nil)
	router := NewChunkAckRouter()
	client.Start(nil, nil, router.Dispatch)
	call := func(method string, input, output any) error {
		return client.CallContext(ctx, method, input, output, 5*time.Second, nil)
	}
	var grant AccessGrant
	if err := call("session.request_access", AccessRequest{Mode: "assist", ClientID: "rollback", AttemptSeq: 1, Capabilities: LocalCapabilities()}, &grant); err != nil || !grant.Approved {
		t.Fatalf("grant: %+v, err: %v", grant, err)
	}
	if grant.SysInfo.ExecAllowed {
		t.Fatal("full rollback granted command execution")
	}
	client.SetPeerCapabilities(grant.Capabilities)
	do := func(method string, input any) {
		t.Helper()
		if err := call(method, input, nil); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	do("fs.write", map[string]any{"path": "doc", "data": []byte("old and new")})
	do("fs.edit", EditRequest{Path: "doc", Target: "new", Replacement: "revised"})
	do("fs.mkdir", map[string]string{"path": "extra/empty"})
	do("fs.move", map[string]string{"src": "moving", "dst": "moved/sub/file"})
	do("fs.delete", map[string]any{"path": "deleted", "recursive": true})
	sum := func(value string) string {
		digest := sha256.Sum256([]byte(value))
		return hex.EncodeToString(digest[:])
	}
	do("project.delete", ProjectDeleteReq{Path: "project-delete", ExpectedSHA256: sum(originals["project-delete"])})
	if err := call("cmd.exec", ExecRequest{Command: "must not run"}, nil); err == nil || !strings.Contains(err.Error(), "完整回滚") {
		t.Fatalf("strict command error: %v", err)
	}
	ref := NewSessionRef(client, router, nil)
	localFile := write(local, "upload", "new upload")
	if _, err := SendFileResilient(ctx, ref.AcquireForTransfer, localFile, "upload", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := SendFileResilient(ctx, ref.AcquireForTransfer, localFile, "new-upload/child/file", nil, nil); err != nil {
		t.Fatal(err)
	}
	projectFile := write(local, "project-edit", "changed project")
	if _, err := SendFileGuarded(ctx, ref.AcquireForTransfer, projectFile, "project-edit", sum(originals["project-edit"]), sum("changed project"), nil, nil); err != nil {
		t.Fatal(err)
	}
	archive := t.TempDir()
	write(archive, "replace", "new archive")
	write(archive, "nested/new", "new archive file")
	if _, err := UploadDirectoryTarGz(ctx, ref, archive, "archive"); err != nil {
		t.Fatal(err)
	}
	if _, err := UploadDirectoryTarGz(ctx, ref, archive, "."); err == nil {
		t.Fatal("archive upload to scope root succeeded")
	}
	for name, want := range map[string]string{
		"doc": "old and revised", "moved/sub/file": "basename", "upload": "new upload",
		"new-upload/child/file": "new upload", "project-edit": "changed project",
		"archive/replace": "new archive", "archive/nested/new": "new archive file",
	} {
		data, err := os.ReadFile(filepath.Join(shared, filepath.FromSlash(name)))
		if err != nil || string(data) != want {
			t.Fatalf("after mutation %s: %q %v, want %q", name, data, err, want)
		}
	}
	ctrl.Close()
	if err := restoreRollbackSession(workDir, rollback.ID()); err != nil {
		t.Fatal(err)
	}
	for name, want := range originals {
		data, err := os.ReadFile(filepath.Join(shared, filepath.FromSlash(name)))
		if err != nil || string(data) != want {
			t.Fatalf("after rollback %s: %q %v, want %q", name, data, err, want)
		}
	}
	for _, name := range []string{"extra", "moved", "new-upload", "archive/nested", "upload.assist.bak"} {
		if _, err := os.Lstat(filepath.Join(shared, filepath.FromSlash(name))); !os.IsNotExist(err) {
			t.Fatalf("unexpected path after rollback %s: %v", name, err)
		}
	}
}

func TestLightModeAssistLocalInsideSharedFolderAndDoubleSlashPaths(t *testing.T) {
	ctx := context.Background()
	shared := t.TempDir()
	// 模拟用户将脚本放在项目目录内运行：assist-local 位于共享文件夹内部
	workDir := filepath.Join(shared, "assist-local")
	if err := os.MkdirAll(filepath.Join(workDir, "rollback"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "rollback", "secret.txt"), []byte("DO_NOT_LEAK_SECRET"), 0600); err != nil {
		t.Fatal(err)
	}

	box, err := OpenFSBox(false, shared)
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	box.rollbackWorkDir = workDir

	// 1. 多重前导/重复斜杠路径（//sub//hello.txt）不再被 fs.ValidPath 误杀
	if _, err := box.Write("//sub//hello.txt", []byte("double-slash-ok"), 0, true); err != nil {
		t.Fatalf("double-slash path was falsely rejected: %v", err)
	}
	rd, err := box.Read("///sub/hello.txt", 0, 1024, true)
	if err != nil || rd.Text == nil || *rd.Text != "double-slash-ok" {
		t.Fatalf("read double-slash failed: rep=%+v err=%v", rd, err)
	}

	// 2. 轻量模式下向共享根目录 "." 解包正常 tar.gz（putdir .）不再被反向包含误杀
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "index.html"), []byte("<h1>ok</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	var goodTar bytes.Buffer
	if _, err := PackLocalDirTarGz(ctx, srcDir, &goodTar); err != nil {
		t.Fatal(err)
	}
	if cnt, err := box.UnpackTarGz(ctx, ".", bytes.NewReader(goodTar.Bytes())); err != nil || cnt != 1 {
		t.Fatalf("UnpackTarGz to '.' falsely blocked in light mode: cnt=%d err=%v", cnt, err)
	}

	// 3. 企图通过 tar 条目覆写 assist-local/rollback 仍必须被精准拦截，且递归删除 "." 或移动 assist-local 仍被阻止
	var evilBuf bytes.Buffer
	gzw := gzip.NewWriter(&evilBuf)
	tw := tar.NewWriter(gzw)
	payload := []byte("tamper")
	_ = tw.WriteHeader(&tar.Header{Name: "assist-local/rollback/tamper.json", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gzw.Close()
	if _, err := box.UnpackTarGz(ctx, ".", bytes.NewReader(evilBuf.Bytes())); err == nil {
		t.Fatal("expected tar entry targeting assist-local/rollback to be blocked")
	}
	if err := box.mutateWithRollback("fs.delete", []string{"assist-local"}, func() error { return box.Delete("assist-local", true) }); err == nil {
		t.Fatal("expected deleting assist-local ancestor of rollback to be blocked")
	}

	// 4. Search(".") 与 PackTarGz(".") 自动跳过 assist-local 运行目录，既不泄露回滚存档也不打包工具链
	srch, err := box.Search(ctx, SearchRequest{Path: ".", Query: "DO_NOT_LEAK_SECRET"})
	if err != nil || len(srch.Matches) != 0 {
		t.Fatalf("Search leaked assist-local contents: %+v err=%v", srch, err)
	}
	var packedRoot bytes.Buffer
	packedCnt, err := box.PackTarGz(ctx, ".", &packedRoot)
	if err != nil || packedCnt != 2 { // only sub/hello.txt and index.html
		t.Fatalf("PackTarGz should skip assist-local and pack 2 user files, got cnt=%d err=%v", packedCnt, err)
	}
}
