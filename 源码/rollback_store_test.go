package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rollbackTestSession(t *testing.T) (*rollbackSession, string, string) {
	t.Helper()
	shared, work := t.TempDir(), t.TempDir()
	box, err := OpenFSBox(false, shared)
	if err != nil {
		t.Fatal(err)
	}
	session, err := newRollbackSession(work, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	return session, shared, work
}

func putRollbackTestFile(t *testing.T, dir, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestRollbackStoreMultiOperationAndOpCount(t *testing.T) {
	session, shared, work := rollbackTestSession(t)
	box := session.box
	putRollbackTestFile(t, shared, "original.txt", "original")
	if err := box.Mkdir("old"); err != nil {
		t.Fatal(err)
	}
	putRollbackTestFile(t, shared, "old/file.txt", "tree contents")
	apply := func(action string, targets []string, mutate func() error) {
		t.Helper()
		if err := session.apply(action, targets, mutate); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) func() error {
		return func() error {
			return os.WriteFile(filepath.Join(shared, name), []byte(content), 0600)
		}
	}
	apply("modify", []string{"original.txt"}, write("original.txt", "first"))
	apply("modify", []string{"original.txt"}, write("original.txt", "second"))
	apply("mkdir", []string{"outer"}, func() error { return box.Mkdir("outer") })
	apply("write", []string{"outer/child.txt"}, write("outer/child.txt", "new"))
	apply("move", []string{"old", "other/dir"}, func() error { return box.Move("old", "other/dir") })
	apply("delete", []string{"other/dir"}, func() error { return box.Delete("other/dir", true) })
	records, err := listRollbackSessions(work)
	if err != nil || len(records) != 1 || records[0].ID != session.ID() || records[0].OpCount != 6 {
		t.Fatalf("records=%+v, error=%v", records, err)
	}
	if err := restoreRollbackSession(work, session.ID()); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"original.txt": "original", "old/file.txt": "tree contents"} {
		data, err := os.ReadFile(filepath.Join(shared, name))
		if err != nil || string(data) != want {
			t.Fatalf("restore %q = %q, want %q, error=%v", name, data, want, err)
		}
	}
	for _, name := range []string{"outer", "other"} {
		if _, err := os.Stat(filepath.Join(shared, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("created path %q remains, error=%v", name, err)
		}
	}
	if err := restoreRollbackSession(work, session.ID()); err != nil {
		t.Fatalf("retry of completed restore: %v", err)
	}
}

func TestRollbackStorePreflightConflictAndInterruptedRecord(t *testing.T) {
	session, shared, work := rollbackTestSession(t)
	for _, name := range []string{"a.txt", "b.txt"} {
		putRollbackTestFile(t, shared, name, "base")
		if err := session.apply("modify", []string{name}, func() error {
			return os.WriteFile(filepath.Join(shared, name), []byte("assisted"), 0600)
		}); err != nil {
			t.Fatal(err)
		}
	}
	putRollbackTestFile(t, shared, "a.txt", "local change")
	if err := restoreRollbackSession(work, session.ID()); err == nil || !strings.Contains(err.Error(), "a.txt") {
		t.Fatalf("expected reported conflict on a.txt, got %v", err)
	}
	data, err := os.ReadFile(filepath.Join(shared, "b.txt"))
	if err != nil || string(data) != "assisted" {
		t.Fatalf("despite a conflict, restore touched b.txt: %q, err=%v", data, err)
	}

	post := filepath.Join(session.stagingDir(), "00000000000000000002.after.json")
	if err := os.Remove(post); err != nil {
		t.Fatal(err)
	}
	if err := restoreRollbackSession(work, session.ID()); err == nil ||
		!strings.Contains(err.Error(), "中断") || !strings.Contains(err.Error(), "originals") {
		t.Fatalf("missing post-state must identify original data and interruption, got %v", err)
	}
}

func TestRollbackStoreIdempotentResumeAfterPartialRestoreFailure(t *testing.T) {
	session, shared, work := rollbackTestSession(t)
	putRollbackTestFile(t, shared, "a.txt", "orig-a")
	putRollbackTestFile(t, shared, "b.txt", "orig-b")

	for _, name := range []string{"a.txt", "b.txt"} {
		if err := session.apply("modify", []string{name}, func() error {
			return os.WriteFile(filepath.Join(shared, name), []byte("modified-"+name), 0600)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := session.apply("create", []string{"created.txt"}, func() error {
		return os.WriteFile(filepath.Join(shared, "created.txt"), []byte("session-work"), 0600)
	}); err != nil {
		t.Fatal(err)
	}

	// 模拟恢复中途在第 2 个文件处因文件被占用中断：已写入 restore-plan.json 且 a.txt 已还原，b.txt 与 created.txt 尚未处理
	targets := []string{"a.txt", "b.txt", "created.txt"}
	currentBeforeRestore, err := scanRollbackPaths(session.box.lockedRoot, targets, "")
	if err != nil {
		t.Fatal(err)
	}
	// 先手工完成完整恢复拿到精确 desired，再回退 b.txt 模拟“恢复到一半中断”
	origAInfo, _ := os.Stat(filepath.Join(shared, "a.txt"))
	_ = origAInfo
	if err := restoreRollbackSession(work, session.ID()); err != nil {
		t.Fatal(err)
	}
	desiredAfterFull, err := scanRollbackPaths(session.box.lockedRoot, targets, "")
	if err != nil {
		t.Fatal(err)
	}
	// 移除 restored.json，写入 restore-plan.json，并把 b.txt 放回恢复前的 modified 状态（a.txt 已处于还原态）
	_ = os.Remove(filepath.Join(session.stagingDir(), "restored.json"))
	if err := writeRollbackJSON(filepath.Join(session.stagingDir(), "restore-plan.json"), rollbackRestorePlan{
		Targets:         targets,
		ExpectedCurrent: currentBeforeRestore,
		Desired:         desiredAfterFull,
	}); err != nil {
		t.Fatal(err)
	}
	bCur := currentBeforeRestore["b.txt"]
	if err := os.WriteFile(filepath.Join(shared, "b.txt"), []byte("modified-b.txt"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(filepath.Join(shared, "b.txt"), bCur.Modified, bCur.Modified)

	// 再次执行恢复必须幂等完成剩余项，而不是误判已还原的 a.txt 为外部冲突锁死！
	if err := restoreRollbackSession(work, session.ID()); err != nil {
		t.Fatalf("idempotent retry after partial restore failed: %v", err)
	}
	for name, want := range map[string]string{"a.txt": "orig-a", "b.txt": "orig-b"} {
		got, rErr := os.ReadFile(filepath.Join(shared, name))
		if rErr != nil || string(got) != want {
			t.Fatalf("after partial retry %s = %q (%v), want %q", name, got, rErr, want)
		}
	}
}

func TestRollbackStoreRejectsMissingBackupBeforeMutation(t *testing.T) {
	session, shared, _ := rollbackTestSession(t)
	putRollbackTestFile(t, shared, "protected.txt", "base")
	if err := os.Remove(filepath.Join(session.stagingDir(), "originals")); err != nil {
		t.Fatal(err)
	}
	called := false
	err := session.apply("write", []string{"protected.txt"}, func() error {
		called = true
		return nil
	})
	if err == nil || called {
		t.Fatalf("mutation ran without a durable original: err=%v, called=%v", err, called)
	}
}
