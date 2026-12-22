package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func v09FullBox(t *testing.T, mode string) (*FSBox, *fullBackupSession, string, string) {
	t.Helper()
	shared, work := t.TempDir(), t.TempDir()
	box, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	box.rollbackWorkDir = work
	s, err := newFullBackupSession(work, box, mode)
	if err != nil {
		t.Fatal(err)
	}
	s.freeSpaceFn = func(string) (uint64, uint64) { return 1 << 40, 1 << 40 }
	box.fullBackup = s
	return box, s, shared, work
}

func TestV09MicroMixedAndChainedMove(t *testing.T) {
	box, s, shared, work := v09FullBox(t, BackupModeMicro)
	src, mid, dst, existing := filepath.Join(shared, "src"), filepath.Join(shared, "mid"), filepath.Join(shared, "dst"), filepath.Join(shared, "existing")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	putRollbackTestFile(t, src, "small", "original")
	big := bytes.Repeat([]byte{'x'}, int(microBackupMaxSingleBytes)+1)
	if err := os.WriteFile(filepath.Join(src, "large"), big, 0600); err != nil {
		t.Fatal(err)
	}
	putRollbackTestFile(t, shared, "existing", "previous destination")
	virt := filepath.ToSlash
	if err := box.mutateWithRollback("fs.delete", []string{virt(existing)}, func() error { return box.Delete(virt(existing), false) }); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{src, mid}, {mid, dst}, {filepath.Join(dst, "large"), existing}} {
		a, b := virt(pair[0]), virt(pair[1])
		if err := box.mutateWithRollback("fs.move", []string{a, b}, func() error { return box.Move(a, b) }); err != nil {
			t.Fatal(err)
		}
	}
	s.FinalizeSession()
	for _, force := range []bool{false, true} {
		if err := restoreRollbackSessionWithForce(work, s.ID(), force); err == nil || !strings.Contains(err.Error(), "部分恢复") {
			t.Fatalf("expected partial restore, got %v", err)
		}
		if got, err := os.ReadFile(existing); err != nil || !bytes.Equal(got, big) {
			t.Fatalf("only moved copy was changed: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(src, "small")); err != nil || string(got) != "original" {
			t.Fatalf("small restore = %q, %v", got, err)
		}
		if _, err := os.Stat(filepath.Join(dst, "small")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("duplicate small file: %v", err)
		}
	}
}

func TestV09RollbackTypeSwitchAndArchiveFailure(t *testing.T) {
	for _, mode := range []string{BackupModeFolderFull, BackupModeDeepTx} {
		t.Run(mode, func(t *testing.T) {
			var box *FSBox
			var id, shared, work string
			v := func(s string) string { return s }
			if mode == BackupModeFolderFull {
				s, folder, wd := rollbackTestSession(t)
				box, id, shared, work = s.box, s.info.ID, folder, wd
				box.rollback = s
			} else {
				b, s, folder, wd := v09FullBox(t, mode)
				box, id, shared, work = b, s.ID(), folder, wd
				v = func(s string) string { return filepath.ToSlash(filepath.Join(shared, s)) }
			}
			putRollbackTestFile(t, shared, "config", "initial")
			if err := box.mutateWithRollback("fs.delete", []string{v("config")}, func() error { return box.Delete(v("config"), false) }); err != nil {
				t.Fatal(err)
			}
			if err := box.mutateWithRollback("fs.write", []string{v("config/sub/new")}, func() error {
				_, err := box.Write(v("config/sub/new"), []byte("new child"), 0, true)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			store := filepath.Join(work, "rollback", id)
			putRollbackTestFile(t, store, "replaced", "cannot be a directory")
			if err := restoreRollbackSession(work, id); err == nil || !strings.Contains(err.Error(), "保留当前文件") {
				t.Fatalf("wanted archive failure before deleting: %v", err)
			}
			if got, err := os.ReadFile(filepath.Join(shared, "config", "sub", "new")); err != nil || string(got) != "new child" {
				t.Fatalf("child was lost: %q, %v", got, err)
			}
			if err := os.Remove(filepath.Join(store, "replaced")); err != nil {
				t.Fatal(err)
			}
			if err := restoreRollbackSession(work, id); err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(filepath.Join(shared, "config")); err != nil || string(got) != "initial" {
				t.Fatalf("original type not restored: %q, %v", got, err)
			}
		})
	}
}

func TestV09RollbackRechecksBeforePublishing(t *testing.T) {
	for _, mode := range []string{BackupModeDeepTx, BackupModeFolderFull} {
		t.Run(mode, func(t *testing.T) {
			shared, originals := t.TempDir(), t.TempDir()
			filename := filepath.Join(shared, "config")
			putRollbackTestFile(t, shared, "config", "session")
			originalSHA := fmt.Sprintf("%x", sha256.Sum256([]byte("before!")))
			putRollbackTestFile(t, originals, originalSHA, "before!")
			root, err := os.OpenRoot(shared)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			snap, err := inspectCurrentHostSnap(nil, filename, "", 1024)
			if err != nil {
				t.Fatal(err)
			}
			folderState, err := scanRollbackPaths(root, []string{"config"}, "")
			if err != nil {
				t.Fatal(err)
			}
			putRollbackTestFile(t, shared, "config", "outside")
			if err := os.Chtimes(filename, snap.Modified, snap.Modified); err != nil {
				t.Fatal(err)
			}

			if mode == BackupModeFolderFull {
				desired := folderState["config"]
				desired.SHA = originalSHA
				err = writeRollbackOriginal(root, "config", desired, originals, func() error {
					return checkFolderRollbackTarget(root, "config", folderState["config"], true)
				})
			} else {
				e := &fullBackupEntry{HostPath: filename, VirtPath: "config", Baseline: snap}
				e.Baseline.SHA = originalSHA
				err = writeFullBackupOriginalHostFile(e, originals, func() error { return checkFullRollbackTarget(e, snap) })
			}
			if err == nil || !strings.Contains(err.Error(), "已变化") {
				t.Fatalf("expected conflict before publication, got %v", err)
			}
			if got, err := os.ReadFile(filename); err != nil || string(got) != "outside" {
				t.Fatalf("outside edit was lost: %q, %v", got, err)
			}
		})
	}
}

func TestV09ArchiveWALCrashRecovery(t *testing.T) {
	for _, stage := range []string{"before publication", "after publication", "external edit"} {
		t.Run(stage, func(t *testing.T) {
			_, s, shared, work := v09FullBox(t, BackupModeDeepTx)
			file := filepath.Join(shared, "conf")
			putRollbackTestFile(t, shared, "conf", "original")
			newData := "committed"
			_, err := s.beforeArchivePublish(nil, file, fullFileSnap{Existed: true, Size: int64(len(newData)), SHA: fmt.Sprintf("%x", sha256.Sum256([]byte(newData)))})
			if err != nil {
				t.Fatal(err)
			}
			if stage == "after publication" {
				putRollbackTestFile(t, shared, "conf", newData)
			}
			if stage == "external edit" {
				putRollbackTestFile(t, shared, "conf", "unrelated")
			}
			wal, err := os.OpenFile(filepath.Join(s.dir, archiveWALName), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			_, err = wal.WriteString(`{"seq":2`)
			if err := errors.Join(err, wal.Close()); err != nil {
				t.Fatal(err)
			}
			err = restoreRollbackSession(work, s.ID())
			want := "original"
			if stage == "external edit" {
				want = "unrelated"
				if err == nil {
					t.Fatal("overwrote an external edit")
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(file); err != nil || string(got) != want {
				t.Fatalf("got %q, want %q (%v)", got, want, err)
			}
		})
	}
}

func TestV09BackupPrepareFiltersAndLimit(t *testing.T) {
	_, s, shared, _ := v09FullBox(t, BackupModeDeepTx)
	dep := filepath.Join(shared, "node_modules")
	if err := os.Mkdir(dep, 0700); err != nil {
		t.Fatal(err)
	}
	putRollbackTestFile(t, dep, "dep", "dependency")
	putRollbackTestFile(t, shared, "normal", "source")
	q := BackupTxRequest{Action: "prepare", Paths: []string{filepath.ToSlash(shared)}}
	rep, err := s.HandleBackupTx(nil, q, "test")
	if err != nil || rep.Complete == nil || !*rep.Complete || len(rep.FilteredDirs) != 1 || !strings.HasSuffix(rep.FilteredDirs[0], "/node_modules") {
		t.Fatalf("unexpected reply: %+v, %v", rep, err)
	}
	q.Paths = []string{filepath.ToSlash(dep)}
	rep, err = s.HandleBackupTx(nil, q, "test")
	if err != nil || rep.Complete == nil || !*rep.Complete || len(rep.FilteredDirs) != 0 || rep.NewlyProtectedFiles != 1 {
		t.Fatalf("explicit directory not scanned: %+v, %v", rep, err)
	}
	walk := maxTxPrepareWalkFiles
	var st baselineStats
	if err := s.baselineHostPathLocked(nil, shared, filepath.ToSlash(shared), true, true, &walk, &st); err != nil || !st.incomplete || len(st.warnings) != 1 {
		t.Fatalf("scan cap not reported: %+v, %v", st, err)
	}
}

type v09TruncateOnWrite struct{ once func() error }

func (w *v09TruncateOnWrite) Write(p []byte) (int, error) {
	if w.once != nil {
		before := w.once
		w.once = nil
		if err := before(); err != nil {
			return 0, err
		}
	}
	return io.Discard.Write(p)
}
func TestV09ArchiveRejectsShortenedSource(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "log")
	putRollbackTestFile(t, dir, "log", "previous contents")
	_, err := PackLocalDirTarGz(context.Background(), file, &v09TruncateOnWrite{once: func() error { return os.Truncate(file, 5) }})
	if err == nil || !strings.Contains(err.Error(), "截短") {
		t.Fatalf("expected short file rejection, got %v", err)
	}
}
