package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestProjectSnapshotDetectsChanges(t *testing.T) {
	rootDir := t.TempDir()
	projectDir := filepath.Join(rootDir, "files")
	write := func(name, contents string) {
		t.Helper()
		local := filepath.Join(projectDir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(local), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(local, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	hash := func(contents string) string {
		sum := sha256.Sum256([]byte(contents))
		return hex.EncodeToString(sum[:])
	}
	write("main.cpp", "original")
	write("obsolete.cpp", "remove")
	write(".idea/tracked.xml", "before")
	write(".git/config", "ignored")
	snapshot := projectSnapshot{RemoteDir: "/", PeerID: "peer"}
	if err := snapshot.seed(t.Context(), projectDir); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Files) != 3 {
		t.Fatalf("baseline files = %v", snapshot.Files)
	}
	if err := snapshot.save(rootDir); err != nil {
		t.Fatal(err)
	}

	write("main.cpp", "modified")
	write("assets/new.txt", "")
	write(".idea/tracked.xml", "after")
	write(".idea/workspace.xml", "ignored")
	write("cmake-build-debug/subdir/output.txt", "ignored")
	if err := os.Remove(filepath.Join(projectDir, "obsolete.cpp")); err != nil {
		t.Fatal(err)
	}
	saved, err := loadProjectSnapshot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	want := []projectChange{
		{Path: ".idea/tracked.xml", OldSHA256: hash("before"), NewSHA256: hash("after")},
		{Path: "assets/new.txt", NewSHA256: hash("")},
		{Path: "main.cpp", OldSHA256: hash("original"), NewSHA256: hash("modified")},
		{Path: "obsolete.cpp", OldSHA256: hash("remove")},
	}
	changes, err := saved.changes(t.Context(), projectDir)
	if err != nil || !slices.Equal(changes, want) {
		t.Fatalf("changes = %+v, error = %v", changes, err)
	}

	for _, change := range changes {
		if change.NewSHA256 == "" {
			delete(saved.Files, change.Path)
		} else {
			saved.Files[change.Path] = change.NewSHA256
		}
	}
	if err := saved.save(rootDir); err != nil {
		t.Fatal(err)
	}
	saved, err = loadProjectSnapshot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	changes, err = saved.changes(t.Context(), projectDir)
	if err != nil || len(changes) != 0 {
		t.Fatalf("after updating the baseline, changes = %+v, error = %v", changes, err)
	}
}

func TestValidateProjectPathPortable(t *testing.T) {
	for _, name := range []string{"源码/My file.cpp", ".idea/module.xml", "src/com.hpp", "src/LPT10.txt"} {
		if err := validateProjectPath(name); err != nil {
			t.Errorf("valid path %q: %v", name, err)
		}
	}
	for _, name := range []string{".", "sub/..", "/abs", "./file", "sub/file.", "sub./file", "sub /file", "sub/file ", "sub/\x00file", "sub/CON.rb", "sub/lpt³.xml", "sub/file?.txt", "dir\\file"} {
		if err := validateProjectPath(name); err == nil {
			t.Errorf("accepted path %q", name)
		}
	}
}
