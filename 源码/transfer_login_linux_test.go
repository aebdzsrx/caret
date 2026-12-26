package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestLinuxLeaseHeadless(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	t.Setenv("XDG_RUNTIME_DIR", base)
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	job, _, _ := leaseFixture(t)
	s, err := localLeaseStore(job.Work)
	if err != nil {
		t.Fatal(err)
	}
	if linuxLeaseMode() != "manual" {
		t.Fatal("expected foreground")
	}
	if err = s.save(job); err != nil {
		t.Fatal(err)
	}
	s.prune()
	if !s.current(job.ID) || hasLeaseLogin(s.startup) {
		t.Fatal("manual resume lost")
	}
	if err = s.cancel(job.ID); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "systemd")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, "private"))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if linuxLeaseMode() != "user" {
		t.Fatal("expected user mode")
	}
	if err = s.save(job); err != nil {
		t.Fatal(err)
	}
	paths := leaseLoginFiles(s.startup)
	data, err := os.ReadFile(paths[1])
	exe, exeErr := os.Executable()
	if exeErr != nil {
		t.Fatal(exeErr)
	}
	wantExec := "ExecStart=:" + strconv.Quote(strings.ReplaceAll(exe, "%", "%%")) + " --workdir " + strconv.Quote(strings.ReplaceAll(job.Work, "%", "%%")) + " --resume-transfer=" + job.ID
	if err != nil || !strings.Contains(string(data), "ExecStart=:\"") || strings.Contains(string(data), "ExecStart=\":") || !strings.Contains(string(data), wantExec) || !strings.Contains(string(data), "RuntimeMaxSec=3h") {
		t.Fatal("invalid unit", err)
	}
	t.Setenv("DISPLAY", ":1")
	if err = s.cancel(job.ID); err != nil || hasLeaseLogin(s.startup) {
		t.Fatal("cleanup", err)
	}
}
