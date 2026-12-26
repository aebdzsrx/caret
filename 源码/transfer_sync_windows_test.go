//go:build windows

package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

func lockExistingFileForTransferTest(t *testing.T, targetPath string) func() {
	t.Helper()
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	p16, err := syscall.UTF16PtrFromString(abs)
	if err != nil {
		t.Fatal(err)
	}
	// 仅允许读共享，禁止写与删除/重命名，触发 Windows ERROR_SHARING_VIOLATION (32)
	h, err := syscall.CreateFile(p16, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = syscall.CloseHandle(h)
	}
}
