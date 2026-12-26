//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	winErrInvalidFunction  syscall.Errno = 1
	winErrNotSameDevice    syscall.Errno = 17
	winErrSharingViolation syscall.Errno = 32
	winErrLockViolation    syscall.Errno = 33
	winErrNotSupported     syscall.Errno = 50
)

func isFileLockedError(err error) bool {
	if err == nil {
		return false
	}
	if strings.Contains(err.Error(), fileLockedErrPrefix) {
		return true
	}
	if errors.Is(err, winErrSharingViolation) || errors.Is(err, winErrLockViolation) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == winErrSharingViolation || errno == winErrLockViolation)
}

func isTargetFileLockedError(root *os.Root, rel string, err error) bool {
	if isFileLockedError(err) {
		return true
	}
	if root == nil || rel == "" || !errors.Is(err, os.ErrPermission) {
		return false
	}
	st, lErr := root.Lstat(rel)
	if lErr != nil || !st.Mode().IsRegular() {
		return false
	}
	full := filepath.Join(root.Name(), rel)
	p16, pErr := syscall.UTF16PtrFromString(full)
	if pErr != nil {
		return false
	}
	const accessDelete uint32 = 0x00010000
	h, cErr := syscall.CreateFile(p16, accessDelete, 0, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if cErr == nil {
		_ = syscall.CloseHandle(h)
		return false
	}
	return isFileLockedError(cErr)
}

func isHardLinkUnsupported(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, winErrInvalidFunction) || errors.Is(err, winErrNotSupported) || errors.Is(err, winErrNotSameDevice) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == winErrInvalidFunction || errno == winErrNotSupported || errno == winErrNotSameDevice)
}
