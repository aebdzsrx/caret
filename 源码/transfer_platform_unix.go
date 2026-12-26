//go:build !windows

package main

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

func isFileLockedError(err error) bool {
	if err == nil {
		return false
	}
	if strings.Contains(err.Error(), fileLockedErrPrefix) {
		return true
	}
	if errors.Is(err, syscall.ETXTBSY) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && errno == syscall.ETXTBSY
}

func isTargetFileLockedError(_ *os.Root, _ string, err error) bool {
	return isFileLockedError(err)
}

func isHardLinkUnsupported(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.EXDEV) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) {
		return true
	}
	var errno syscall.Errno
	return errors.As(err, &errno) && (errno == syscall.ENOTSUP || errno == syscall.EOPNOTSUPP ||
		errno == syscall.EXDEV || errno == syscall.EPERM || errno == syscall.ENOSYS)
}
