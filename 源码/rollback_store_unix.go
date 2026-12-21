//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func snapshotRollbackMetadata(_ *os.File) (string, error) {
	return "", nil
}

func rollbackFileIdentity(file *os.File) (string, uint64, error) {
	var info syscall.Stat_t
	if err := syscall.Fstat(int(file.Fd()), &info); err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x:%x", info.Dev, info.Ino), uint64(info.Nlink), nil
}

func publishRollbackFile(source, dest string) error {
	return os.Rename(source, dest)
}

func validateRollbackMetadata(_ string) error {
	return nil
}

func restoreRollbackMetadata(_ *os.Root, _ string, _ string) error {
	return nil
}

func syncRollbackDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
