package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func snapshotRollbackMetadata(_ *os.File) (string, error) {
	return "", nil
}

func validateRollbackMetadata(_ string) error {
	return nil
}

func restoreRollbackMetadata(_ *os.Root, _ string, _ string) error {
	return nil
}

func rollbackFileIdentity(file *os.File) (string, uint64, error) {
	var info syscall.ByHandleFileInformation
	err := syscall.GetFileInformationByHandle(syscall.Handle(file.Fd()), &info)
	if err == nil && info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", 0, fmt.Errorf("无法保存重解析点")
	}
	return fmt.Sprintf("%x:%x:%x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), uint64(info.NumberOfLinks), err
}

var rollbackMoveFileEx = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileExW")

func publishRollbackFile(source, dest string) error {
	oldName, err := syscall.UTF16PtrFromString(source)
	if err != nil {
		return err
	}
	newName, err := syscall.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	const moveReplaceWriteThrough = 0x1 | 0x8 // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
	ok, _, callErr := rollbackMoveFileEx.Call(uintptr(unsafe.Pointer(oldName)), uintptr(unsafe.Pointer(newName)), moveReplaceWriteThrough)
	if ok == 0 {
		return callErr
	}
	return nil
}

func syncRollbackDirectory(string) error { return nil }
