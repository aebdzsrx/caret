//go:build !windows && !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package main

import "errors"

func lockRollbackFile(string) (func(), error) {
	return nil, errors.New("当前系统不支持恢复记录所需的进程锁")
}
