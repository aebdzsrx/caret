//go:build unix

package main

import (
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// configureProcessGroup 让被控命令运行在独立进程组中：
// 取消时先发 SIGTERM，若 2s 后进程组仍存续则升级为 SIGKILL；
// 命令结束收尾时（无论超时取消还是父 shell 正常退出）同步核查进程组内是否有脱管后台孤儿进程残留，当场清场且无 PGID 重用误杀窗口。
func configureProcessGroup(cmd *exec.Cmd) (attachAfterStart func(), cleanup func()) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var once sync.Once
	doneCh := make(chan struct{})

	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		pgid := cmd.Process.Pid
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		go func(targetPGID int) {
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-doneCh:
				return
			case <-timer.C:
				if syscall.Kill(-targetPGID, 0) == nil {
					_ = syscall.Kill(-targetPGID, syscall.SIGKILL)
				}
			}
		}(pgid)
		return nil
	}

	return func() {}, func() {
		once.Do(func() {
			close(doneCh)
			if cmd.Process != nil {
				pgid := cmd.Process.Pid
				if pgid > 1 && syscall.Kill(-pgid, 0) == nil {
					_ = syscall.Kill(-pgid, syscall.SIGKILL)
				}
			}
		})
	}
}

func decodePlatformExecBytes(raw []byte) string {
	return string(raw)
}

func decodePlatformStreamChunk(combined []byte) (emit []byte, pending []byte) {
	return append([]byte(nil), combined...), nil
}
