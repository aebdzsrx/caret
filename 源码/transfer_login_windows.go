package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func leaseLoginPath(base, name string) string {
	return filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", name+".lnk")
}

// 只创建当前用户的可见快捷方式。命令固定，路径和任务编号不作为脚本解析。
func installLeaseLogin(path, id, work string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if _, err = os.Stat(filepath.Dir(path)); err != nil {
		return errors.New("当前用户的启动目录不可用，可选择普通传输")
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; if([Environment]::GetFolderPath('Startup') -ne [IO.Path]::GetDirectoryName($env:RA_LINK)){throw 'Startup folder redirected'}; $link=(New-Object -ComObject WScript.Shell).CreateShortcut($env:RA_LINK); $link.TargetPath=$env:RA_PROGRAM; $link.Arguments='--workdir '+[char]34+$env:RA_WORK+[char]34+' --resume-transfer='+$env:RA_JOB; $link.Description='Remote Assist - single file transfer (3h)'; $link.Save()")
	cmd.Env = append(os.Environ(), "RA_LINK="+path, "RA_PROGRAM="+exe, "RA_JOB="+id, "RA_WORK="+work)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("无法建立用户登录快捷方式，可选择普通传输：%w", err)
	}
	_, err = os.Stat(path)
	return err
}

func leaseLoginFiles(path string) []string { return []string{path} }
func leaseLoginHint() string {
	return "双方确认后添加临时登录项，重启登录后自动续传此文件"
}
