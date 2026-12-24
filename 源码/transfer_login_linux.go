package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func leaseLoginPath(base, name string) string {
	return filepath.Join(base, "autostart", name+".desktop")
}

// 旧桌面登录项和新用户单元按同一工作目录命名，清理时不依赖当前登录环境。
func leaseLoginFiles(path string) []string {
	files := []string{path}
	if !strings.HasSuffix(path, ".desktop") || !strings.HasPrefix(filepath.Base(path), "RemoteAssist-Transfer-") {
		return files
	}
	base := filepath.Join(filepath.Dir(filepath.Dir(path)), "systemd", "user")
	unit := strings.TrimSuffix(filepath.Base(path), ".desktop") + ".service"
	return append(files, filepath.Join(base, "default.target.wants", unit), filepath.Join(base, unit))
}

func linuxLeaseMode() string {
	if os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" {
		return "desktop"
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	if fi, e := os.Stat(filepath.Join(dir, "systemd", "private")); e == nil && fi.Mode()&os.ModeSocket != 0 {
		return "user"
	}
	return "manual"
}

func leaseLoginHint() string {
	switch linuxLeaseMode() {
	case "desktop":
		return "双方确认后添加临时桌面登录项，登录后续传"
	case "user":
		return "双方确认后添加临时 systemd 用户服务，用户管理器再次启动时续传"
	default:
		return "纯终端前台续传，无自动启动；重启后打开程序选 3 → 1 继续"
	}
}

func installLeaseLogin(path, id, work string) error {
	mode := linuxLeaseMode()
	if mode == "manual" {
		return nil
	}
	err := writeLeaseLogin(mode, path, id, work)
	if err != nil {
		if e := clearLeaseLogin(path); e != nil {
			return errors.Join(err, e)
		}
		uiLine("本机未能添加登录项，仍可前台续传；重启后打开程序选 3 → 1。原因：" + sanitizeSingleLine(err.Error()))
	}
	return nil
}

func writeLeaseLogin(mode, path, id, work string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.ContainsAny(exe+work, "\n\r\t") {
		return errors.New("程序路径包含特殊控制字符")
	}
	if mode == "user" {
		files := leaseLoginFiles(path)
		if len(files) != 3 {
			return errors.New("托管路径无效")
		}
		link, unit := files[1], files[2]
		if err = os.MkdirAll(filepath.Dir(link), 0700); err != nil {
			return err
		}
		// 固定参数，不使用 shell，不传任务密钥；用户管理器重启才运行，不改开机或驻留策略。
		quote := func(v string) string { return strconv.Quote(strings.ReplaceAll(v, "%", "%%")) }
		data := "[Unit]\nDescription=Remote Assist - single file transfer (3h)\n[Service]\nType=simple\nRuntimeMaxSec=3h\nRestart=no\nExecStart=" + quote(":"+exe) + " --workdir " + quote(work) + " --resume-transfer=" + id + "\n"
		if err = createLeaseEntry(unit, data); err != nil {
			return err
		}
		if err = os.Symlink("../"+filepath.Base(unit), link); err != nil {
			return err
		}
		uiLine("重新登录后查看后台进度：journalctl --user -fu " + filepath.Base(unit))
		return nil
	}
	quote := strings.NewReplacer("\\", "\\\\\\\\", "\"", "\\\\\"", "$", "\\\\$", "%", "%%", string(rune(96)), "\\\\"+string(rune(96)))
	data := "[Desktop Entry]\nType=Application\nName=终端远程协助 · 三小时单文件续传\nTerminal=true\nExec=\"" + quote.Replace(exe) + "\" --workdir \"" + quote.Replace(work) + "\" --resume-transfer=" + id + "\n"
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return createLeaseEntry(path, data)
}

func createLeaseEntry(path, data string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(data)
	return errors.Join(err, f.Close())
}
