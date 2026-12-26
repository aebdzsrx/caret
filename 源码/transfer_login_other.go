//go:build !linux && !windows

package main

func leaseLoginPath(base, name string) string {
	return ""
}

func leaseLoginFiles(path string) []string {
	if path == "" {
		return nil
	}
	return []string{path}
}

func installLeaseLogin(path, id, work string) error {
	return nil
}

func leaseLoginHint() string {
	return "纯终端前台续传，无自动启动；重启后打开程序选 3 → 1 继续"
}
