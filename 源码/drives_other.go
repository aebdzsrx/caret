//go:build !windows

package main

func listWindowsDrives() []FileItem {
	return nil
}
