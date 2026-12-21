package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestRollbackStoreSupportsWindowsDownloadedADSAndHiddenFiles(t *testing.T) {
	session, shared, work := rollbackTestSession(t)
	box := session.box

	// 1. 模拟浏览器/微信下载带 :Zone.Identifier:$DATA 替代数据流与只读属性的文件
	downloaded := filepath.Join(shared, "downloaded.cfg")
	if err := os.WriteFile(downloaded, []byte("prod=true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// 在 NTFS 上附加标准 MOTW 标记流（若临时盘不支持 ADS 则忽略附加错误）
	_ = os.WriteFile(downloaded+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0600)

	// 2. 模拟带 HIDDEN / NOT_CONTENT_INDEXED 属性的文件（如 .env / 关闭索引的开发目录）
	hidden := filepath.Join(shared, ".env")
	if err := os.WriteFile(hidden, []byte("KEY=v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if p, err := syscall.UTF16PtrFromString(hidden); err == nil {
		_ = syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_HIDDEN|0x2000)
	}

	if err := session.apply("edit-downloaded", []string{"downloaded.cfg"}, func() error {
		_, err := box.Write("downloaded.cfg", []byte("prod=false\n"), 0, true)
		return err
	}); err != nil {
		t.Fatalf("rollback rejected Windows downloaded file with Zone.Identifier ADS: %v", err)
	}

	if err := session.apply("edit-hidden", []string{".env"}, func() error {
		_, err := box.Write(".env", []byte("KEY=v2\n"), 0, true)
		return err
	}); err != nil {
		t.Fatalf("rollback rejected Windows hidden/non-indexed file: %v", err)
	}

	// 3. 多重硬链接仍必须被严格拦截以保证回滚边界诚实可靠
	linkedOrig := filepath.Join(shared, "hard1.txt")
	linkedPeer := filepath.Join(shared, "hard2.txt")
	if err := os.WriteFile(linkedOrig, []byte("shared-inode"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(linkedOrig, linkedPeer); err == nil {
		if err := session.apply("write-hardlink", []string{"hard1.txt"}, func() error {
			return os.WriteFile(linkedOrig, []byte("changed"), 0600)
		}); err == nil {
			t.Fatal("expected multi-hardlink file to be rejected by full rollback")
		}
		_ = os.Remove(linkedPeer)
		_ = os.Remove(linkedOrig)
	}

	if err := restoreRollbackSession(work, session.ID()); err != nil {
		t.Fatalf("restoreRollbackSession failed on Windows real-world files: %v", err)
	}
	if got, err := os.ReadFile(downloaded); err != nil || string(got) != "prod=true\n" {
		t.Fatalf("downloaded.cfg restore mismatch: %q (%v)", got, err)
	}
	if got, err := os.ReadFile(hidden); err != nil || string(got) != "KEY=v1\n" {
		t.Fatalf(".env restore mismatch: %q (%v)", got, err)
	}
}
