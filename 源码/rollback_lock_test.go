package main

import "testing"

func TestRollbackLockExcludesOtherWindows(t *testing.T) {
	dir := t.TempDir()
	first, err := acquireRollbackLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := acquireRollbackLock(dir); err == nil {
		second()
		first()
		t.Fatal("a second window acquired the rollback lock")
	}
	first()
	reopened, err := acquireRollbackLock(dir)
	if err != nil {
		t.Fatalf("could not reopen after leaving the first window: %v", err)
	}
	reopened()
}
