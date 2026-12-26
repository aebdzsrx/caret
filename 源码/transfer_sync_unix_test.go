//go:build !windows

package main

import "testing"

func lockExistingFileForTransferTest(t *testing.T, _ string) func() {
	t.Helper()
	return nil
}
