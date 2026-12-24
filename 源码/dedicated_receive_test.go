package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDedicatedReceiveDefault(t *testing.T) {
	base := t.TempDir()
	work := filepath.Join(base, "assist-local")
	if err := os.Mkdir(work, 0700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(work, "received")
	for _, dir := range []string{work, old} {
		if b, err := openDedicatedReceiveBox(work, dir); !errors.Is(err, errAssistWorkDirProtected) {
			if b != nil {
				b.Close()
			}
			t.Fatalf("expected protected directory error: %v", err)
		}
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("created protected subdirectory")
	}
	box, err := openDedicatedReceiveBox(work, defaultReceiveDir(work))
	if err != nil {
		t.Fatal(err)
	}
	defer box.Close()
	r := NewTransferReceiver(box, nil, nil)
	defer r.CloseAll()
	data := []byte("test zip contents")
	sum := sha256.Sum256(data)
	req := TransferInitReq{TransferID: [16]byte{1}, FileName: "中文 归档.zip", FileSize: int64(len(data)), BlockSize: 16 << 10, TotalChunks: 1, Fingerprint: "dedicated"}
	if _, err := r.HandleInitWithSession(nil, req); err != nil {
		t.Fatal(err)
	}
	if ack := r.HandleChunk(ChunkFrame{TransferID: req.TransferID, RawLen: uint32(len(data)), SHA256: sum, Data: data}); !ack.OK {
		t.Fatal(ack.Error)
	}
	if _, err := r.HandleCommitWithContext(t.Context(), nil, TransferCommitReq{TransferID: req.TransferID, TotalSHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(base, "received", req.FileName))
	if err != nil || string(got) != string(data) {
		t.Fatalf("saved file: %q %v", got, err)
	}
}
