package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type discardConn struct{}

func (discardConn) Read(_ []byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)        { return len(p), nil }
func (discardConn) Close() error                       { return nil }
func (discardConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (discardConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (discardConn) SetDeadline(_ time.Time) error      { return nil }
func (discardConn) SetReadDeadline(_ time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(_ time.Time) error { return nil }

func BenchmarkFlatePool(b *testing.B) {
	raw := bytes.Repeat([]byte("remote-assist-v0.5.0-structured-log-line-for-compression-benchmark\n"), 4096)
	raw = raw[:256*1024]
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, comp := maybeCompressBlock(raw, false)
		if !comp || len(out) == 0 {
			b.Fatal("expected compressible block")
		}
	}
}

func BenchmarkSecureFrameSeal(b *testing.B) {
	var key [32]byte
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		b.Fatal(err)
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		b.Fatal(err)
	}
	sec := NewSecureFrameConn(discardConn{}, aead, aead)
	defer sec.Close()

	payload := make([]byte, 256*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := sec.sealAndWriteWire(frameChunkPush, uint64(i+1), payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCompressExecOutput(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("\x1b[32m[INFO]\x1b[0m Build started...\r\n")
	for i := 0; i < 50; i++ {
		sb.WriteString("Downloading shards 10%\rDownloading shards 55%\rDownloading shards 100%\r\n")
	}
	for i := 0; i < 120; i++ {
		sb.WriteString("Polling worker status: waiting for completion...\r\n")
	}
	sb.WriteString("\x1b]0;terminal-title\x07Done OK.\r\n")
	sample := sb.String()

	b.SetBytes(int64(len(sample)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := CompressExecOutput(sample, false)
		if len(out) == 0 {
			b.Fatal("unexpected empty output")
		}
	}
}
