package ws

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestFragmentedMessageSurvivesInterleavedPing(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	wsConn := NewConn(client, nil, true)

	writeFrame := func(w io.Writer, fin bool, opcode byte, payload []byte) error {
		if len(payload) >= 126 {
			return errors.New("测试载荷过长")
		}
		header := [2]byte{opcode, byte(len(payload))}
		if fin {
			header[0] |= 0x80
		}
		if _, err := w.Write(header[:]); err != nil {
			return err
		}
		_, err := w.Write(payload)
		return err
	}

	// 先起并发排空，避免 net.Pipe 上“客户端写 Pong / 服务端写续传帧”互相等成死锁。
	go func() { _, _ = io.Copy(io.Discard, server) }()
	go func() {
		_ = writeFrame(server, false, 0x2, []byte("hello"))
		_ = writeFrame(server, true, 0x9, []byte("hb")) // 分片中间插入 Ping
		_ = writeFrame(server, true, 0x0, []byte(" world"))
	}()

	got := make([]byte, len("hello world"))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(wsConn, got)
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("分片消息读取失败（Ping 截断回归）：%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("等待分片消息超时")
	}
	if string(got) != "hello world" {
		t.Fatalf("分片消息被截断：got %q want %q", got, "hello world")
	}
}
