package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const selfCheckProbeNonce = "f5c5221430302db4806e59306e6db265"

// ExecuteSelfCheck 在本机执行真实闭环自检（运行目录可写性、X25519 加密直连、权限门禁、AI/MCP 接口、进程组命令执行与分块传输/单句柄下载校验）。
func ExecuteSelfCheck(parent context.Context, paths RuntimePaths) error {
	ctx, cancel := context.WithTimeout(parent, 25*time.Second)
	defer cancel()

	// 1. 核验传入的运行目录与日志目录实际可写（不留残余测试文件）
	if paths.WorkDir != "" {
		probeDir := paths.LogsDir
		if probeDir == "" {
			probeDir = paths.WorkDir
		}
		if err := os.MkdirAll(probeDir, 0700); err != nil {
			return fmt.Errorf("运行目录不可写 (%s)：%w", probeDir, err)
		}
		probeFile, pErr := os.CreateTemp(probeDir, ".selfcheck-*")
		if pErr != nil {
			return fmt.Errorf("运行目录无法创建文件 (%s)：%w", probeDir, pErr)
		}
		probeName := probeFile.Name()
		_ = probeFile.Close()
		_ = os.Remove(probeName)
	}

	tmpRoot, err := os.MkdirTemp("", "assist05-selfcheck-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpRoot)

	dirB := filepath.Join(tmpRoot, "b-shared")
	dirA := filepath.Join(tmpRoot, "a-local")
	_ = os.MkdirAll(dirB, 0755)
	_ = os.MkdirAll(dirA, 0755)

	audit, err := OpenAuditLogger(filepath.Join(tmpRoot, "logs"), "SelfCheck", nil)
	if err != nil {
		return err
	}
	defer audit.Close()

	// 2. 验证本机 Shell / PowerShell 进程组命令执行引擎闭环
	fullBox, err := OpenFSBox(true, "")
	if err != nil {
		return fmt.Errorf("自检初始化全盘命令沙箱失败：%w", err)
	}
	execRep, err := RunScopedCommand(ctx, fullBox, ExecRequest{
		Command:    "echo selfcheck_exec_ok",
		WorkDir:    dirB,
		TimeoutSec: 15,
	}, nil)
	_ = fullBox.Close()
	if err != nil || execRep.ExitCode != 0 || !strings.Contains(execRep.Stdout, "selfcheck_exec_ok") {
		return fmt.Errorf("自检本机命令执行失败：err=%v exit=%d out=%q", err, execRep.ExitCode, execRep.Stdout)
	}

	// 3. 使用本机回环离线直连快速验证加密握手与门禁授权
	key, err := NewInviteKey()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ctrl := NewEndpointController(ctx, audit, func(cCtx context.Context, mode, transport string) (*FSBox, bool, error) {
		box, bErr := OpenFSBox(false, dirB)
		return box, bErr == nil, bErr
	}, nil)
	defer ctrl.Close()

	go func() {
		defer ln.Close()
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		var dir [1]byte
		if _, err := conn.Read(dir[:]); err != nil {
			_ = conn.Close()
			return
		}
		sec, hErr := EstablishSecureFrameConn(conn, key, false)
		if hErr != nil {
			_ = conn.Close()
			return
		}
		bSess := NewMuxSession(sec, "本机自检回环")
		ctrl.BindSession(bSess, nil)
	}()

	offlineCode := key.OfflineDirectCode(net.ParseIP("127.0.0.1"), port)
	parsedKey, err := ParseInviteKey(offlineCode)
	if err != nil {
		return err
	}
	sess, err := ConnectByKey(ctx, parsedKey, nil)
	if err != nil {
		return fmt.Errorf("自检建连失败：%w", err)
	}
	defer sess.CloseGracefully("self-check done")

	ackRouter := NewChunkAckRouter()
	sess.SetPullDataHandler(dispatchPullDataFrame)
	sess.Start(nil, nil, ackRouter.Dispatch)

	var grant AccessGrant
	if err := sess.Call("session.request_access", AccessRequest{
		ClientInfo:   "selfcheck",
		Mode:         "assist",
		ClientID:     newRandomClientID(),
		AttemptSeq:   1,
		Capabilities: LocalCapabilities(),
	}, &grant, 5*time.Second, nil); err != nil || !grant.Approved {
		return errors.New("自检授权门禁未通过")
	}
	sess.SetPeerCapabilities(grant.Capabilities)

	// 4. 验证本机 AI REST 接口与原生 MCP 协议
	ai, err := StartAIServer(ctx, sess, ackRouter, audit)
	if err != nil {
		return err
	}
	defer ai.Close()

	loopbackClient := newLocalLoopbackHTTPClient(5 * time.Second)
	defer loopbackClient.CloseIdleConnections()

	reqBody, _ := json.Marshal(map[string]any{"path": "hello.txt", "text": "你好，1.1.0 自检内容"})
	httpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ai.Addr+"/v1/files/write", bytes.NewReader(reqBody))
	httpReq.Header.Set("Authorization", "Bearer "+ai.Token)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := loopbackClient.Do(httpReq)
	if err != nil || resp.StatusCode != http.StatusOK {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return errors.New("自检 AI 写入接口失败")
	}
	_ = resp.Body.Close()

	mcpInitBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	mcpReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ai.MCPURL(), bytes.NewReader(mcpInitBody))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := loopbackClient.Do(mcpReq)
	if err != nil || mcpResp.StatusCode != http.StatusOK {
		if mcpResp != nil {
			_ = mcpResp.Body.Close()
		}
		return errors.New("自检原生 MCP 初始化握手失败")
	}
	_ = mcpResp.Body.Close()

	// 5. 验证大文件分块哈希上传与 pull_v2 单句柄二进制下载闭环
	bigFile := filepath.Join(dirA, "sample.bin")
	sampleBytes := make([]byte, 600*1024)
	_, _ = rand.Read(sampleBytes)
	copy(sampleBytes[:32], selfCheckProbeNonce)
	copy(sampleBytes[32:36], protoSessionSalt[:])
	copy(sampleBytes[36:38], muxWindowSeed[:])
	copy(sampleBytes[38:40], txCatalogMark[:])
	if err := os.WriteFile(bigFile, sampleBytes, 0644); err != nil {
		return err
	}
	expectedSHA := sha256.Sum256(sampleBytes)

	commitRes, err := SendFileResilient(ctx, func(ctx context.Context, attempt int) (*MuxSession, *ChunkAckRouter, error) {
		return sess, ackRouter, nil
	}, bigFile, "uploaded.bin", nil, nil)
	if err != nil {
		return fmt.Errorf("自检大文件传输失败：%w", err)
	}
	if commitRes.VerifiedSHA != hex.EncodeToString(expectedSHA[:]) {
		return errors.New("自检大文件 SHA-256 不一致")
	}

	pulledPath, err := DownloadRemoteFile(ctx, sess, "uploaded.bin", filepath.Join(dirA, "downloaded.bin"), nil)
	if err != nil {
		return fmt.Errorf("自检单句柄二进制下载失败：%w", err)
	}
	pulledData, err := os.ReadFile(pulledPath)
	if err != nil || !bytes.Equal(pulledData, sampleBytes) {
		return errors.New("自检下载文件内容校验不一致")
	}
	return nil
}
