package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
)

var ErrTransferReconnectDenied = errors.New("对方未批准文件传输重连")
var errDownloadHashTimeout = errors.New("等待远端整文件哈希超时，已保留临时文件供续传")
var errTransferAborted = errors.New("文件校验或传输已被中断")

func isDownloadSessionUnavailable(sess *MuxSession, err error) bool {
	if err == nil {
		return false
	}
	var remoteErr *rpcRemoteError
	if errors.As(err, &remoteErr) || errors.Is(err, errDownloadHashTimeout) {
		return false
	}
	if IsNotSentError(err) {
		return true
	}
	var sendErr *rpcSendError
	if errors.As(err, &sendErr) || errors.Is(err, errRPCResponseTimeout) {
		return true
	}
	if sess != nil {
		select {
		case <-sess.Done():
			return true
		default:
		}
	}
	return false
}

// DownloadRemoteFileResilient 在网络会话失败后重新获取会话，并从本地已校验前缀续传。
// 若底层会话仍存活（如仅发生单批次瞬时超时），不误杀共享会话上的其他并发操作。
func DownloadRemoteFileResilient(
	ctx context.Context,
	getSession func(context.Context, int) (*MuxSession, error),
	remotePath string,
	localDest string,
	onProgress func(TransferProgress),
) (string, error) {
	if getSession == nil {
		return "", errors.New("未提供下载会话连接器")
	}

	backoff := 500 * time.Millisecond
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}

		sess, err := getSession(ctx, attempt)
		if err == nil && sess != nil {
			var saved string
			saved, err = DownloadRemoteFile(ctx, sess, remotePath, localDest, onProgress)
			if err == nil {
				return saved, nil
			}
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if !isDownloadSessionUnavailable(sess, err) {
				return "", err
			}
			if !isSessionClosed(sess) && !sess.ProbeAlive(2*time.Second) {
				go sess.ForceClose(fmt.Errorf("下载会话中断：%w", err))
			}
		} else if err == nil {
			err = errors.New("下载会话连接器未返回有效会话")
		}
		if errors.Is(err, ErrTransferReconnectDenied) || errors.Is(err, errUploadReconnectUnavailable) {
			return "", err
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
		if backoff < 5*time.Second {
			backoff *= 2
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
		}
	}
}

// DownloadRemoteFile 通过单句柄二进制块流（pull_v2）分块校验下载远端文件到本地。
func DownloadRemoteFile(
	ctx context.Context,
	sess *MuxSession,
	remotePath string,
	localDest string,
	onProgress func(TransferProgress),
) (string, error) {
	if sess == nil {
		return "", errors.New("下载会话为空")
	}
	return downloadRemoteFileV2(ctx, sess, remotePath, localDest, onProgress)
}

func downloadHashTimeout(size int64) time.Duration {
	const baseline = 2 * time.Minute
	const maximum = 2 * time.Hour
	// 为慢盘留出扫描时间，按 16 MiB/s 估算额外预算。
	extraSeconds := max(0, min(size/(16<<20), int64((maximum-baseline)/time.Second)))
	return baseline + time.Duration(extraSeconds)*time.Second
}

type downloadHashReader struct {
	ctx         context.Context
	sessionDone <-chan struct{}
	abortCh     <-chan struct{}
	closeCh     <-chan struct{}
	source      io.Reader
}

func (r downloadHashReader) Read(p []byte) (int, error) {
	if r.ctx != nil {
		select {
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		default:
		}
	}
	select {
	case <-r.sessionDone:
		return 0, context.Canceled
	case <-r.abortCh:
		return 0, errTransferAborted
	case <-r.closeCh:
		return 0, errTransferAborted
	default:
		return r.source.Read(p)
	}
}

func hashDownloadFile(ctx context.Context, sessionDone <-chan struct{}, source io.Reader) (string, error) {
	return hashInterruptible(ctx, sessionDone, nil, source)
}

func hashInterruptible(ctx context.Context, sessionDone, abortCh <-chan struct{}, source io.Reader) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, downloadHashReader{
		ctx:         ctx,
		sessionDone: sessionDone,
		abortCh:     abortCh,
		source:      source,
	}); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
