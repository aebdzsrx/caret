package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

func offerLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, sess *MuxSession, path string) error {
	s, err := localLeaseStore(cfg.WorkDir)
	if err != nil {
		return err
	}
	s.prune()
	unlock, err := s.lock()
	if err != nil {
		return errors.New("已有本机托管任务在运行")
	}
	defer unlock()
	if _, err := os.Stat(s.file); !errors.Is(err, os.ErrNotExist) {
		return errors.New("已有托管记录，请返回主菜单选择 3 管理")
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return err
	}
	uiLine("正在计算文件 SHA-256，用于锁定本次传输…")
	file, err := describeLeaseFile(ctx, path)
	if err != nil {
		return err
	}
	uiLine("等待接收方确认三小时托管…")
	var grant leaseGrant
	if err = sess.CallContext(ctx, "transfer.offer", file, &grant, 2*time.Minute, nil); err != nil {
		return err
	}
	if !grant.valid(time.Now()) || time.Since(grant.Created) > 3*time.Minute {
		return errors.New("托管时间异常，请核对双方系统时间")
	}
	t := fileLease{grant, file, true, path, cfg.WorkDir}
	if err = s.save(t); err != nil {
		return err
	}
	var ok bool
	if err = sess.CallContext(ctx, "transfer.activate", t.ID, &ok, 30*time.Second, nil); err != nil || !ok {
		var remote *rpcRemoteError
		if err == nil || errors.As(err, &remote) || IsNotSentError(err) {
			if err == nil {
				err = errors.New("接收端未确认托管")
			}
			return errors.Join(err, s.clear())
		}
		uiLine("激活回执中断，仅尝试已确认的单文件任务；可输入 0 解除。")
	}
	sess.CloseGracefully("切换到单文件托管")
	return s.run(ctx, cfg, audit, t, true)
}

// 配对通道仅协商托管。接收者亲自确认后生成全新的任务授权，只有同一连接能激活。
type leaseSetup struct {
	cfg      RuntimePaths
	dir      string
	watch    *exitWatchController
	stop     context.CancelFunc
	mu       sync.Mutex
	pending  *fileLease
	peer     *MuxSession
	store    leaseStore
	unlock   func()
	switched atomic.Bool
}

func (l *leaseSetup) take() (*fileLease, func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.switched.Load() {
		return nil, nil
	}
	return l.pending, l.unlock
}
func (l *leaseSetup) handle(ctx context.Context, sess *MuxSession, method string, body json.RawMessage) (any, error) {
	if !l.mu.TryLock() {
		return nil, errors.New("正在确认另一项申请")
	}
	defer l.mu.Unlock()
	if l.switched.Load() {
		return nil, errors.New("本次托管已激活")
	}
	if method == "transfer.activate" {
		var id string
		t := l.pending
		if json.Unmarshal(body, &id) != nil || t == nil || t.ID != id || l.peer != sess || time.Since(t.Created) > time.Minute {
			return nil, errors.New("请重新确认托管")
		}
		unlock, err := l.store.lock()
		if err != nil {
			return nil, errors.New("本机正在执行其他托管任务")
		}
		if err = l.store.save(*t); err != nil {
			unlock()
			return nil, err
		}
		l.unlock = unlock
		l.switched.Store(true)
		go func() {
			select {
			case <-sess.Done():
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
			l.stop()
		}()
		return true, nil
	}
	var file leaseFile
	if json.Unmarshal(body, &file) != nil || !file.valid() {
		return nil, errors.New("文件信息无效")
	}
	if l.pending != nil && !isSessionClosed(l.peer) && time.Since(l.pending.Created) < time.Minute {
		return nil, errors.New("已有待激活的任务")
	}
	s, err := localLeaseStore(l.cfg.WorkDir)
	if err != nil {
		return nil, err
	}
	s.prune()
	if _, e := os.Stat(s.file); !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("接收端已有托管任务")
	}
	if st, e := os.Lstat(filepath.Join(l.dir, file.Name)); e == nil && (!st.Mode().IsRegular() || st.Size() != file.Size) {
		return nil, errors.New("接收目录已有其他同名文件，请更换目录")
	}
	l.watch.Pause()
	defer l.watch.Resume()
	ask, cancel := context.WithTimeout(ctx, 100*time.Second)
	defer cancel()
	go func() {
		select {
		case <-sess.Done():
			cancel()
		case <-ask.Done():
		}
	}()
	uiCard("请求三小时单文件托管", cYellow, []string{
		uiKV("文件", file.Name+" · "+FormatBytes(file.Size)),
		uiKV("保存到", sanitizeSingleLine(filepath.Join(l.dir, file.Name))),
		uiKV("SHA-256", file.SHA),
		leaseLoginHint(),
		"如目标已有不同内容，托管不会替换它。"})
	n, err := promptChoice(ask, []string{"1  同意托管此文件", "0  拒绝本次请求"}, 1)
	if err != nil || n != 1 || ask.Err() != nil {
		return nil, errors.New("接收端未同意托管")
	}
	key, err := NewInviteKey()
	if err != nil {
		return nil, err
	}
	grant := leaseGrant{ID: newRandomClientID(), Key: key.Raw, Created: time.Now().UTC()}
	l.pending = &fileLease{grant, file, false, l.dir, l.cfg.WorkDir}
	l.peer = sess
	l.store = s
	return grant, nil
}

var errLeaseCanceled = errors.New("已解除本机托管，保留断点")

func (s leaseStore) run(parent context.Context, cfg RuntimePaths, audit *AuditLogger, t fileLease, fresh bool) error {
	if !s.current(t.ID) {
		return errors.Join(errors.New("托管记录不可用或已过期"), s.clear())
	}
	showLease(t, "三小时临时托管")
	if !hasLeaseLogin(s.startup) {
		uiLine("前台托管 · 无自动登录项，重启后请打开程序选择 3 → 1 继续。")
	}
	uiLine("仅限此文件 · 输入 0 解除本机托管，保留断点")
	audit.Record("Transfer", "lease_start", t.File.Name, t.expires().String(), true, nil)
	deadline, release := context.WithDeadline(parent, t.expires())
	defer release()
	ctx, cancel := context.WithCancelCause(deadline)
	defer cancel(nil)
	marker := s.file + "." + t.ID + ".cancel"
	check := func() bool {
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) || !s.current(t.ID) {
			cancel(errLeaseCanceled)
			return false
		}
		return true
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for check() {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	watch := newExitWatchController(ctx, func(cmd string) bool {
		if cmd == "exit" {
			cancel(errLeaseCanceled)
			return true
		}
		return false
	})
	var err error
	if check() {
		if t.Send {
			if !fresh {
				uiLine("校验待发送文件，确认没有被替换…")
				var file leaseFile
				file, err = describeLeaseFile(ctx, t.Path)
				if err == nil && file != t.File {
					err = errors.New("源文件已改变，停止托管，请重新配对")
				}
			}
			if err == nil {
				ref := newTransferRef(ctx, cfg, InviteKey{Raw: t.Key}, t.ID)
				err = sendDedicated(ctx, audit, ref, t.Path, &t)
				if cur := ref.Session(); cur != nil {
					cur.CloseGracefully("结束单文件托管")
				}
			}
		} else {
			err = receiveLease(ctx, cfg, audit, t)
		}
	} else {
		err = errLeaseCanceled
	}
	watch.Pause()
	cause := context.Cause(ctx)
	cancel(nil)
	<-finished
	// 系统关机或终端被关闭：保留本机登录项。显式取消和到期则立即清理。
	if parent.Err() != nil && err != nil && t.expires().After(time.Now()) && !errors.Is(cause, errLeaseCanceled) {
		return parent.Err()
	}
	if err != nil && !time.Now().Before(t.expires()) {
		err = errors.New("三小时托管已到期，未完成分块保留，可重新配对")
	} else if cause == errLeaseCanceled {
		err = errLeaseCanceled
	}
	audit.Record("Transfer", "lease_end", t.File.Name, fmt.Sprint(err), err == nil, nil)
	return errors.Join(err, s.clear(), removeLeaseFile(marker))
}

type leaseReceiver struct {
	task      fileLease
	ctx       context.Context
	mu        sync.Mutex
	committed bool
	done      chan struct{}
}

func (l *leaseReceiver) active() bool {
	return l.ctx.Err() == nil && time.Now().Before(l.task.expires())
}

func (l *leaseReceiver) rpc(ctx context.Context, sess *MuxSession, r *TransferReceiver, method string, body json.RawMessage) (any, error) {
	t := l.task
	f := t.File
	denied := errors.New("本通道仅限已确认的单文件托管任务")
	if !l.active() {
		return nil, denied
	}
	if method == "transfer.heartbeat" {
		var q TransferHeartbeatReq
		if json.Unmarshal(body, &q) != nil || q.TransferID != f.TID {
			return nil, denied
		}
		return map[string]bool{"ok": true}, r.HandleHeartbeat(sess, q)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active() {
		return nil, denied
	}
	switch method {
	case "transfer.init":
		var q TransferInitReq
		if json.Unmarshal(body, &q) != nil || q.FileName != f.Name || q.TransferID != f.TID || q.Fingerprint != f.Fingerprint || q.FileSize != f.Size || q.CommitSHA != f.SHA || q.DestRelPath != "" || q.TargetSHA != "" {
			return nil, denied
		}
		// 接收端可能在提交后、发送端收到回执前重启。仅在整文件一致时补回执。
		if st, err := r.box.lockedRoot.Lstat(f.Name); err == nil {
			if !st.Mode().IsRegular() || st.Size() != f.Size {
				return nil, errors.New("接收目录已有同名文件，未覆盖")
			}
			file, err := r.box.lockedRoot.Open(f.Name)
			if err != nil {
				return nil, err
			}
			defer file.Close()
			h, err := hashDownloadFile(ctx, sess.Done(), withHashProgress(file, f.Size, "核对已接收文件 SHA-256", uiLine))
			if err != nil {
				return nil, err
			}
			if h != f.SHA {
				return nil, errors.New("同名文件内容不同，未覆盖")
			}
			l.committed = true
			return TransferInitReply{TransferID: f.TID, Committed: &TransferCommitReply{SavedPath: f.Name, VerifiedSHA: h, Size: f.Size}}, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		q.FileMode = 0600
		return r.HandleInitWithSession(sess, q)
	case "transfer.commit":
		var q TransferCommitReq
		if json.Unmarshal(body, &q) != nil || q.TransferID != f.TID || q.TotalSHA256 != f.SHA {
			return nil, denied
		}
		if _, err := r.box.lockedRoot.Lstat(f.Name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("保存目标发生变化，已停止提交")
		}
		reply, err := r.HandleCommitWithContext(ctx, sess, q)
		if err == nil {
			l.committed = true
		}
		return reply, err
	case "transfer.finished":
		var id string
		if json.Unmarshal(body, &id) != nil || id != t.ID || !l.committed {
			return nil, denied
		}
		select {
		case <-l.done:
		default:
			close(l.done)
		}
		return true, nil
	}
	return nil, denied
}

func receiveLease(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, t fileLease) error {
	box, err := openDedicatedReceiveBox(cfg.WorkDir, t.Path)
	if err != nil {
		return err
	}
	if box.rootPath != t.Path {
		box.Close()
		return errors.New("接收目录已改变，请重新配对")
	}
	run, stop := context.WithCancel(ctx)
	defer stop()
	ctrl := NewEndpointController(run, audit, nil, func(line string) { uiLine(sanitizeSingleLine(line)) })
	ctrl.PreApproveReceiveOnly(box)
	ctrl.receiver.leaseOnly = true
	ctrl.receiver.consoleProgress = true
	defer ctrl.Close()
	l := &leaseReceiver{task: t, ctx: run, done: make(chan struct{})}
	ctrl.lease = l
	ep, err := StartHostEndpoint(run, InviteKey{Raw: t.Key}, cfg.ToolsDir, nil, cfg.RelayURL)
	if err != nil {
		return err
	}
	defer ep.Close()
	go func() {
		select {
		case <-run.Done():
			return
		case <-l.done:
			if sess := ctrl.ActiveSession(); sess != nil {
				select {
				case <-sess.Done():
				case <-run.Done():
				case <-time.After(2 * time.Second):
				}
			}
			stop()
		}
	}()
	uiLine("等待本次托管的发送方连接…")
	for {
		sess, err := ep.AcceptSession(run)
		if err != nil {
			select {
			case <-l.done:
				uiLine("文件已校验并落盘，托管结束。")
				return nil
			default:
				return err
			}
		}
		ctrl.BindSession(sess, nil)
	}
}
