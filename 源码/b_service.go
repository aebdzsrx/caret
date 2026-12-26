package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	CapPullV2           = "pull_v2"
	CapAbortV1          = "abort_v1"
	CapTakeoverV1       = "takeover_v1"
	CapTarV1            = "tar_v1"
	CapUploadGuardV1    = "upload_guard_v1"
	CapBackupTxV1       = "backup_tx_v1"
	CapOnlineRollbackV1 = "online_rollback_v1"

	pendingActivationTimeout = 10 * time.Second
)

func LocalCapabilities() []string {
	return []string{CapPullV2, CapAbortV1, CapTakeoverV1, CapTarV1, CapUploadGuardV1, CapBackupTxV1, CapOnlineRollbackV1, CapSyncManifestV1}
}

func newRandomClientID() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

type AccessRequest struct {
	ClientInfo   string   `json:"client_info"`
	Mode         string   `json:"mode"` // "assist" 或 "transfer"
	ClientID     string   `json:"client_id,omitempty"`
	AttemptSeq   uint64   `json:"attempt_seq,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type AccessGrant struct {
	Approved     bool         `json:"approved"`
	Reason       string       `json:"reason,omitempty"`
	Scope        string       `json:"scope,omitempty"`
	SysInfo      SysInfoReply `json:"sys_info,omitempty"`
	Capabilities []string     `json:"capabilities,omitempty"`
}

type EndpointMode uint8

const (
	EndpointModeAssist      EndpointMode = iota + 1 // 远程协助模式（读写文件；仅全盘授权开放远程命令）
	EndpointModeReceiveOnly                         // 大文件接收专线（仅开放上传类 RPC 及数据块写入）
)

// EndpointController 承载被操控端（B）的权限门禁、三分支重连接管状态机、文件沙箱、命令引擎及受管上传/下载/归档器。
type EndpointController struct {
	leaseSetup *leaseSetup
	lease      *leaseReceiver
	ctx        context.Context
	cancel     context.CancelFunc
	audit      *AuditLogger
	askConsent func(ctx context.Context, mode string, transport string) (*FSBox, bool, error)
	onLog      func(string)
	onEvent    func(event string, sess *MuxSession)

	consentMu  sync.Mutex
	rollbackMu sync.Mutex
	rollbackWG sync.WaitGroup

	mu               sync.RWMutex
	mode             EndpointMode
	approved         bool
	closing          bool
	rollingBack      bool
	box              *FSBox
	receiver         *TransferReceiver
	downloader       *DownloadManager
	archiver         *ArchiveManager
	syncMgr          *SyncManager
	activeSession    *MuxSession
	activeClientID   string
	activeAttemptSeq uint64
	sessions         map[*MuxSession]bool
	activated        map[*MuxSession]bool
	inFlight         sync.WaitGroup
}

func NewEndpointController(
	ctx context.Context,
	audit *AuditLogger,
	askConsent func(ctx context.Context, mode string, transport string) (*FSBox, bool, error),
	onLog func(string),
) *EndpointController {
	ctrlCtx, cancel := context.WithCancel(ctx)
	return &EndpointController{
		ctx:        ctrlCtx,
		cancel:     cancel,
		audit:      audit,
		askConsent: askConsent,
		onLog:      onLog,
		mode:       EndpointModeAssist,
		sessions:   make(map[*MuxSession]bool),
		activated:  make(map[*MuxSession]bool),
	}
}

func (e *EndpointController) SetSessionEventHook(fn func(event string, sess *MuxSession)) {
	e.mu.Lock()
	e.onEvent = fn
	e.mu.Unlock()
}

func (e *EndpointController) emitEvent(ev string, sess *MuxSession) {
	e.mu.RLock()
	fn := e.onEvent
	e.mu.RUnlock()
	if fn != nil {
		fn(ev, sess)
	}
}

func (e *EndpointController) ActiveSession() *MuxSession {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.activeSession
}

// PreApproveReceiveOnly 仅供选项 3「大文件接收专线」使用：预先锁定接收目录并严格封禁远程命令与目录浏览/读取/删除。
func (e *EndpointController) PreApproveReceiveOnly(box *FSBox) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mode = EndpointModeReceiveOnly
	e.box = box
	e.receiver = NewTransferReceiver(box, e.audit, e.onLog)
	e.downloader = nil
	e.archiver = nil
	e.syncMgr = NewSyncManager(box, e.receiver, e.audit, e.onLog)
	e.approved = true
}

func (e *EndpointController) SetSyncConfirmHandler(fn SyncConfirmFunc) {
	if e == nil {
		return
	}
	e.mu.RLock()
	sm := e.syncMgr
	e.mu.RUnlock()
	if sm != nil {
		sm.SetConfirmHandler(fn)
	}
}

func (e *EndpointController) SetSyncExitWatch(w *exitWatchController) {
	if e == nil {
		return
	}
	e.mu.RLock()
	sm := e.syncMgr
	e.mu.RUnlock()
	if sm != nil {
		sm.SetExitWatch(w)
	}
}

func (e *EndpointController) currentSyncManager() *SyncManager {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	sm := e.syncMgr
	e.mu.RUnlock()
	return sm
}

// Close 严格五步原子撤销序列：
// 1. 关闸拒新并快照全部会话；
// 2. 取消控制器专属上下文 ctrlCancel()（打断命令进程树、搜索归档及可中断哈希）；
// 3. 对全部绑定会话调用 ForceClose 强关底层连接解写阻塞，并向上传/下载器广播中断；
// 4. 在不持有任何锁的前提下等待 e.inFlight 与 e.rollbackWG 自然排空全部在途任务；
// 5. 依次释放最终的接收器、下载句柄管理器、归档临时文件与 FSBox（写入会话关闭时间与关闭状态）。
func (e *EndpointController) Close() {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return
	}
	e.closing = true
	e.approved = false
	allSessions := make([]*MuxSession, 0, len(e.sessions)+1)
	for s := range e.sessions {
		allSessions = append(allSessions, s)
	}
	if e.activeSession != nil && !e.sessions[e.activeSession] {
		allSessions = append(allSessions, e.activeSession)
	}
	clear(e.sessions)
	clear(e.activated)
	e.activeSession = nil

	recvAbort := e.receiver
	dlAbort := e.downloader
	syncAbort := e.syncMgr
	e.mu.Unlock()

	if e.cancel != nil {
		e.cancel()
	}
	if recvAbort != nil {
		recvAbort.AbortAll()
	}
	if dlAbort != nil {
		dlAbort.AbortAll()
	}
	if syncAbort != nil {
		syncAbort.Abort()
	}
	closeErr := errors.New("被操控端已关闭会话")
	for _, s := range allSessions {
		if s != nil {
			s.ForceClose(closeErr)
		}
	}

	e.inFlight.Wait()
	e.rollbackWG.Wait()

	e.mu.Lock()
	recv := e.receiver
	e.receiver = nil
	dl := e.downloader
	e.downloader = nil
	arc := e.archiver
	e.archiver = nil
	syncMgr := e.syncMgr
	e.syncMgr = nil
	box := e.box
	e.box = nil
	e.mu.Unlock()

	if recv != nil {
		recv.CloseAll()
	}
	if dl != nil {
		dl.CloseAll()
	}
	if arc != nil {
		arc.CloseAll()
	}
	if syncMgr != nil {
		syncMgr.Close()
	}
	if box != nil {
		recID := box.BackupSessionID()
		bMode := box.BackupMode()
		_ = box.Close()
		if e.audit != nil && recID != "" {
			e.audit.Record("B", "session_close", recID, fmt.Sprintf("会话结束已封存恢复点 (mode=%s)", bMode), true, map[string]string{
				"recovery_id": recID,
				"backup_mode": bMode,
				"status":      SessionStatusClosed,
			})
		}
	}
}

func (e *EndpointController) onSessionDisconnected(sess *MuxSession) {
	e.mu.Lock()
	delete(e.sessions, sess)
	delete(e.activated, sess)
	dl := e.downloader
	arc := e.archiver
	e.mu.Unlock()

	if dl != nil {
		dl.CloseSession(sess)
	}
	if arc != nil {
		arc.CloseSession(sess)
	}
}

// BindSession 将新连入的加密通道挂载为「待激活态」：
// 绝不在握手阶段抢占当前活跃会话；10s 内未发起 session.request_access 或竞速落选读到 EOF 将静默清理。
func (e *EndpointController) BindSession(sess *MuxSession, ackRouter *ChunkAckRouter) {
	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		sess.ForceClose(errors.New("被操控端正在关闭会话"))
		return
	}
	e.sessions[sess] = true
	e.mu.Unlock()

	var accessSeen atomic.Bool

	sess.Start(
		func(method string, body json.RawMessage, reqID uint64) (any, error) {
			if method == "session.request_access" {
				accessSeen.Store(true)
			}
			return e.handleRPC(sess, method, body, reqID)
		},
		func(cf ChunkFrame) ChunkAck {
			_, recv, _, _, _, err := e.enterInFlight(sess, true)
			if err != nil || recv == nil {
				msg := "B 端尚未授权文件传输"
				if err != nil {
					msg = err.Error()
				}
				return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: msg}
			}
			defer e.inFlight.Done()
			if e.lease != nil && !e.lease.allowChunk(cf.TransferID) {
				return ChunkAck{TransferID: cf.TransferID, Index: cf.Index, Error: "分块不属于当前托管任务"}
			}
			return recv.HandleChunk(cf)
		},
		func(ack ChunkAck) {
			if ackRouter != nil {
				ackRouter.Dispatch(ack)
			}
		},
	)

	go func() {
		timer := time.NewTimer(pendingActivationTimeout)
		select {
		case <-sess.Done():
			timer.Stop()
			e.onSessionDisconnected(sess)
			return
		case <-e.ctx.Done():
			timer.Stop()
			sess.ForceClose(e.ctx.Err())
			e.onSessionDisconnected(sess)
			return
		case <-timer.C:
			if !accessSeen.Load() {
				sess.ForceClose(errors.New("待激活连接超时未发起授权请求"))
				e.onSessionDisconnected(sess)
				return
			}
		}
		<-sess.Done()
		e.onSessionDisconnected(sess)
	}()
}

func (e *EndpointController) enterInFlight(sess *MuxSession, requireApproved bool) (*FSBox, *TransferReceiver, *DownloadManager, *ArchiveManager, EndpointMode, error) {
	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return nil, nil, nil, nil, 0, errors.New("被操控端正在关闭会话")
	}
	if requireApproved {
		if e.rollingBack {
			e.mu.RUnlock()
			return nil, nil, nil, nil, 0, errors.New("被操控端正在执行当前会话回滚，请稍候再试")
		}
		if !e.approved || e.box == nil {
			e.mu.RUnlock()
			return nil, nil, nil, nil, 0, errors.New("被操控端（B）尚未同意连接或已拒绝访问")
		}
		if sess != nil && (!e.activated[sess] || e.activeSession != sess) {
			e.mu.RUnlock()
			return nil, nil, nil, nil, 0, errors.New("当前连接尚未完成门禁激活或已被新重连会话接管")
		}
	}
	e.inFlight.Add(1)
	box, recv, dl, arc, mode := e.box, e.receiver, e.downloader, e.archiver, e.mode
	e.mu.RUnlock()
	return box, recv, dl, arc, mode, nil
}

func (e *EndpointController) isAuthorizedAssistSession(sess *MuxSession) bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return !e.closing && e.approved && e.mode == EndpointModeAssist && e.box != nil && sess != nil && e.activated[sess] && e.activeSession == sess
}

func reopenAssistBox(workDir string, fullAccess bool, rootPath, backupMode, source string, freeSpaceFn func(string) (uint64, uint64)) (*FSBox, error) {
	box, err := OpenFSBox(fullAccess, rootPath)
	if err != nil {
		return nil, err
	}
	box.rollbackWorkDir = workDir
	switch backupMode {
	case BackupModeDeepTx, BackupModeMicro:
		fb, bErr := newFullBackupSession(workDir, box, backupMode)
		if bErr != nil {
			_ = box.Close()
			return nil, bErr
		}
		if freeSpaceFn != nil {
			fb.freeSpaceFn = freeSpaceFn
		}
		fb.SetSource(source)
		box.fullBackup = fb
	case BackupModeFolderFull:
		rb, rErr := newRollbackSession(workDir, box)
		if rErr != nil {
			_ = box.Close()
			return nil, rErr
		}
		rb.SetSource(source)
		box.rollback = rb
	}
	return box, nil
}

func (e *EndpointController) CurrentRollbackPreview() (RollbackSessionDetail, error) {
	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return RollbackSessionDetail{}, errors.New("被操控端正在关闭会话")
	}
	if !e.approved || e.box == nil || e.mode != EndpointModeAssist {
		e.mu.RUnlock()
		return RollbackSessionDetail{}, errors.New("当前没有可回滚的活动协助会话")
	}
	workDir := e.box.rollbackWorkDir
	sessionID := e.box.BackupSessionID()
	e.mu.RUnlock()

	if strings.TrimSpace(workDir) == "" || strings.TrimSpace(sessionID) == "" {
		return RollbackSessionDetail{}, errors.New("当前协助会话未开启备份保护")
	}
	return inspectRollbackSessionDetail(workDir, sessionID)
}

func (e *EndpointController) RollbackCurrentSession(actor string, allowForce bool) (OnlineRollbackReply, error) {
	if e == nil {
		return OnlineRollbackReply{}, errors.New("控制器未初始化")
	}
	e.rollbackWG.Add(1)
	defer e.rollbackWG.Done()
	e.rollbackMu.Lock()
	defer e.rollbackMu.Unlock()

	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		return OnlineRollbackReply{}, errors.New("被操控端正在关闭会话")
	}
	if !e.approved || e.box == nil || e.mode != EndpointModeAssist {
		e.mu.Unlock()
		return OnlineRollbackReply{}, errors.New("当前没有可回滚的活动协助会话")
	}
	if e.rollingBack {
		e.mu.Unlock()
		return OnlineRollbackReply{}, errors.New("已有在线回滚正在进行中")
	}
	oldBox := e.box
	oldSessionID := oldBox.BackupSessionID()
	workDir := oldBox.rollbackWorkDir
	if strings.TrimSpace(workDir) == "" || strings.TrimSpace(oldSessionID) == "" {
		e.mu.Unlock()
		return OnlineRollbackReply{}, errors.New("当前协助会话未开启备份保护，无法回滚")
	}
	fullAccess := oldBox.fullAccess
	rootPath := oldBox.rootPath
	backupMode := oldBox.BackupMode()
	var freeFn func(string) (uint64, uint64)
	if oldBox.fullBackup != nil {
		freeFn = oldBox.fullBackup.freeSpaceFn
	}
	oldRecv := e.receiver
	oldDL := e.downloader
	oldArc := e.archiver
	e.rollingBack = true
	e.receiver = nil
	e.downloader = nil
	e.archiver = nil
	e.box = nil
	e.mu.Unlock()

	if oldRecv != nil {
		oldRecv.AbortAll()
	}
	if oldDL != nil {
		oldDL.AbortAll()
	}
	e.inFlight.Wait()

	preview, prevErr := inspectRollbackSessionDetail(workDir, oldSessionID)
	restoredChanges := 0
	source := SessionSourceRemoteB
	if prevErr == nil {
		restoredChanges = len(preview.Changes)
		if strings.TrimSpace(preview.Info.Source) != "" {
			source = preview.Info.Source
		}
	}

	if oldRecv != nil {
		oldRecv.CloseAll()
	}
	if oldDL != nil {
		oldDL.CloseAll()
	}
	if oldArc != nil {
		oldArc.CloseAll()
	}
	_ = oldBox.Close()

	if e.audit != nil {
		e.audit.Record(actor, "session_close", oldSessionID, fmt.Sprintf("在线回滚封存旧恢复点 (mode=%s)", backupMode), true, map[string]string{
			"recovery_id": oldSessionID,
			"backup_mode": backupMode,
			"status":      SessionStatusClosed,
		})
	}

	restoreErr := restoreRollbackSessionWithForce(workDir, oldSessionID, allowForce)
	if restoreErr != nil {
		if e.audit != nil {
			e.audit.Record(actor, "session_rollback", oldSessionID, restoreErr.Error(), false, map[string]string{
				"recovery_id": oldSessionID,
				"backup_mode": backupMode,
			})
		}
		e.mu.Lock()
		closingNow := e.closing
		e.mu.Unlock()
		if !closingNow {
			if reopened, rErr := reopenAssistBox(workDir, fullAccess, rootPath, backupMode, source, freeFn); rErr == nil {
				e.mu.Lock()
				if e.closing {
					e.rollingBack = false
					e.mu.Unlock()
					_ = reopened.Close()
					return OnlineRollbackReply{}, restoreErr
				}
				e.box = reopened
				e.receiver = NewTransferReceiver(reopened, e.audit, e.onLog)
				e.downloader = NewDownloadManager(reopened, e.audit)
				e.archiver = NewArchiveManager(reopened)
				e.rollingBack = false
				e.mu.Unlock()
				if e.audit != nil {
					if nid := reopened.BackupSessionID(); nid != "" {
						e.audit.Record("B", "session_open", nid, fmt.Sprintf("回滚受阻后开启新恢复点继续连线 (mode=%s)", backupMode), true, map[string]string{
							"recovery_id": nid,
							"backup_mode": backupMode,
							"source":      source,
						})
					}
				}
				return OnlineRollbackReply{}, fmt.Errorf("%w（原恢复点 %s 仍完整保留在历史回滚列表；当前会话已切换至新恢复点继续连线）", restoreErr, oldSessionID)
			}
			e.mu.Lock()
			e.approved = false
			e.rollingBack = false
			e.mu.Unlock()
		} else {
			e.mu.Lock()
			e.rollingBack = false
			e.mu.Unlock()
		}
		return OnlineRollbackReply{}, restoreErr
	}

	if e.audit != nil {
		detail := fmt.Sprintf("%s 在线回滚当前会话 (%d 项变更, mode=%s)", actor, restoredChanges, backupMode)
		if allowForce {
			detail += " [FORCE]"
		}
		e.audit.Record(actor, "session_rollback", oldSessionID, detail, true, map[string]string{
			"recovery_id": oldSessionID,
			"backup_mode": backupMode,
		})
	}

	newBox, openErr := reopenAssistBox(workDir, fullAccess, rootPath, backupMode, source, freeFn)
	if openErr != nil {
		e.mu.Lock()
		e.approved = false
		e.rollingBack = false
		e.mu.Unlock()
		return OnlineRollbackReply{}, fmt.Errorf("旧会话已回滚成功，但重建协助环境失败：%w", openErr)
	}

	newID := newBox.BackupSessionID()
	e.mu.Lock()
	if e.closing {
		e.rollingBack = false
		e.mu.Unlock()
		_ = newBox.Close()
		return OnlineRollbackReply{}, errors.New("被操控端正在关闭会话")
	}
	e.box = newBox
	e.receiver = NewTransferReceiver(newBox, e.audit, e.onLog)
	e.downloader = NewDownloadManager(newBox, e.audit)
	e.archiver = NewArchiveManager(newBox)
	e.rollingBack = false
	e.mu.Unlock()

	if e.audit != nil && newID != "" {
		e.audit.Record("B", "session_open", newID, fmt.Sprintf("回滚后原地开启新恢复点 (prev=%s mode=%s)", oldSessionID, backupMode), true, map[string]string{
			"recovery_id": newID,
			"backup_mode": backupMode,
			"source":      source,
		})
	}
	if e.onLog != nil {
		e.onLog(fmt.Sprintf("%s 已回滚会话 %s（还原 %d 项），并自动开启新恢复点 %s", actor, oldSessionID, restoredChanges, newID))
	}
	return OnlineRollbackReply{
		OK:                  true,
		RolledBackSessionID: oldSessionID,
		NewSessionID:        newID,
		BackupMode:          backupMode,
		RestoredChanges:     restoredChanges,
		Message:             fmt.Sprintf("已回滚当前会话 %s（还原 %d 处变更），并自动开启新恢复点 %s 继续协作。", oldSessionID, restoredChanges, newID),
	}, nil
}

func isReceiveOnlyAllowedMethod(method string) bool {
	switch method {
	case "transfer.init", "transfer.commit", "transfer.abort", "transfer.heartbeat",
		"transfer.sync_plan", "transfer.sync_hash", "transfer.sync_approve",
		"transfer.small_batch", "transfer.sync_finish":
		return true
	default:
		return false
	}
}

func (e *EndpointController) handleAccessRequest(sess *MuxSession, body json.RawMessage) (AccessGrant, error) {
	var req AccessRequest
	_ = json.Unmarshal(body, &req)
	req.ClientID = strings.TrimSpace(req.ClientID)
	sess.SetPeerCapabilities(req.Capabilities)
	localCaps := LocalCapabilities()

	if req.ClientID == "" {
		reason := "客户端版本过旧（缺少会话标识 ClientID），请使用最新版连接"
		if e.audit != nil {
			e.audit.Record("B", "consent_denied", req.ClientInfo, reason, false, nil)
		}
		return AccessGrant{Approved: false, Reason: reason, Capabilities: localCaps}, nil
	}

	e.consentMu.Lock()
	defer e.consentMu.Unlock()

	e.mu.RLock()
	if e.closing {
		e.mu.RUnlock()
		return AccessGrant{Approved: false, Reason: "被操控端正在关闭会话", Capabilities: localCaps}, nil
	}
	curMode := e.mode
	curApproved := e.approved
	curBox := e.box
	curSess := e.activeSession
	curClientID := e.activeClientID
	curSeq := e.activeAttemptSeq
	e.mu.RUnlock()

	// 场景 A：大文件接收专线模式（预授权单向接收目录）
	if curMode == EndpointModeReceiveOnly {
		if e.leaseSetup != nil || e.lease != nil {
			localCaps = append(localCaps, leaseCap, leaseSyncCap)
			if e.leaseSetup != nil {
				localCaps = append(localCaps, leaseRequiredCap)
			}
		}
		if e.lease != nil && (req.ClientID != e.lease.task.ID || !e.lease.active()) {
			return AccessGrant{Reason: "非当前托管任务或已失效"}, nil
		}
		if req.Mode != "transfer" {
			reason := "当前端点仅开启了大文件接收专线，拒绝远程操控接入请求"
			if e.audit != nil {
				e.audit.Record("B", "consent_denied", req.Mode, reason, false, nil)
			}
			return AccessGrant{Approved: false, Reason: reason, Capabilities: localCaps}, nil
		}
		if !curApproved || curBox == nil {
			return AccessGrant{Approved: false, Reason: "接收目录尚未就绪", Capabilities: localCaps}, nil
		}

		curAlive := curSess != nil && curSess != sess && !isSessionClosed(curSess)
		if curAlive {
			if req.ClientID == curClientID {
				if req.AttemptSeq <= curSeq {
					return AccessGrant{Approved: false, Reason: "过期的重连请求序号", Capabilities: localCaps}, nil
				}
				curSess.ForceClose(errors.New("发送端已建立新重连通道"))
			} else {
				if curSess.ProbeAlive(2 * time.Second) {
					return AccessGrant{Approved: false, Reason: "当前已有活跃的大文件发送端在线，拒绝并发抢占", Capabilities: localCaps}, nil
				}
				curSess.ForceClose(errors.New("旧半开发送连接探活超时，已被接管"))
			}
		}

		e.mu.Lock()
		if e.closing {
			e.mu.Unlock()
			return AccessGrant{Approved: false, Reason: "被操控端正在关闭会话", Capabilities: localCaps}, nil
		}
		e.activeSession = sess
		e.activated[sess] = true
		e.activeClientID = req.ClientID
		e.activeAttemptSeq = req.AttemptSeq
		e.mu.Unlock()

		e.emitEvent("reconnected", sess)
		return AccessGrant{
			Approved:     true,
			Scope:        "大文件接收专线（仅限写入接收目录）",
			Capabilities: localCaps,
		}, nil
	}

	// 场景 B：远程协助模式三分支激活与接管状态机
	curAlive := curSess != nil && curSess != sess && !isSessionClosed(curSess)

	// 分支 ①：尚未完成首次授权 -> 触发首次权限确认弹窗
	if !curApproved || curBox == nil {
		return e.promptAndActivateAssist(sess, req, localCaps, true)
	}

	// 分支 ②：同进程重连（ClientID 一致且序号严格递增）-> 0ms 秒级无缝接管
	if req.ClientID == curClientID {
		if req.AttemptSeq <= curSeq {
			return AccessGrant{Approved: false, Reason: "迟到或重复的重连序号，已拒绝", Capabilities: localCaps}, nil
		}
		if curSess != nil && curSess != sess {
			curSess.ForceClose(errors.New("同一操控端发起新一轮重连，立即关闭旧半开连接"))
		}
		e.mu.Lock()
		if e.closing || e.box == nil {
			e.mu.Unlock()
			return AccessGrant{Approved: false, Reason: "被操控端会话已关闭", Capabilities: localCaps}, nil
		}
		e.activeSession = sess
		e.activated[sess] = true
		e.activeAttemptSeq = req.AttemptSeq
		box := e.box
		e.mu.Unlock()

		if e.audit != nil {
			e.audit.Record("B", "session_takeover", box.ScopeSummary(), fmt.Sprintf("同ClientID秒级重连接管 seq=%d 链路=%s", req.AttemptSeq, sess.TransportDesc()), true, nil)
		}
		e.emitEvent("reconnected", sess)
		return AccessGrant{
			Approved:     true,
			Scope:        box.ScopeSummary(),
			SysInfo:      CollectSysInfo(box),
			Capabilities: localCaps,
		}, nil
	}

	// 分支 ③：不同 ClientID（操控端进程重启或另一位密钥持有者）-> 探活旧会话，死链后必须重新走 B 端人工确认
	if curAlive {
		if curSess.ProbeAlive(2 * time.Second) {
			reason := "已有在线操控端正在使用当前会话，拒绝并发抢占"
			if e.audit != nil {
				e.audit.Record("B", "takeover_rejected", req.ClientInfo, reason, false, nil)
			}
			return AccessGrant{Approved: false, Reason: reason, Capabilities: localCaps}, nil
		}
		curSess.ForceClose(errors.New("旧操控端半开死连接探活超时"))
	}
	return e.promptAndActivateAssist(sess, req, localCaps, false)
}

func (e *EndpointController) promptAndActivateAssist(
	sess *MuxSession,
	req AccessRequest,
	localCaps []string,
	isFirst bool,
) (AccessGrant, error) {
	if e.askConsent == nil {
		return AccessGrant{Approved: false, Reason: "被操控端未配置交互确认处理器", Capabilities: localCaps}, nil
	}

	consentCtx, cancelConsent := context.WithCancel(e.ctx)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-sess.Done():
			cancelConsent()
		case <-stopWatch:
		}
	}()
	newBox, ok, err := e.askConsent(consentCtx, req.Mode, sess.TransportDesc())
	close(stopWatch)
	cancelConsent()

	if err != nil || !ok || newBox == nil {
		if newBox != nil {
			_ = newBox.Close()
		}
		if isSessionClosed(sess) && e.ctx.Err() == nil {
			e.emitEvent("peer_dropped_before_consent", sess)
			return AccessGrant{Approved: false, Reason: "操控端在授权完成前已断开", Capabilities: localCaps}, nil
		}
		reason := "被操控端（B）拒绝了本次连接请求"
		if err != nil && e.ctx.Err() == nil {
			reason = err.Error()
		}
		if e.audit != nil {
			e.audit.Record("B", "consent_denied", req.ClientInfo, reason, false, nil)
		}
		if isFirst {
			e.emitEvent("first_denied", sess)
		}
		return AccessGrant{Approved: false, Reason: reason, Capabilities: localCaps}, nil
	}

	e.mu.Lock()
	if e.closing {
		e.mu.Unlock()
		_ = newBox.Close()
		return AccessGrant{Approved: false, Reason: "被操控端正在关闭会话", Capabilities: localCaps}, nil
	}
	prevSess := e.activeSession
	oldRecv := e.receiver
	oldDL := e.downloader
	oldArc := e.archiver
	oldBox := e.box

	e.mode = EndpointModeAssist
	e.box = newBox
	e.receiver = NewTransferReceiver(newBox, e.audit, e.onLog)
	e.downloader = NewDownloadManager(newBox, e.audit)
	e.archiver = NewArchiveManager(newBox)
	e.approved = true
	e.activeSession = sess
	e.activated[sess] = true
	e.activeClientID = req.ClientID
	e.activeAttemptSeq = req.AttemptSeq
	e.mu.Unlock()

	if prevSess != nil && prevSess != sess {
		prevSess.ForceClose(errors.New("被操控端已重新授权新会话"))
	}
	if oldRecv != nil {
		oldRecv.AbortAll()
		oldRecv.CloseAll()
	}
	if oldDL != nil {
		oldDL.AbortAll()
		oldDL.CloseAll()
	}
	if oldArc != nil {
		oldArc.CloseAll()
	}
	if oldBox != nil {
		oldRecID := oldBox.BackupSessionID()
		oldMode := oldBox.BackupMode()
		_ = oldBox.Close()
		if e.audit != nil && oldRecID != "" {
			e.audit.Record("B", "session_close", oldRecID, fmt.Sprintf("会话切换重新授权并封存恢复点 (mode=%s)", oldMode), true, map[string]string{
				"recovery_id": oldRecID,
				"backup_mode": oldMode,
				"status":      SessionStatusClosed,
			})
		}
	}

	if e.audit != nil {
		var details map[string]string
		if recID := newBox.BackupSessionID(); recID != "" {
			details = map[string]string{
				"recovery_id": recID,
				"backup_mode": newBox.BackupMode(),
				"source":      SessionSourceRemoteB,
			}
			e.audit.Record("B", "session_open", recID, fmt.Sprintf("开启协助恢复点 (mode=%s source=%s)", newBox.BackupMode(), SessionSourceRemoteB), true, details)
		}
		e.audit.Record("B", "consent_granted", newBox.ScopeSummary(), "链路="+sess.TransportDesc(), true, details)
	}
	if isFirst {
		e.emitEvent("first_granted", sess)
	} else {
		e.emitEvent("regranted", sess)
	}
	return AccessGrant{
		Approved:     true,
		Scope:        newBox.ScopeSummary(),
		SysInfo:      CollectSysInfo(newBox),
		Capabilities: localCaps,
	}, nil
}

func (e *EndpointController) handleRPC(sess *MuxSession, method string, body json.RawMessage, reqID uint64) (any, error) {
	if method == "session.request_access" {
		_, _, _, _, _, err := e.enterInFlight(sess, false)
		if err != nil {
			return nil, err
		}
		defer e.inFlight.Done()
		return e.handleAccessRequest(sess, body)
	}

	if method == "session.rollback_preview" {
		if !e.isAuthorizedAssistSession(sess) {
			return nil, errors.New("当前连接未获授权或已失效，禁止预览回滚")
		}
		return e.CurrentRollbackPreview()
	}

	if method == "session.rollback" {
		if !e.isAuthorizedAssistSession(sess) {
			return nil, errors.New("当前连接未获授权或已失效，禁止执行在线回滚")
		}
		return e.RollbackCurrentSession("A", false)
	}

	box, recv, dl, arc, mode, err := e.enterInFlight(sess, true)
	if err != nil {
		return nil, err
	}
	defer e.inFlight.Done()

	if mode == EndpointModeReceiveOnly {
		if e.lease != nil {
			return e.lease.rpcWithSync(e.ctx, sess, recv, e.currentSyncManager(), method, body)
		}
		if e.leaseSetup != nil {
			if method == "transfer.offer" || method == "transfer.activate" {
				return e.leaseSetup.handle(e.ctx, sess, method, body)
			}
			if e.leaseSetup.switched.Load() {
				return nil, errors.New("即将切换至独立托管通道")
			}
			if method != "transfer.sync_plan" && method != "transfer.sync_hash" {
				return nil, errors.New("接收方已选择三小时托管，请双方选择相同的传输模式")
			}
		}
	}
	if mode == EndpointModeReceiveOnly && !isReceiveOnlyAllowedMethod(method) {
		denyErr := errors.New("当前为大文件接收专线模式，禁止执行命令或读写其他文件")
		e.logOp("rpc_blocked", method, "拦截越权指令", denyErr)
		return nil, denyErr
	}

	switch method {
	case "sys.info":
		info := CollectSysInfo(box)
		e.logOp("sys.info", "", "读取系统诊断信息", nil)
		return info, nil

	case "fs.list":
		var q struct {
			Path   string `json:"path"`
			Offset int    `json:"offset"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		res, err := box.List(q.Path, q.Offset, q.Limit)
		e.logOp("fs.list", q.Path, fmt.Sprintf("返回 %d 项", len(res.Items)), err)
		return res, err

	case "fs.read":
		var q struct {
			Path     string `json:"path"`
			Offset   int64  `json:"offset"`
			Length   int    `json:"length"`
			UTF8Safe bool   `json:"utf8_safe"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		res, err := box.Read(q.Path, q.Offset, q.Length, q.UTF8Safe)
		e.logOp("fs.read", q.Path, fmt.Sprintf("offset=%d size=%d", q.Offset, res.Size), err)
		return res, err

	case "fs.read_lines":
		var q ReadLinesRequest
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		res, err := box.ReadLines(q)
		e.logOp("fs.read_lines", q.Path, fmt.Sprintf("lines=%d..%d total=%d", res.StartLine, res.EndLine, res.TotalLines), err)
		return res, err

	case "fs.search":
		var q SearchRequest
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		res, err := box.Search(e.ctx, q)
		e.logOp("fs.search", q.Path, fmt.Sprintf("query=%q matches=%d scanned=%d", q.Query, len(res.Matches), res.ScannedFiles), err)
		return res, err

	case "fs.write":
		var q struct {
			Path     string `json:"path"`
			Data     []byte `json:"data"`
			Offset   int64  `json:"offset"`
			Truncate bool   `json:"truncate"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		var sz int64
		err := box.mutateWithRollback(method, []string{q.Path}, func() error {
			var err error
			sz, err = box.Write(q.Path, q.Data, q.Offset, q.Truncate)
			return err
		})
		e.logOp("fs.write", q.Path, fmt.Sprintf("写入 %d 字节 (offset=%d truncate=%v)", len(q.Data), q.Offset, q.Truncate), err)
		return map[string]any{"size": sz, "ok": err == nil}, err

	case "fs.edit":
		var q EditRequest
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		var rep EditReply
		err := box.mutateWithRollback(method, []string{q.Path}, func() error {
			var err error
			rep, err = box.EditEx(q)
			return err
		})
		e.logOp("fs.edit", q.Path, fmt.Sprintf("替换 %d/%d 处文本", rep.Replaced, rep.TotalMatches), err)
		return rep, err

	case "fs.mkdir":
		var q struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		err := box.mutateWithRollback(method, []string{q.Path}, func() error { return box.Mkdir(q.Path) })
		e.logOp("fs.mkdir", q.Path, "创建文件夹", err)
		return map[string]bool{"ok": err == nil}, err

	case "fs.move":
		var q struct {
			Src string `json:"src"`
			Dst string `json:"dst"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		err := box.mutateWithRollback(method, []string{q.Src, q.Dst}, func() error { return box.Move(q.Src, q.Dst) })
		e.logOp("fs.move", q.Src+" -> "+q.Dst, "移动或重命名", err)
		return map[string]bool{"ok": err == nil}, err

	case "fs.delete":
		var q struct {
			Path      string `json:"path"`
			Recursive bool   `json:"recursive"`
		}
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		err := box.mutateWithRollback(method, []string{q.Path}, func() error { return box.Delete(q.Path, q.Recursive) })
		e.logOp("fs.delete", q.Path, fmt.Sprintf("删除 (recursive=%v)", q.Recursive), err)
		return map[string]bool{"ok": err == nil}, err

	// pull_v2 受管单句柄二进制下载流接口
	case "download.init":
		if dl == nil {
			return nil, errors.New("下载管理器未就绪")
		}
		var q DownloadInitReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		rep, err := dl.HandleInit(sess, q)
		e.logOp("download.init", q.Path, fmt.Sprintf("开启单句柄下载 (%s)", FormatBytes(rep.FileSize)), err)
		return rep, err

	case "download.stream":
		if dl == nil {
			return nil, errors.New("下载管理器未就绪")
		}
		var q DownloadStreamReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		return dl.HandleStream(e.ctx, sess, q)

	case "download.finish":
		if dl == nil {
			return nil, errors.New("下载管理器未就绪")
		}
		var q DownloadFinishReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		return dl.HandleFinish(e.ctx, sess, q)

	case "download.abort":
		if dl != nil {
			var q DownloadAbortReq
			if json.Unmarshal(body, &q) == nil {
				dl.HandleAbort(sess, q)
			}
		}
		return map[string]bool{"ok": true}, nil

	// tar.gz 防逃逸目录打包/解包归档接口
	case "archive.upload_oneshot":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveUploadOneshotReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		rep, err := arc.HandleUploadOneshot(e.ctx, q)
		e.logOp("archive.upload", q.DestDir, fmt.Sprintf("解包 %d 项 (%s)", rep.ExtractedFiles, FormatBytes(rep.ArchiveBytes)), err)
		return rep, err

	case "archive.upload_init":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveUploadInitReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		return arc.HandleUploadInit(sess, q)

	case "archive.upload_chunk":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveUploadChunkReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		err := arc.HandleUploadChunk(sess, q)
		return map[string]bool{"ok": err == nil}, err

	case "archive.upload_finish":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveUploadFinishReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		rep, err := arc.HandleUploadFinish(e.ctx, sess, q)
		e.logOp("archive.upload", rep.DestDir, fmt.Sprintf("流式解包 %d 项 (%s)", rep.ExtractedFiles, FormatBytes(rep.ArchiveBytes)), err)
		return rep, err

	case "archive.upload_abort":
		if arc != nil {
			var q ArchiveAbortOrFinishReq
			if json.Unmarshal(body, &q) == nil {
				arc.HandleCloseSessionID(sess, q.ArchiveID)
			}
		}
		return map[string]bool{"ok": true}, nil

	case "archive.download_init":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveDownloadInitReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		rep, err := arc.HandleDownloadInit(e.ctx, sess, q)
		e.logOp("archive.download", q.SrcDir, fmt.Sprintf("打包 %d 项 (%s)", rep.PackedFiles, FormatBytes(rep.TotalSize)), err)
		return rep, err

	case "archive.download_chunk":
		if arc == nil {
			return nil, errors.New("归档管理器未就绪")
		}
		var q ArchiveDownloadChunkReq
		if err := json.Unmarshal(body, &q); err != nil {
			return nil, err
		}
		return arc.HandleDownloadChunk(sess, q)

	case "archive.download_finish":
		if arc != nil {
			var q ArchiveAbortOrFinishReq
			if json.Unmarshal(body, &q) == nil {
				arc.HandleCloseSessionID(sess, q.ArchiveID)
			}
		}
		return map[string]bool{"ok": true}, nil

	case "backup.tx":
		var req BackupTxRequest
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				return nil, err
			}
		}
		if box.fullBackup != nil {
			rep, txErr := box.fullBackup.HandleBackupTx(box.abortDone(), req, "ai_tx")
			e.logOp("backup.tx", strings.Join(req.Paths, ","), fmt.Sprintf("action=%s mode=%s newly=%d total=%d", rep.Action, rep.BackupMode, rep.NewlyProtectedFiles, rep.TotalProtectedFiles), txErr)
			return rep, txErr
		}
		act := strings.ToLower(strings.TrimSpace(req.Action))
		if act == "" {
			if len(req.Paths) > 0 {
				act = "prepare"
			} else {
				act = "status"
			}
		}
		if act != "prepare" && act != "status" {
			return nil, fmt.Errorf("不支持的 backup_tx action %q（仅支持 \"prepare\" 或 \"status\"）", req.Action)
		}
		if len(req.Paths) > 0 {
			if err := box.checkRollbackPathsForAction("backup.tx", req.Paths); err != nil {
				return nil, err
			}
		}
		bMode := box.BackupMode()
		rep := BackupTxReply{
			OK:         true,
			Action:     act,
			BackupMode: bMode,
			SessionID:  box.BackupSessionID(),
			Note:       sanitizeSingleLine(req.Note),
			Message:    describeBackupGuide(bMode),
		}
		e.logOp("backup.tx", strings.Join(req.Paths, ","), fmt.Sprintf("action=%s mode=%s", act, bMode), nil)
		return rep, nil

	case "cmd.exec":
		var req ExecRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		if !box.ExecAllowed() {
			denyErr := errors.New("被操控端当前为「单文件夹受限模式」，已硬性禁止远程命令执行（如需执行命令需授权全量开放选项 1 或 2）")
			if box.rollback != nil {
				denyErr = errors.New("完整回滚模式下禁止远程命令执行")
			}
			e.logOp("cmd.exec", req.Command, "拒绝远程命令", denyErr)
			return nil, denyErr
		}
		var prepared *BackupTxReply
		if box.fullBackup != nil && len(req.BackupPaths) > 0 {
			rep, prepErr := box.fullBackup.HandleBackupTx(box.abortDone(), BackupTxRequest{
				Action: "prepare",
				Paths:  req.BackupPaths,
				Note:   "cmd.exec: " + req.Command,
			}, "cmd_exec")
			if prepErr == nil && box.fullBackup.Mode() == BackupModeDeepTx && (rep.Complete == nil || !*rep.Complete) {
				detail := rep.Message
				if len(rep.Warnings) > 0 {
					detail = rep.Warnings[0]
				}
				prepErr = fmt.Errorf("深度备份预声明不完整，命令未执行：%s", detail)
			}
			if prepErr != nil {
				e.logOp("cmd.exec", req.Command, "写前事务备份预检拦截", prepErr)
				return nil, prepErr
			}
			prepared = &rep
		}
		res, err := RunScopedCommand(e.ctx, box, req, func(chunk []byte) {
			if sess != nil {
				_ = sess.SendStreamData(reqID, chunk)
			}
		})
		if box.fullBackup != nil {
			res.Backup = prepared
			box.fullBackup.AfterCommandExec(box.abortDone(), req.Command, res.WorkDir, res.ExitCode)
		}
		e.logOp("cmd.exec", req.Command, fmt.Sprintf("exit=%d dir=%s duration=%dms", res.ExitCode, res.WorkDir, res.DurationMs), err)
		return res, err

	case "project.delete":
		var req ProjectDeleteReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		var sessDone <-chan struct{}
		if sess != nil {
			sessDone = sess.Done()
		}
		err := box.mutateWithRollback(method, []string{req.Path}, func() error {
			return box.deleteProjectFile(e.ctx, sessDone, req)
		})
		e.logOp("project.delete", req.Path, "按拉取时的 SHA-256 核对文件后删除", err)
		return map[string]bool{"ok": err == nil}, err

	case "transfer.init":
		var req TransferInitReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		if mode == EndpointModeReceiveOnly && req.TargetSHA != "" {
			return nil, errors.New("大文件接收专线不支持项目回传")
		}
		if mode == EndpointModeReceiveOnly && req.SyncID != "" {
			if sm := e.currentSyncManager(); sm != nil {
				if err := sm.ValidateInit(req); err != nil {
					return nil, err
				}
			}
		}
		return recv.HandleInitWithSession(sess, req)

	case "transfer.commit":
		var req TransferCommitReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return recv.HandleCommitWithContext(e.ctx, sess, req)

	case "transfer.abort":
		var req TransferAbortReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		err := recv.HandleAbort(sess, req)
		return map[string]bool{"ok": err == nil}, err

	case "transfer.heartbeat":
		var req TransferHeartbeatReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		err := recv.HandleHeartbeat(sess, req)
		return map[string]bool{"ok": err == nil}, err

	case "transfer.sync_plan":
		sm := e.currentSyncManager()
		if mode != EndpointModeReceiveOnly || sm == nil {
			return nil, errors.New("当前会话未启用增量同步引擎")
		}
		var req SyncPlanReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		rep, err := sm.HandlePlan(req)
		e.logOp("transfer.sync_plan", fmt.Sprintf("%d items", len(req.Items)), "增量同步预检", err)
		return rep, err

	case "transfer.sync_hash":
		sm := e.currentSyncManager()
		if mode != EndpointModeReceiveOnly || sm == nil {
			return nil, errors.New("当前会话未启用增量同步引擎")
		}
		var req SyncHashReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return sm.HandleHash(e.ctx, sess, req)

	case "transfer.sync_approve":
		sm := e.currentSyncManager()
		if mode != EndpointModeReceiveOnly || sm == nil {
			return nil, errors.New("当前会话未启用增量同步引擎")
		}
		var req SyncApproveReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return sm.HandleApprove(e.ctx, sess, req)

	case "transfer.small_batch":
		sm := e.currentSyncManager()
		if mode != EndpointModeReceiveOnly || sm == nil {
			return nil, errors.New("当前会话未启用增量同步引擎")
		}
		var req SmallBatchReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return sm.HandleSmallBatch(e.ctx, sess, req)

	case "transfer.sync_finish":
		sm := e.currentSyncManager()
		if mode != EndpointModeReceiveOnly || sm == nil {
			return nil, errors.New("当前会话未启用增量同步引擎")
		}
		var req SyncFinishReq
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		return sm.HandleFinish(req)

	default:
		return nil, fmt.Errorf("未知的远程操作指令：%s", method)
	}
}

func (e *EndpointController) logOp(action, target, detail string, err error) {
	if e.audit != nil {
		d := detail
		if err != nil {
			d += " | 错误: " + err.Error()
		}
		e.audit.Record("B", action, target, d, err == nil, nil)
	}
}
