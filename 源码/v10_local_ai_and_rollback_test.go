package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestV10SessionLifecycleTimestampsAndOverlapDetection(t *testing.T) {
	shared := t.TempDir()
	workDir := t.TempDir()

	writeRaw := func(rel, content string) string {
		p := filepath.Join(shared, rel)
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		return filepath.ToSlash(p)
	}
	readRaw := func(rel string) string {
		b, err := os.ReadFile(filepath.Join(shared, rel))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	sharedPath := writeRaw("shared.txt", "init")
	aPath := filepath.ToSlash(filepath.Join(shared, "a.txt"))
	bPath := filepath.ToSlash(filepath.Join(shared, "b.txt"))

	// 第 1 场会话：远程协助，改 shared.txt 并新增 a.txt
	box1, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	box1.rollbackWorkDir = workDir
	fb1, err := newFullBackupSession(workDir, box1, BackupModeDeepTx)
	if err != nil {
		t.Fatal(err)
	}
	fb1.freeSpaceFn = func(string) (uint64, uint64) { return 1 << 40, 1 << 40 }
	fb1.SetSource(SessionSourceRemoteB)
	box1.fullBackup = fb1
	id1 := fb1.ID()

	if err := box1.mutateWithRollback("fs.write", []string{sharedPath}, func() error {
		_, e := box1.Write(sharedPath, []byte("from-s1"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := box1.mutateWithRollback("fs.write", []string{aPath}, func() error {
		_, e := box1.Write(aPath, []byte("keep-a"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = box1.Close()

	time.Sleep(15 * time.Millisecond)

	// 第 2 场会话：本机 AI，改 shared.txt 并新增 b.txt
	box2, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	box2.rollbackWorkDir = workDir
	fb2, err := newFullBackupSession(workDir, box2, BackupModeDeepTx)
	if err != nil {
		t.Fatal(err)
	}
	fb2.freeSpaceFn = func(string) (uint64, uint64) { return 1 << 40, 1 << 40 }
	fb2.SetSource(SessionSourceLocalAI)
	box2.fullBackup = fb2
	id2 := fb2.ID()

	if err := box2.mutateWithRollback("fs.write", []string{sharedPath}, func() error {
		_, e := box2.Write(sharedPath, []byte("from-s2"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if err := box2.mutateWithRollback("fs.write", []string{bPath}, func() error {
		_, e := box2.Write(bPath, []byte("keep-b"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = box2.Close()

	time.Sleep(15 * time.Millisecond)

	// 第 3 场会话：远程协助再次改坏 shared.txt
	box3, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	box3.rollbackWorkDir = workDir
	fb3, err := newFullBackupSession(workDir, box3, BackupModeDeepTx)
	if err != nil {
		t.Fatal(err)
	}
	fb3.freeSpaceFn = func(string) (uint64, uint64) { return 1 << 40, 1 << 40 }
	fb3.SetSource(SessionSourceRemoteB)
	box3.fullBackup = fb3
	id3 := fb3.ID()

	if err := box3.mutateWithRollback("fs.write", []string{sharedPath}, func() error {
		_, e := box3.Write(sharedPath, []byte("broken-s3"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = box3.Close()

	// 验证会话起止时间、关闭状态与跨会话重叠检测
	d1, err := inspectRollbackSessionDetail(workDir, id1)
	if err != nil {
		t.Fatal(err)
	}
	if d1.Info.ClosedAt == nil || d1.Info.Status != SessionStatusClosed || d1.Info.Source != SessionSourceRemoteB {
		t.Fatalf("unexpected s1 lifecycle meta: %+v", d1.Info)
	}
	if len(d1.NewerOverlap) != 2 {
		t.Fatalf("expected s1 to detect 2 newer overlapping sessions (s2, s3), got %v", d1.NewerOverlap)
	}

	d2, err := inspectRollbackSessionDetail(workDir, id2)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Info.Source != SessionSourceLocalAI || len(d2.NewerOverlap) != 1 {
		t.Fatalf("unexpected s2 detail: source=%s overlap=%v", d2.Info.Source, d2.NewerOverlap)
	}

	d3, err := inspectRollbackSessionDetail(workDir, id3)
	if err != nil {
		t.Fatal(err)
	}
	if len(d3.NewerOverlap) != 0 {
		t.Fatalf("latest session should have zero newer overlaps, got %v", d3.NewerOverlap)
	}

	// 只回滚第 3 次会话：必须精准回到第 2 次结束态，绝不波及第 1、2 次改动
	if err := restoreRollbackSession(workDir, id3); err != nil {
		t.Fatalf("restore s3 failed: %v", err)
	}
	if got := readRaw("shared.txt"); got != "from-s2" {
		t.Fatalf("shared.txt = %q, want %q", got, "from-s2")
	}
	if got := readRaw("a.txt"); got != "keep-a" {
		t.Fatalf("a.txt should remain keep-a, got %q", got)
	}
	if got := readRaw("b.txt"); got != "keep-b" {
		t.Fatalf("b.txt should remain keep-b, got %q", got)
	}

	d3After, err := inspectRollbackSessionDetail(workDir, id3)
	if err != nil || d3After.Info.Status != SessionStatusRolledBack {
		t.Fatalf("expected s3 marked rolled_back, got %+v err=%v", d3After.Info, err)
	}
	rem, err := listRollbackSessions(workDir)
	if err != nil || len(rem) != 2 {
		t.Fatalf("expected 2 remaining open/unrestored sessions (s2, s1), got %d err=%v", len(rem), err)
	}

	// 验证单目录全量回滚会话与全盘会话跨模式重叠检测
	folderDir := t.TempDir()
	subTarget := filepath.Join(folderDir, "sub.txt")
	if err := os.WriteFile(subTarget, []byte("v0"), 0644); err != nil {
		t.Fatal(err)
	}
	fBox, err := OpenFSBox(false, folderDir)
	if err != nil {
		t.Fatal(err)
	}
	fBox.rollbackWorkDir = workDir
	rb, err := newRollbackSession(workDir, fBox)
	if err != nil {
		t.Fatal(err)
	}
	fBox.rollback = rb
	if err := fBox.mutateWithRollback("fs.write", []string{"sub.txt"}, func() error {
		_, e := fBox.Write("sub.txt", []byte("v1"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = fBox.Close()

	time.Sleep(15 * time.Millisecond)
	laterBox, err := OpenFSBox(true, "")
	if err != nil {
		t.Fatal(err)
	}
	laterBox.rollbackWorkDir = workDir
	fbLater, err := newFullBackupSession(workDir, laterBox, BackupModeDeepTx)
	if err != nil {
		t.Fatal(err)
	}
	fbLater.freeSpaceFn = func(string) (uint64, uint64) { return 1 << 40, 1 << 40 }
	laterBox.fullBackup = fbLater
	if err := laterBox.mutateWithRollback("fs.write", []string{filepath.ToSlash(subTarget)}, func() error {
		_, e := laterBox.Write(filepath.ToSlash(subTarget), []byte("v2"), 0, true)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_ = laterBox.Close()

	folderDetail, err := inspectRollbackSessionDetail(workDir, rb.ID())
	if err != nil {
		t.Fatal(err)
	}
	if len(folderDetail.NewerOverlap) == 0 || !strings.Contains(folderDetail.NewerOverlap[0], fbLater.ID()) {
		t.Fatalf("expected folder session overlap to detect %s, got %v", fbLater.ID(), folderDetail.NewerOverlap)
	}
}

func TestV10OnlineRollbackByAAndBWithRotation(t *testing.T) {
	ctx := t.Context()
	workDirB := t.TempDir()
	sharedDir := t.TempDir()
	targetFile := filepath.Join(sharedDir, "config.yml")
	if err := os.WriteFile(targetFile, []byte("port: 80\n"), 0644); err != nil {
		t.Fatal(err)
	}

	auditB, err := OpenAuditLogger(filepath.Join(workDirB, "logs"), "B", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer auditB.Close()

	ctrl := NewEndpointController(ctx, auditB, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, bErr := OpenFSBox(false, sharedDir)
		if bErr != nil {
			return nil, false, bErr
		}
		box.rollbackWorkDir = workDirB
		rb, rErr := newRollbackSession(workDirB, box)
		if rErr != nil {
			_ = box.Close()
			return nil, false, rErr
		}
		box.rollback = rb
		return box, true, nil
	}, nil)
	defer ctrl.Close()

	cSess, sSess := makeConnectedSessionPair(t)
	ctrl.BindSession(sSess, nil)
	cSess.Start(nil, nil, nil)

	var grant AccessGrant
	if err := cSess.Call("session.request_access", AccessRequest{
		Mode: "assist", ClientID: "online-rb-cid", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &grant, 3*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant failed: %+v err=%v", grant, err)
	}
	if !slices.Contains(grant.Capabilities, CapOnlineRollbackV1) {
		t.Fatalf("missing %s capability: %v", CapOnlineRollbackV1, grant.Capabilities)
	}

	// 1. A 端修改文件 -> 预览 -> 在线回滚并原地轮转出第 2 个恢复点
	if err := cSess.Call("fs.write", map[string]any{"path": "config.yml", "data": []byte("port: 8080\n"), "truncate": true}, nil, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	var preview RollbackSessionDetail
	if err := cSess.Call("session.rollback_preview", nil, &preview, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if len(preview.Changes) != 1 || preview.Changes[0].Path != "config.yml" || preview.Changes[0].Action != "modified" {
		t.Fatalf("unexpected rollback preview: %+v", preview.Changes)
	}

	var repA OnlineRollbackReply
	if err := cSess.Call("session.rollback", nil, &repA, 5*time.Second, nil); err != nil {
		t.Fatalf("online rollback by A failed: %v", err)
	}
	if !repA.OK || repA.NewSessionID == "" || repA.NewSessionID == repA.RolledBackSessionID {
		t.Fatalf("expected session rotation on online rollback, got %+v", repA)
	}
	if got, _ := os.ReadFile(targetFile); string(got) != "port: 80\n" {
		t.Fatalf("config.yml after rollback A = %q", string(got))
	}

	// 2. 不断连继续写入新文件 -> B 端直接在线回滚，再度轮转出第 3 个恢复点，绝不影响首轮已封存恢复点
	if err := cSess.Call("fs.write", map[string]any{"path": "extra.txt", "data": []byte("new-from-round-2"), "truncate": true}, nil, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	repB, err := ctrl.RollbackCurrentSession("B", false)
	if err != nil {
		t.Fatalf("online rollback by B failed: %v", err)
	}
	if repB.RolledBackSessionID != repA.NewSessionID || repB.NewSessionID == repB.RolledBackSessionID {
		t.Fatalf("unexpected B rotation reply: %+v (prev new=%s)", repB, repA.NewSessionID)
	}
	if _, statErr := os.Stat(filepath.Join(sharedDir, "extra.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("expected extra.txt removed after round-2 rollback, err=%v", statErr)
	}

	// 3. 验证 A 端严禁强行覆盖 B 端在会话外手动修改的文件
	if err := cSess.Call("fs.write", map[string]any{"path": "config.yml", "data": []byte("port: 9000\n"), "truncate": true}, nil, 3*time.Second, nil); err != nil {
		t.Fatal(err)
	}
	// 模拟 B 机外部程序二次修改同一文件
	if err := os.WriteFile(targetFile, []byte("port: 9999\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := cSess.Call("session.rollback", nil, &repA, 5*time.Second, nil); err == nil {
		t.Fatal("expected A online rollback to be rejected on external modification conflict")
	}
	if got, _ := os.ReadFile(targetFile); string(got) != "port: 9999\n" {
		t.Fatalf("external local edit should stay protected, got %q", string(got))
	}
}

func TestV10LocalAIReasoningStripSummaryAndMockAgentLoop(t *testing.T) {
	// 1. 思考链剥离与摘要提取测试
	rawThink := "<think>第一段内部废话\n不应该出现在屏幕上</think>\n你好。\n<thought>第二段思考</thought>\n[[ASSIST_SUMMARY]]\n- 已定位 nginx 端口被占用并修正为 8443。\n- 备份恢复点可随时撤销。"
	sum, hit := extractAISummary(rawThink)
	if !hit || strings.Contains(sum, "废话") || strings.Contains(sum, "<think") || !strings.Contains(sum, "8443") {
		t.Fatalf("extractAISummary mismatch: hit=%v sum=%q", hit, sum)
	}
	unclosedSum, hit2 := extractAISummary("这是直白总结\n<think>未闭合思考块应被切掉")
	if hit2 || strings.Contains(unclosedSum, "未闭合") || unclosedSum != "这是直白总结" {
		t.Fatalf("unclosed think strip mismatch: hit=%v sum=%q", hit2, unclosedSum)
	}

	if u, err := normalizeChatCompletionsURL("http://127.0.0.1:11434"); err != nil || u != "http://127.0.0.1:11434/v1/chat/completions" {
		t.Fatalf("normalizeChatCompletionsURL = %q err=%v", u, err)
	}
	msgs := []llmMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u"},
		{Role: "tool", Content: strings.Repeat("A", 1500)},
		{Role: "assistant", Content: "mid"},
		{Role: "tool", Content: strings.Repeat("B", 1500)},
		{Role: "assistant", Content: "a2"},
		{Role: "tool", Content: "recent-tool"},
		{Role: "assistant", Content: "done"},
	}
	compacted := compactMessagesForTurn(msgs)
	if len(compacted[2].Content) >= 1500 || !strings.Contains(compacted[2].Content, "已自动压缩") || compacted[6].Content != "recent-tool" {
		t.Fatalf("compactMessagesForTurn unexpected behavior: old=%d recent=%q", len(compacted[2].Content), compacted[6].Content)
	}

	// 2. 端到端 Mock 单机 AI 应急排查 + 改写 + 只读拦截 + 回滚闭环
	ctx := t.Context()
	workDir := t.TempDir()
	projDir := t.TempDir()
	confPath := filepath.Join(projDir, "app.conf")
	if err := os.WriteFile(confPath, []byte("listen=80\nmode=prod\n"), 0644); err != nil {
		t.Fatal(err)
	}

	audit, err := OpenAuditLogger(filepath.Join(workDir, "logs"), "LocalAI", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()

	box, err := OpenFSBox(false, projDir)
	if err != nil {
		t.Fatal(err)
	}
	box.rollbackWorkDir = workDir
	rb, err := newRollbackSession(workDir, box)
	if err != nil {
		t.Fatal(err)
	}
	rb.SetSource(SessionSourceLocalAI)
	box.rollback = rb

	st := &localAIScopeState{
		workDir:    workDir,
		box:        box,
		fullAccess: false,
		rootPath:   projDir,
		backupMode: BackupModeFolderFull,
	}
	defer st.closeBox(audit, "test done")

	step := 0
	mockChat := func(_ context.Context, _ localAIConfig, hist []llmMessage, _ []llmToolDef) (llmMessage, error) {
		step++
		switch step {
		case 1:
			return llmMessage{ToolCalls: []llmToolCall{
				{ID: "t1", Type: "function", Function: llmToolCallFunc{Name: "list_files", Arguments: `{"path":"."}`}},
				{ID: "t2", Type: "function", Function: llmToolCallFunc{Name: "read_lines", Arguments: `{"path":"app.conf","start_line":1,"end_line":10}`}},
			}}, nil
		case 2:
			// 刻意缺失 replacement 验证本地工具也强制参数防护，然后改用完整参数修正
			return llmMessage{ToolCalls: []llmToolCall{
				{ID: "t3", Type: "function", Function: llmToolCallFunc{Name: "edit_file", Arguments: `{"path":"app.conf","target":"listen=80"}`}},
				{ID: "t4", Type: "function", Function: llmToolCallFunc{Name: "edit_file", Arguments: `{"path":"app.conf","target":"listen=80","replacement":"listen=8443"}`}},
			}}, nil
		default:
			if len(hist) == 0 || hist[len(hist)-1].Role != "tool" {
				return llmMessage{}, os.ErrInvalid
			}
			return llmMessage{
				Content: "<think>一大段冗余的推理过程，绝对不能输出给客户看</think>\n[[ASSIST_SUMMARY]]\n- 问题：app.conf 原监听端口为 80。\n- 操作：已将 app.conf 中的 listen=80 替换为 listen=8443。",
			}, nil
		}
	}

	cfg := localAIConfig{Provider: "local", BaseURL: "http://127.0.0.1:11434", Model: "qwen2.5:14b"}
	_, summary, ops, err := runLocalAITurn(ctx, cfg, st, audit, nil, "把 app.conf 端口改成 8443", mockChat, nil, false)
	if err != nil {
		t.Fatalf("runLocalAITurn failed: %v", err)
	}
	if strings.Contains(summary, "冗余") || !strings.Contains(summary, "8443") {
		t.Fatalf("summary unexpected: %q", summary)
	}
	if len(ops) != 2 || ops[0].OK || !ops[1].OK {
		t.Fatalf("expected 1 rejected edit + 1 succeeded edit in ops, got %+v", ops)
	}
	if got, _ := os.ReadFile(confPath); string(got) != "listen=8443\nmode=prod\n" {
		t.Fatalf("app.conf content = %q", string(got))
	}

	// 验证审计日志已记录本机 AI 的写入操作
	logBytes, err := os.ReadFile(audit.Path())
	if err != nil {
		t.Fatal(err)
	}
	logText := string(logBytes)
	if !strings.Contains(logText, "[LocalAI]") || !strings.Contains(logText, "fs.edit") {
		t.Fatalf("expected audit log to record LocalAI edits, got:\n%s", logText)
	}

	// 验证只读模式硬性拒绝修改
	roBox, err := OpenFSBox(false, projDir)
	if err != nil {
		t.Fatal(err)
	}
	defer roBox.Close()
	roState := &localAIScopeState{workDir: workDir, box: roBox, readOnly: true, rootPath: projDir, backupMode: BackupModeNone}
	_, _, _, _, roErr := executeLocalToolCall(ctx, roState, audit, "write_file", []byte(`{"path":"app.conf","text":"hack"}`), nil, nil)
	if roErr == nil {
		t.Fatal("readonly LocalAI state must deny write_file")
	}

	// 模拟恢复整场本机 AI 会话
	oldID := st.sessionID()
	st.closeBox(audit, "finish")
	if err := restoreRollbackSession(workDir, oldID); err != nil {
		t.Fatalf("rollback local AI session failed: %v", err)
	}
	if got, _ := os.ReadFile(confPath); string(got) != "listen=80\nmode=prod\n" {
		t.Fatalf("after rollback app.conf = %q", string(got))
	}
}
