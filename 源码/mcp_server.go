package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpCallToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (a *AIServer) verifyMCPAuth(r *http.Request) bool {
	if r.Host != a.Addr || len(r.Header.Values("Origin")) > 0 {
		return false
	}
	if strings.HasPrefix(r.URL.Path, "/mcp/") {
		pathToken := strings.TrimPrefix(r.URL.Path, "/mcp/")
		pathToken = strings.TrimSuffix(pathToken, "/")
		if len(pathToken) > 0 && subtle.ConstantTimeCompare([]byte(pathToken), []byte(a.Token)) == 1 {
			return true
		}
	}
	auth := r.Header.Get("Authorization")
	expected := "Bearer " + a.Token
	return subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) == 1
}

func (a *AIServer) handleMCPHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.checkLocalHostAndOrigin(w, r) {
		return
	}
	if !a.verifyMCPAuth(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error": "缺少或无效的 MCP 访问令牌",
			"hint":  "建议使用永久免配模式 `remote-assist --mcp-stdio`，或在 A 端操控台输入 `ai` 获取当前会话的 /mcp/<token> 地址。",
		})
		return
	}

	switch r.Method {
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "当前 MCP 端点采用 Streamable HTTP POST JSON-RPC 模式（或使用 CLI 模式 remote-assist --mcp-stdio）"})
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST JSON-RPC 调用"})
		return
	}

	rawBody, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "请求体超过 8 MiB 上限"},
		})
		return
	}

	trimmed := trimJSONBytes(rawBody)
	if len(trimmed) == 0 {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "空的 JSON-RPC 请求体"},
		})
		return
	}

	if trimmed[0] == '[' {
		var batch []jsonRPCRequest
		if err := json.Unmarshal(trimmed, &batch); err != nil || len(batch) == 0 {
			writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "无效的 JSON-RPC 批量请求格式"},
			})
			return
		}
		responses := make([]jsonRPCResponse, 0, len(batch))
		for _, req := range batch {
			if resp, hasReply := a.dispatchMCPRequest(r.Context(), w, req); hasReply {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, http.StatusOK, responses)
		return
	}

	var single jsonRPCRequest
	if err := json.Unmarshal(trimmed, &single); err != nil {
		writeJSON(w, http.StatusBadRequest, jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "JSON 解析错误"},
		})
		return
	}
	resp, hasReply := a.dispatchMCPRequest(r.Context(), w, single)
	if !hasReply {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func isJSONRPCNotification(id json.RawMessage) bool {
	return len(bytes.TrimSpace(id)) == 0
}

func negotiateMCPProtocolVersion(requested string) string {
	switch strings.TrimSpace(requested) {
	case "2024-11-05", "2025-03-26", "2025-06-18":
		return strings.TrimSpace(requested)
	default:
		return "2025-03-26"
	}
}

func (a *AIServer) buildDynamicMCPInstructions(ctx context.Context) string {
	m := a.snapshotMeta(ctx)
	transport := a.currentTransport()
	rg := buildRelayGuide(transport, m.ConfiguredRelayURL)

	execNote := "允许 exec_command（Windows 为 PowerShell，Linux 为 bash/sh）"
	if !m.ExecAllowed {
		execNote = "当前会话已硬性禁用 exec_command（单文件夹沙箱或完整回滚模式，检索内容请用 search_files）"
	}
	peerDesc := strings.TrimSpace(m.PeerOS + "/" + m.PeerArch)
	if m.PeerHostname != "" {
		peerDesc = m.PeerHostname + " (" + peerDesc + ")"
	}
	pathRule := m.PathRule
	if pathRule == "" {
		pathRule = "请先调用 bootstrap 获取当前沙箱路径规则与根目录清单。"
	}
	backupHint := m.BackupGuide
	if backupHint == "" && m.BackupMode != "" {
		backupHint = describeBackupGuide(m.BackupMode)
	}
	if backupHint == "" {
		backupHint = "在全盘开放模式下执行会改动文件的命令或批量操作前，请先调用 backup_tx 预锁事务基线。"
	}
	return fmt.Sprintf(
		"远端设备操控网关已就绪｜远端=%s｜链路=%s｜sandbox_mode=%s｜backup_mode=%s｜exec_allowed=%v（%s）。路径规则：%s 备份协同：%s 推荐调用顺序：① 首调 bootstrap 一次获取环境体征、备份模式、根目录前 50 项文件与中继指南；② 用 search_files / read_lines 定位代码并获取 <=32MiB 全文件 sha256；③ 批量大改或运行会修改/删除文件的 exec_command 前先调 backup_tx（或传 exec_command.backup_paths）锁定初版事务基线；④ 改文件优先用 edit_file（传 expected_sha256 与 expect_unique=true），新建/覆盖文件用 write_file 且文本字段必须为 \"text\"（严禁写 \"content\"）。中继提示：%s",
		peerDesc, transport, m.SandboxMode, m.BackupMode, m.ExecAllowed, execNote, pathRule, backupHint, rg.Recommendation,
	)
}

func (a *AIServer) dispatchMCPRequest(ctx context.Context, w http.ResponseWriter, req jsonRPCRequest) (jsonRPCResponse, bool) {
	isNotif := isJSONRPCNotification(req.ID)
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if isNotif {
			return jsonRPCResponse{}, false
		}
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: -32600, Message: "无效的 JSON-RPC 2.0 请求（缺少 jsonrpc=2.0 或 method）"},
		}, true
	}

	if isNotif || strings.HasPrefix(req.Method, "notifications/") {
		return jsonRPCResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		protoVer := negotiateMCPProtocolVersion(p.ProtocolVersion)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    "remote-assist",
					"version": AppVersion,
				},
				"instructions": a.buildDynamicMCPInstructions(ctx),
			},
		}, true

	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "tools/list":
		m := a.snapshotMeta(ctx)
		execAllowed := true
		if a.metaInitialized || m.SandboxMode != "" {
			execAllowed = m.ExecAllowed
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": buildMCPToolCatalogForMode(execAllowed),
			},
		}, true

	case "tools/call":
		var callParams struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil || strings.TrimSpace(callParams.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "tools/call 参数无效：必须提供工具名称 name"},
			}, true
		}
		toolRes, rpcErr := a.executeMCPTool(ctx, w, callParams.Name, callParams.Arguments)
		if rpcErr != nil {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   rpcErr,
			}, true
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  toolRes,
		}, true

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "不支持的 MCP 方法：" + req.Method},
		}, true
	}
}

func mcpSuccessJSON(v any) mcpCallToolResult {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return mcpCallToolResult{
		Content: []mcpTextContent{{
			Type: "text",
			Text: strings.TrimSpace(buf.String()),
		}},
		IsError: false,
	}
}

func mcpToolFailure(err error) mcpCallToolResult {
	msg := "未知错误"
	if err != nil {
		msg = err.Error()
	}
	return mcpCallToolResult{
		Content: []mcpTextContent{{
			Type: "text",
			Text: msg,
		}},
		IsError: true,
	}
}

func (a *AIServer) executeMCPTool(ctx context.Context, w http.ResponseWriter, name string, rawArgs json.RawMessage) (mcpCallToolResult, *jsonRPCError) {
	trimmed := trimJSONBytes(rawArgs)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		rawArgs = []byte("{}")
	} else {
		rawArgs = trimmed
	}
	res, err := a.executeUnifiedTool(ctx, w, "A-MCP", name, rawArgs)
	if err != nil {
		var unk *unknownToolError
		if errors.As(err, &unk) {
			return mcpCallToolResult{}, &jsonRPCError{Code: -32602, Message: unk.Error()}
		}
		return mcpToolFailure(err), nil
	}
	return mcpSuccessJSON(res), nil
}

func buildMCPToolCatalog() []mcpToolDef {
	return buildMCPToolCatalogForMode(true)
}

func buildMCPToolCatalogForMode(execAllowed bool) []mcpToolDef {
	const remotePathHint = "（单文件夹沙箱模式必传相对于 '.' 的相对路径如 'readme.txt'，严禁拼接 default_dir 宿主前缀；Windows 全盘模式访问具体文件需带盘符如 'C:/...'）"

	tools := []mcpToolDef{
		{
			Name:        "bootstrap",
			Description: "一键获取远端设备系统体征（sysinfo）、当前沙箱路径规则（path_rule）、根目录前 50 项文件（root_files）及自建中继服务器（relay-server）配置指南。冷启动接入后请首先调用。",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "sysinfo",
			Description: "读取远端设备 B 的操作系统、架构、盘符容量、实时 CPU%、可用内存、系统负载、sandbox_mode、backup_mode、backup_guide、virtual_root、path_rule、授权范围及是否允许执行命令（exec_allowed）。",
			InputSchema: map[string]any{
				"type":                 "object",
				"properties":           map[string]any{},
				"additionalProperties": false,
			},
		},
		{
			Name:        "backup_tx",
			Description: "AI 事务级写前留底协同工具。在全盘开放模式（deep_tx 深度备份 / micro 微量备份）下，当即将执行会修改/删除文件的 exec_command 命令或进行跨文件批量改造前，先调用 action='prepare' 并传入涉及的 paths 数组预锁初版原件基线（首触去重，重复修改同一文件零额外开销；deep_tx 空间不足时写前 Fail-Closed 保护原件）；传 action='status' 查询当前会话备份池状态。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{"type": "string", "enum": []string{"prepare", "status"}, "description": "事务动作：'prepare' 锁定指定路径初版基线（paths 非空时默认），'status' 查询当前会话备份统计"},
					"paths":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "action='prepare' 时传入即将修改、覆盖、删除或命令将波及的远端文件/目录路径列表 " + remotePathHint},
					"note":   map[string]any{"type": "string", "description": "可选事务说明（如 '修改 nginx.conf 并执行语法测试'）"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "list_files",
			Description: "分页列出远端目录内容（Windows 全盘模式下传 '/' 或 '.' 列出全部磁盘驱动器及可用容量）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string", "description": "远端目录路径，默认 '.' " + remotePathHint},
					"offset": map[string]any{"type": "integer", "description": "分页起始偏移（默认 0）"},
					"limit":  map[string]any{"type": "integer", "description": "单页最大条数（1~500，默认 100）"},
				},
				"additionalProperties": false,
			},
		},
		{
			Name:        "read_file",
			Description: "按字节偏移分段读取远端文件（UTF-8 文本自动对齐多字节字符边界，二进制文件返回 Base64）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":   map[string]any{"type": "string", "description": "远端文件路径 " + remotePathHint},
					"offset": map[string]any{"type": "integer", "description": "起始字节偏移（默认 0）"},
					"length": map[string]any{"type": "integer", "description": "读取字节数（最大 2 MiB，默认 256 KiB）"},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "read_lines",
			Description: "按行号区间（1-based 闭区间）读取远端 UTF-8 文本文件，并返回总行数（仅 total_lines_known=true 时有效）与 <=32 MiB 文件的全文件 SHA-256（供 edit_file 乐观锁校验）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "远端文本文件路径 " + remotePathHint},
					"start_line": map[string]any{"type": "integer", "description": "起始行号（从 1 开始，默认 1）"},
					"end_line":   map[string]any{"type": "integer", "description": "结束行号（闭区间，单次跨度最多 2000 行）"},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "search_files",
			Description: "在远端授权目录或指定文件内快速搜索关键字或正则表达式（即使在禁用远程命令的单文件夹受限模式下亦可使用）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":           map[string]any{"type": "string", "description": "搜索起始目录或文件路径，默认 '.' " + remotePathHint},
					"query":          map[string]any{"type": "string", "description": "搜索关键字或正则表达式"},
					"is_regex":       map[string]any{"type": "boolean", "description": "是否按正则表达式匹配"},
					"case_sensitive": map[string]any{"type": "boolean", "description": "是否区分大小写"},
					"max_results":    map[string]any{"type": "integer", "description": "最大返回命中条数（默认 100，最高 500）"},
				},
				"required":             []string{"query"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "write_file",
			Description: "在远端创建、原子覆盖或在现有文件内按偏移续写内容（单次最多 4 MiB；更大文件请用 upload_file）。注意：文本内容必须使用 \"text\" 字段（创建空文件传 \"text\":\"\"），严禁误传 \"content\" 字段！",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string", "description": "远端目标文件路径 " + remotePathHint},
					"text":     map[string]any{"type": "string", "description": "要写入的 UTF-8 文本内容（与 b64 二选一；空文件传空串 \"\"）"},
					"b64":      map[string]any{"type": "string", "description": "要写入的二进制内容 Base64 编码（与 text 二选一）"},
					"offset":   map[string]any{"type": "integer", "description": "写入字节偏移（默认 0）"},
					"truncate": map[string]any{"type": "boolean", "description": "offset=0 时是否截断覆盖原文件（默认 true）"},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "edit_file",
			Description: "精确替换远端文本文件中的目标片段（最高支持 64 MiB 流式替换），支持 expected_sha256 乐观锁与 expect_unique 唯一匹配校验。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":            map[string]any{"type": "string", "description": "远端文件路径 " + remotePathHint},
					"target":          map[string]any{"type": "string", "description": "待匹配的原始文本片段（非空，<= 1 MiB）"},
					"replacement":     map[string]any{"type": "string", "description": "替换后的新文本片段"},
					"replace_all":     map[string]any{"type": "boolean", "description": "是否替换所有匹配项（默认 false）"},
					"expect_unique":   map[string]any{"type": "boolean", "description": "默认 true；当 replace_all=false 时，若匹配多于 1 处则拒绝修改"},
					"expected_sha256": map[string]any{"type": "string", "description": "期望的修改前全文件 SHA-256（先调 read_lines 获取，不匹配则拒绝覆盖）"},
				},
				"required":             []string{"path", "target", "replacement"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "mkdir",
			Description: "在远端递归创建目录。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "要创建的远端目录路径 " + remotePathHint},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "move_path",
			Description: "在远端移动或重命名文件/文件夹。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"src": map[string]any{"type": "string", "description": "远端源路径 " + remotePathHint},
					"dst": map[string]any{"type": "string", "description": "远端目标路径 " + remotePathHint},
				},
				"required":             []string{"src", "dst"},
				"additionalProperties": false,
			},
		},
		{
			Name:        "delete_path",
			Description: "删除远端文件或文件夹。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string", "description": "远端待删除路径 " + remotePathHint},
					"recursive": map[string]any{"type": "boolean", "description": "删除非空目录时是否递归删除"},
				},
				"required":             []string{"path"},
				"additionalProperties": false,
			},
		},
	}

	if execAllowed {
		tools = append(tools, mcpToolDef{
			Name:        "exec_command",
			Description: "在远端 B 执行 Shell/PowerShell 命令（仅当 B 端授权全量开放选项 1 或 2 即 exec_allowed=true 时可用；Windows 执行 PowerShell，Unix 执行 bash/sh；若命令会修改或删除远端文件，请先调用 backup_tx 或在本参数传 backup_paths 锁定写前备份基线！默认折叠进度条与 >3 行连续重复输出，如需原始输出传 raw_output=true）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":      map[string]any{"type": "string", "description": "要执行的命令"},
					"work_dir":     map[string]any{"type": "string", "description": "可选远端工作目录"},
					"timeout_sec":  map[string]any{"type": "integer", "description": "超时秒数（默认 60，最高 600）"},
					"raw_output":   map[string]any{"type": "boolean", "description": "是否跳过进度条覆写与重复行折叠保留原始输出"},
					"backup_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：命令执行前自动纳入会话备份保护的文件或目录路径列表 " + remotePathHint},
				},
				"required":             []string{"command"},
				"additionalProperties": false,
			},
		})
	}

	tools = append(tools,
		mcpToolDef{
			Name:        "upload_file",
			Description: "将本机（A 端）任意大小文件通过分块哈希校验与位图断点续传高速上传到远端（B 端）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"local_path":  map[string]any{"type": "string", "description": "A 端本机源文件路径"},
					"remote_path": map[string]any{"type": "string", "description": "B 端远端目标保存路径 " + remotePathHint},
				},
				"required":             []string{"local_path"},
				"additionalProperties": false,
			},
		},
		mcpToolDef{
			Name:        "download_file",
			Description: "将远端（B 端）任意大小文件通过单句柄二进制流分块校验与断点续传高速下载到本机（A 端）。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote_path": map[string]any{"type": "string", "description": "B 端远端源文件路径 " + remotePathHint},
					"local_path":  map[string]any{"type": "string", "description": "A 端本机目标保存路径"},
				},
				"required":             []string{"remote_path"},
				"additionalProperties": false,
			},
		},
		mcpToolDef{
			Name:        "upload_dir",
			Description: "将本机（A 端）整个目录安全打包为 tar.gz 上传并在远端（B 端）*os.Root 沙箱内防逃逸解包。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"local_dir":  map[string]any{"type": "string", "description": "A 端本机源目录路径"},
					"remote_dir": map[string]any{"type": "string", "description": "B 端远端目标目录路径 " + remotePathHint},
				},
				"required":             []string{"local_dir"},
				"additionalProperties": false,
			},
		},
		mcpToolDef{
			Name:        "download_dir",
			Description: "将远端（B 端）整个目录在沙箱内安全打包为 tar.gz 下载并在本机（A 端）防逃逸解包。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote_dir": map[string]any{"type": "string", "description": "B 端远端源目录路径 " + remotePathHint},
					"local_dir":  map[string]any{"type": "string", "description": "A 端本机目标保存目录路径"},
				},
				"required":             []string{"remote_dir"},
				"additionalProperties": false,
			},
		},
		mcpToolDef{
			Name:        "pull_project",
			Description: "将 B 端已授权的项目目录拉取到 A 端的代码协助工作副本并记录文件基准（自动跳过 .git），返回本机目录和工作副本编号。注意：无 push_project API，本地修改后须由人类在 A 端终端输入 project 预览并确认回传；若需纯 AI 自动闭环改远端代码请直接用 edit_file / write_file。",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"remote_dir": map[string]any{"type": "string", "minLength": 1, "description": "B 端项目目录路径，使用 list_files 返回的目录路径 " + remotePathHint},
				},
				"required":             []string{"remote_dir"},
				"additionalProperties": false,
			},
		},
	)
	return tools
}

// ============================================================================
// 原生 --mcp-stdio 永久免改配置桥接器（动态发现 ai-session.json，离线友好自引导）
// ============================================================================

func RunMCPStdioBridge(ctx context.Context, paths RuntimePaths) error {
	return serveMCPStdioStream(ctx, paths, os.Stdin, os.Stdout)
}

func serveMCPStdioStream(ctx context.Context, paths RuntimePaths, in io.Reader, out io.Writer) error {
	br := bufio.NewReaderSize(in, 64*1024)
	httpClient := newLocalLoopbackHTTPClient(10 * time.Minute)

	for {
		if ctx.Err() != nil {
			return nil
		}
		rawMsg, framed, err := readMCPStdioMessage(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		trimmed := trimJSONBytes(rawMsg)
		if len(trimmed) == 0 {
			continue
		}

		replyBytes, hasReply := handleSingleOrBatchMCPStdio(ctx, paths, httpClient, trimmed)
		if !hasReply || len(replyBytes) == 0 {
			continue
		}
		if wErr := writeMCPStdioMessage(out, replyBytes, framed); wErr != nil {
			return wErr
		}
	}
}

func readMCPStdioMessage(br *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := br.ReadBytes('\n')
		if err != nil && len(line) == 0 {
			return nil, false, err
		}
		trimmedLine := trimJSONBytes(line)
		if len(trimmedLine) == 0 {
			if err != nil {
				return nil, false, err
			}
			continue
		}
		// 兼容旧版 Content-Length 帧头模式与标准 MCP NDJSON 单行模式
		if len(trimmedLine) >= 15 && strings.EqualFold(string(trimmedLine[:15]), "Content-Length:") {
			valStr := strings.TrimSpace(string(trimmedLine[15:]))
			n, cErr := strconv.Atoi(valStr)
			if cErr != nil || n < 0 || n > (8<<20) {
				return nil, true, fmt.Errorf("无效的 MCP stdio Content-Length: %q", valStr)
			}
			for {
				hdrLine, hErr := br.ReadBytes('\n')
				if hErr != nil && len(hdrLine) == 0 {
					return nil, true, hErr
				}
				if len(bytes.TrimSpace(hdrLine)) == 0 {
					break
				}
			}
			body := make([]byte, n)
			if _, rErr := io.ReadFull(br, body); rErr != nil {
				return nil, true, rErr
			}
			return trimJSONBytes(body), true, nil
		}
		return trimmedLine, false, nil
	}
}

func writeMCPStdioMessage(out io.Writer, payload []byte, framed bool) error {
	var compact bytes.Buffer
	if err := json.Compact(&compact, bytes.TrimSpace(payload)); err != nil {
		compact.Reset()
		compact.Write(bytes.TrimSpace(payload))
	}
	data := compact.Bytes()
	if framed {
		hdr := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(data))
		if _, err := io.WriteString(out, hdr); err != nil {
			return err
		}
		_, err := out.Write(data)
		return err
	}
	data = append(data, '\n')
	_, err := out.Write(data)
	return err
}

func handleSingleOrBatchMCPStdio(ctx context.Context, paths RuntimePaths, client *http.Client, raw []byte) ([]byte, bool) {
	// 优先动态探活当前活跃会话并透明转发
	if sess, ok := loadAndProbeActiveSession(ctx, paths.WorkDir); ok {
		if forwarded, status, fErr := forwardMCPToActiveHTTP(ctx, client, sess, raw); fErr == nil {
			if status == http.StatusAccepted || len(bytes.TrimSpace(forwarded)) == 0 {
				return nil, false
			}
			return forwarded, true
		}
	}

	// 当前尚未建立活跃会话：本地离线应答，确保 IDE 零报错挂载且随时可调 bootstrap 获取配对与中继指南
	if raw[0] == '[' {
		var batch []jsonRPCRequest
		if err := json.Unmarshal(raw, &batch); err != nil || len(batch) == 0 {
			resp, _ := json.Marshal(jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &jsonRPCError{Code: -32700, Message: "无效的 JSON-RPC 批量请求格式"},
			})
			return resp, true
		}
		replies := make([]jsonRPCResponse, 0, len(batch))
		for _, req := range batch {
			if r, ok := dispatchOfflineMCPRequest(paths, req); ok {
				replies = append(replies, r)
			}
		}
		if len(replies) == 0 {
			return nil, false
		}
		out, _ := json.Marshal(replies)
		return out, true
	}

	var single jsonRPCRequest
	if err := json.Unmarshal(raw, &single); err != nil {
		resp, _ := json.Marshal(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &jsonRPCError{Code: -32700, Message: "JSON 解析错误"},
		})
		return resp, true
	}
	reply, ok := dispatchOfflineMCPRequest(paths, single)
	if !ok {
		return nil, false
	}
	out, _ := json.Marshal(reply)
	return out, true
}

func forwardMCPToActiveHTTP(ctx context.Context, client *http.Client, sess AISessionDiscoveryFile, payload []byte) ([]byte, int, error) {
	targetURL := "http://" + sess.Addr + "/mcp/" + sess.Token
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, 0, err
	}
	req.Host = sess.Addr
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return nil, resp.StatusCode, fmt.Errorf("active MCP returned HTTP %d", resp.StatusCode)
	}
	return body, resp.StatusCode, nil
}

func dispatchOfflineMCPRequest(paths RuntimePaths, req jsonRPCRequest) (jsonRPCResponse, bool) {
	isNotif := isJSONRPCNotification(req.ID)
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if isNotif {
			return jsonRPCResponse{}, false
		}
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &jsonRPCError{Code: -32600, Message: "无效的 JSON-RPC 2.0 请求"},
		}, true
	}
	if isNotif || strings.HasPrefix(req.Method, "notifications/") {
		return jsonRPCResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": negotiateMCPProtocolVersion(p.ProtocolVersion),
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "remote-assist",
					"version": AppVersion,
				},
				"instructions": "remote-assist 处于 --mcp-stdio 常驻桥接待命状态（当前本机尚未建立活跃的 A->B 远程协助会话）。请先调用 bootstrap 工具获取完整的配对启动步骤与自建中继服务器（relay-server）配置说明；一旦用户在终端接通远端 B，无需重启 IDE，所有远端工具将立即自动生效。",
			},
		}, true

	case "ping":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}, true

	case "tools/list":
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": buildMCPToolCatalogForMode(true),
			},
		}, true

	case "tools/call":
		var callParams struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil || strings.TrimSpace(callParams.Name) == "" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &jsonRPCError{Code: -32602, Message: "tools/call 参数无效：必须提供工具名称 name"},
			}, true
		}
		offlineGuide := buildOfflineBootstrapPayload(paths)
		if callParams.Name == "bootstrap" {
			return jsonRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  mcpSuccessJSON(offlineGuide),
			}, true
		}
		offlineGuide["error"] = fmt.Sprintf("当前尚未建立活跃的远端协助会话（无法执行 %s）：请先引导用户启动操控端 A 配对连接远端 B（详见 connect_guide 与 relay_guide），接通后无需重启 MCP 即可直接调用。", callParams.Name)
		res := mcpSuccessJSON(offlineGuide)
		res.IsError = true
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  res,
		}, true

	default:
		return jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &jsonRPCError{Code: -32601, Message: "不支持的 MCP 方法：" + req.Method},
		}, true
	}
}
