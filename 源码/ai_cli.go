package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type aiCLIFlag struct {
	enabled   bool
	inlineCmd string
}

func (f *aiCLIFlag) String() string {
	if f == nil || !f.enabled {
		return "false"
	}
	return "true"
}

func (f *aiCLIFlag) IsBoolFlag() bool { return true }

func (f *aiCLIFlag) Set(s string) error {
	trimmed := strings.TrimSpace(s)
	switch strings.ToLower(trimmed) {
	case "", "true", "1", "yes":
		f.enabled = true
	case "false", "0", "no":
		f.enabled = false
		f.inlineCmd = ""
	default:
		f.enabled = true
		f.inlineCmd = trimmed
	}
	return nil
}

// newLocalLoopbackHTTPClient 创建专用于 127.0.0.1 本机回环通信的 HTTP 客户端，强制绕过任何系统或环境变量代理。
func newLocalLoopbackHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:               nil,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     15 * time.Second,
		},
	}
}

func loadAndProbeActiveSession(ctx context.Context, workDir string) (AISessionDiscoveryFile, bool) {
	if strings.TrimSpace(workDir) == "" {
		return AISessionDiscoveryFile{}, false
	}
	sessPath := filepath.Join(workDir, aiSessionFileName)
	raw, err := os.ReadFile(sessPath)
	if err != nil {
		return AISessionDiscoveryFile{}, false
	}
	var rec AISessionDiscoveryFile
	if err := json.Unmarshal(trimJSONBytes(raw), &rec); err != nil {
		return AISessionDiscoveryFile{}, false
	}
	rec.Addr = strings.TrimSpace(rec.Addr)
	rec.Token = strings.TrimSpace(rec.Token)
	if !strings.HasPrefix(rec.Addr, "127.0.0.1:") || rec.Token == "" {
		return AISessionDiscoveryFile{}, false
	}

	probeCtx := ctx
	if probeCtx == nil {
		probeCtx = context.Background()
	}
	pCtx, cancel := context.WithTimeout(probeCtx, 1500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(pCtx, http.MethodGet, "http://"+rec.Addr+"/v1/help", nil)
	if err != nil {
		return AISessionDiscoveryFile{}, false
	}
	req.Host = rec.Addr
	req.Header.Set("Authorization", "Bearer "+rec.Token)

	client := newLocalLoopbackHTTPClient(1500 * time.Millisecond)
	resp, err := client.Do(req)
	if err != nil {
		return AISessionDiscoveryFile{}, false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return AISessionDiscoveryFile{}, false
	}
	return rec, true
}

func buildOfflineBootstrapPayload(paths RuntimePaths) map[string]any {
	exePath, _ := os.Executable()
	if exePath == "" {
		exePath = "remote-assist"
	}
	sessFile := ""
	if paths.WorkDir != "" {
		sessFile = filepath.Join(paths.WorkDir, aiSessionFileName)
	}
	return map[string]any{
		"active":               false,
		"version":              AppVersion,
		"workdir":              paths.WorkDir,
		"session_file":         sessFile,
		"configured_relay_url": paths.RelayURL,
		"status_message":       "当前本机尚未建立活跃的 A->B 远程协助会话（或上一场协助会话已退出）。",
		"connect_guide": map[string]any{
			"step_1_endpoint_b": "在被控端（B）运行 assist-windows.bat（或 ./assist-linux.sh）选择『2 我是被操控者（B）』，获取屏幕显示的 16 位临时配对码（同局域网/VPN 亦可用 26/45 位直连码秒连）。",
			"step_2_operator_a": "在本机（操控端 A）新开一个交互终端窗口，运行 assist-windows.bat（或 ./assist-linux.sh）选择『1 我是操控者（A）』并输入 B 端配对码。",
			"step_3_b_consent":  "等待 B 端人工确认权限与三档备份策略（1=全量开放·深度备份[允许命令+AI事务写前强保护Fail-Closed]；2=全量开放·微量备份[允许命令+仅留存<=2MiB关键小文件Fail-Open]；3=指定目录·全量备份[锁定单目录·禁命令·100%事务回滚]）。",
			"step_4_ai_ready":   "B 端放行瞬间，A 端自动在 workdir 生成 ai-session.json 并开启本地 127.0.0.1 网关；随后本机 AI 无需复制端口或 Token，直接再次运行 `--ai` 或通过 `--mcp-stdio` 即可无缝操控远端 B。",
		},
		"mcp_permanent_setup": map[string]any{
			"recommended_mode": "使用 `--mcp-stdio` 桥接模式只需配置一次静态二进制路径，跨会话重连端口/令牌变化时无需修改配置或重启 IDE。",
			"binary_path":      exePath,
			"args":             []string{"--workdir", paths.WorkDir, "--mcp-stdio"},
			"claude_code_cli":  fmt.Sprintf(`claude mcp add --scope user remote-assist -- "%s" --workdir "%s" --mcp-stdio`, exePath, paths.WorkDir),
			"cursor_windsurf": map[string]any{
				"mcpServers": map[string]any{
					"remote-assist": map[string]any{
						"command": exePath,
						"args":    []string{"--workdir", paths.WorkDir, "--mcp-stdio"},
					},
				},
			},
			"helper_script": "Windows 下也可直接运行 `AI接入\\attach-ai.ps1` 一键写入永久 stdio 配置或当场 HTTP 配置。",
		},
		"cli_shortcuts": []string{
			"remote-assist --ai                                  # 查看活跃会话全景自引导（环境、备份模式、路径规则、根目录文件与中继指南）",
			"remote-assist --ai ls [path]                        # 列出远端目录",
			"remote-assist --ai read <path> [start_line] [end]   # 按行读取远端文本并返回文件 sha256（二进制自动返回 b64）",
			"remote-assist --ai grep <query> [path]              # 在远端授权目录内搜索关键字",
			"remote-assist --ai tx [status|<path1> <path2>...]   # AI 写前/执行命令前预锁事务备份基线或查看当前会话备份统计",
			"remote-assist --ai edit <path> <target> <replace>   # 唯一匹配安全编辑远端文本文件",
			"remote-assist --ai write <path> <text|->            # 创建或覆盖远端文件（传 '-' 从标准输入读取内容）",
			"remote-assist --ai exec [--backup <path>] <cmd>     # 在远端执行命令（支持附带 --backup 预锁待改路径）",
			"remote-assist --ai call <tool_name> '<json_args>'   # 通用调用全部 18 项工具（如 backup_tx/upload_file/download_file/upload_dir/download_dir）",
		},
		"relay_guide": buildRelayGuide("disconnected", paths.RelayURL),
	}
}

var toolToRestRoute = map[string]string{
	"bootstrap":     "/v1/bootstrap",
	"sysinfo":       "/v1/sysinfo",
	"backup_tx":     "/v1/backup/tx",
	"list_files":    "/v1/files/list",
	"read_file":     "/v1/files/read",
	"read_lines":    "/v1/files/read_lines",
	"search_files":  "/v1/files/search",
	"write_file":    "/v1/files/write",
	"edit_file":     "/v1/files/edit",
	"mkdir":         "/v1/files/mkdir",
	"move_path":     "/v1/files/move",
	"delete_path":   "/v1/files/delete",
	"exec_command":  "/v1/exec",
	"upload_file":   "/v1/transfer/upload",
	"download_file": "/v1/transfer/download",
	"upload_dir":    "/v1/archive/upload_dir",
	"download_dir":  "/v1/archive/download_dir",
	"pull_project":  "/v1/projects/pull",
}

func printPrettyCLIJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func callActiveSessionHTTP(ctx context.Context, sess AISessionDiscoveryFile, method, route string, bodyObj any) (int, []byte, error) {
	var bodyReader io.Reader
	if method == http.MethodPost {
		switch v := bodyObj.(type) {
		case nil:
			bodyReader = strings.NewReader("{}")
		case []byte:
			clean := trimJSONBytes(v)
			if len(clean) == 0 {
				bodyReader = strings.NewReader("{}")
			} else {
				bodyReader = bytes.NewReader(clean)
			}
		case string:
			clean := trimJSONBytes([]byte(v))
			if len(clean) == 0 {
				bodyReader = strings.NewReader("{}")
			} else {
				bodyReader = bytes.NewReader(clean)
			}
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				return 0, nil, err
			}
			bodyReader = bytes.NewReader(raw)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://"+sess.Addr+route, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Host = sess.Addr
	req.Header.Set("Authorization", "Bearer "+sess.Token)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}

	client := newLocalLoopbackHTTPClient(10 * time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp.StatusCode, raw, err
}

func writeRawOrPrettyJSON(w io.Writer, raw []byte) {
	var parsed any
	if json.Unmarshal(raw, &parsed) == nil {
		printPrettyCLIJSON(w, parsed)
		return
	}
	_, _ = w.Write(bytes.TrimSpace(raw))
	_, _ = io.WriteString(w, "\n")
}

// RunAICLI 执行 `--ai` 免令牌傻瓜直通车：自动发现本地活跃会话，离线时输出结构化配对与中继指南。
func RunAICLI(ctx context.Context, paths RuntimePaths, args []string) int {
	sub := "bootstrap"
	var rest []string
	if len(args) > 0 && strings.TrimSpace(args[0]) != "" {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	sess, active := loadAndProbeActiveSession(ctx, paths.WorkDir)
	if sub == "bootstrap" || sub == "status" {
		if !active {
			printPrettyCLIJSON(os.Stdout, buildOfflineBootstrapPayload(paths))
			return 0
		}
		status, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodGet, "/v1/bootstrap", nil)
		if err != nil {
			offline := buildOfflineBootstrapPayload(paths)
			offline["probe_error"] = err.Error()
			printPrettyCLIJSON(os.Stdout, offline)
			return 0
		}
		writeRawOrPrettyJSON(os.Stdout, raw)
		if status >= 400 {
			return 1
		}
		return 0
	}

	if sub == "help" {
		if !active {
			printPrettyCLIJSON(os.Stdout, buildOfflineBootstrapPayload(paths))
			return 0
		}
		status, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodGet, "/v1/help", nil)
		if err != nil {
			printPrettyCLIJSON(os.Stdout, map[string]any{"ok": false, "error": err.Error()})
			return 1
		}
		writeRawOrPrettyJSON(os.Stdout, raw)
		if status >= 400 {
			return 1
		}
		return 0
	}

	if !active {
		offline := buildOfflineBootstrapPayload(paths)
		offline["ok"] = false
		offline["error"] = fmt.Sprintf("当前尚未建立活跃的远端协助会话，无法执行子命令 %q。请先按 connect_guide 启动操控端 A 连接远端 B（如需跨网高速中继请参考 relay_guide）。", sub)
		printPrettyCLIJSON(os.Stdout, offline)
		return 1
	}

	cliFail := func(msg string) int {
		printPrettyCLIJSON(os.Stdout, map[string]any{"ok": false, "error": msg})
		return 1
	}

	execRoute := func(route string, payload any) int {
		status, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodPost, route, payload)
		if err != nil {
			return cliFail(err.Error())
		}
		writeRawOrPrettyJSON(os.Stdout, raw)
		if status >= 400 {
			return 1
		}
		return 0
	}

	switch sub {
	case "sysinfo", "info":
		return execRoute("/v1/sysinfo", map[string]any{})

	case "ls", "list", "dir":
		p := "."
		offset := 0
		limit := 100
		if len(rest) >= 1 && strings.TrimSpace(rest[0]) != "" {
			p = rest[0]
		}
		if len(rest) >= 2 {
			if v, err := strconv.Atoi(rest[1]); err == nil {
				offset = v
			}
		}
		if len(rest) >= 3 {
			if v, err := strconv.Atoi(rest[2]); err == nil {
				limit = v
			}
		}
		return execRoute("/v1/files/list", map[string]any{"path": p, "offset": offset, "limit": limit})

	case "read", "cat":
		if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
			return cliFail("用法: remote-assist --ai read <path> [start_line] [end_line]")
		}
		p := rest[0]
		if len(rest) >= 2 {
			startLine, err1 := strconv.Atoi(rest[1])
			if err1 != nil {
				return cliFail("start_line 必须为整数")
			}
			endLine := 0
			if len(rest) >= 3 {
				v, err2 := strconv.Atoi(rest[2])
				if err2 != nil {
					return cliFail("end_line 必须为整数")
				}
				endLine = v
			}
			return execRoute("/v1/files/read_lines", map[string]any{
				"path":       p,
				"start_line": startLine,
				"end_line":   endLine,
			})
		}
		status, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodPost, "/v1/files/read_lines", map[string]any{
			"path":       p,
			"start_line": 1,
			"end_line":   200,
		})
		if err == nil && status == http.StatusBadRequest && bytes.Contains(raw, []byte("二进制")) {
			return execRoute("/v1/files/read", map[string]any{"path": p})
		}
		if err != nil {
			return cliFail(err.Error())
		}
		writeRawOrPrettyJSON(os.Stdout, raw)
		if status >= 400 {
			return 1
		}
		return 0

	case "grep", "search":
		if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
			return cliFail("用法: remote-assist --ai grep <query> [path]")
		}
		p := "."
		if len(rest) >= 2 && strings.TrimSpace(rest[1]) != "" {
			p = rest[1]
		}
		return execRoute("/v1/files/search", map[string]any{"query": rest[0], "path": p})

	case "edit":
		replaceAll := false
		filtered := make([]string, 0, len(rest))
		for _, a := range rest {
			if a == "--all" || a == "-a" {
				replaceAll = true
			} else {
				filtered = append(filtered, a)
			}
		}
		if len(filtered) < 3 {
			return cliFail("用法: remote-assist --ai edit <path> <target> <replacement> [--all]")
		}
		st, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodPost, "/v1/files/read_lines", map[string]any{
			"path": filtered[0], "hash_only": true, "start_line": 1, "end_line": 1,
		})
		if err != nil {
			return cliFail("无法取得编辑基线 SHA-256，未修改远端：" + err.Error())
		}
		if st != http.StatusOK {
			writeRawOrPrettyJSON(os.Stdout, raw)
			return 1
		}
		var rl ReadLinesReply
		if json.Unmarshal(raw, &rl) != nil || !validTransferSHA(rl.SHA256) {
			return cliFail("无法取得编辑基线 SHA-256，未修改远端（请确认两端版本及文件大小）")
		}
		return execRoute("/v1/files/edit", map[string]any{
			"path": filtered[0], "target": filtered[1], "replacement": filtered[2],
			"replace_all": replaceAll, "expect_unique": !replaceAll, "expected_sha256": rl.SHA256,
		})

	case "write":
		if len(rest) < 2 {
			return cliFail("用法: remote-assist --ai write <path> <text|-> （传 '-' 时从标准输入读取全文）")
		}
		textVal := rest[1]
		if len(rest) > 2 {
			textVal = strings.Join(rest[1:], " ")
		}
		if textVal == "-" {
			stdinBytes, rErr := io.ReadAll(io.LimitReader(os.Stdin, MaxSingleWrite+1))
			if rErr != nil {
				return cliFail("读取标准输入失败: " + rErr.Error())
			}
			if len(stdinBytes) > MaxSingleWrite {
				return cliFail("单次 write 内容超过 4 MiB 上限，请使用 `--ai call upload_file`")
			}
			textVal = string(stdinBytes)
		}
		return execRoute("/v1/files/write", map[string]any{"path": rest[0], "text": textVal})

	case "mkdir":
		if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
			return cliFail("用法: remote-assist --ai mkdir <path>")
		}
		return execRoute("/v1/files/mkdir", map[string]any{"path": rest[0]})

	case "mv", "move":
		if len(rest) < 2 {
			return cliFail("用法: remote-assist --ai mv <src> <dst>")
		}
		return execRoute("/v1/files/move", map[string]any{"src": rest[0], "dst": rest[1]})

	case "rm", "delete":
		recursive := false
		var targetPath string
		for _, a := range rest {
			if a == "-r" || a == "--recursive" {
				recursive = true
			} else if targetPath == "" {
				targetPath = a
			}
		}
		if strings.TrimSpace(targetPath) == "" {
			return cliFail("用法: remote-assist --ai rm <path> [-r]")
		}
		return execRoute("/v1/files/delete", map[string]any{"path": targetPath, "recursive": recursive})

	case "tx", "backup", "backup_tx":
		if len(rest) == 0 || (len(rest) == 1 && strings.EqualFold(strings.TrimSpace(rest[0]), "status")) {
			return execRoute("/v1/backup/tx", map[string]any{"action": "status"})
		}
		argsList := rest
		if strings.EqualFold(strings.TrimSpace(argsList[0]), "prepare") {
			argsList = argsList[1:]
		}
		var txPaths []string
		var note string
		for i := 0; i < len(argsList); i++ {
			a := strings.TrimSpace(argsList[i])
			if a == "" {
				continue
			}
			if (a == "--note" || a == "-n") && i+1 < len(argsList) {
				note = argsList[i+1]
				i++
				continue
			}
			if strings.HasPrefix(a, "--note=") {
				note = strings.TrimPrefix(a, "--note=")
				continue
			}
			txPaths = append(txPaths, a)
		}
		if len(txPaths) == 0 {
			return cliFail("用法: remote-assist --ai tx [status | [prepare] <path1> [path2...] [--note \"备注\"]]")
		}
		return execRoute("/v1/backup/tx", map[string]any{
			"action": "prepare",
			"paths":  txPaths,
			"note":   note,
		})

	case "exec":
		var backupPaths []string
		var cmdParts []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if len(cmdParts) == 0 && (a == "--backup" || a == "-b") && i+1 < len(rest) {
				if bp := strings.TrimSpace(rest[i+1]); bp != "" {
					backupPaths = append(backupPaths, bp)
				}
				i++
				continue
			}
			if len(cmdParts) == 0 && strings.HasPrefix(a, "--backup=") {
				if bp := strings.TrimSpace(strings.TrimPrefix(a, "--backup=")); bp != "" {
					backupPaths = append(backupPaths, bp)
				}
				continue
			}
			cmdParts = append(cmdParts, a)
		}
		cmdText := strings.TrimSpace(strings.Join(cmdParts, " "))
		if cmdText == "" {
			return cliFail("用法: remote-assist --ai exec [--backup <path>] <command>")
		}
		reqPayload := map[string]any{"command": cmdText}
		if len(backupPaths) > 0 {
			reqPayload["backup_paths"] = backupPaths
		}
		return execRoute("/v1/exec", reqPayload)

	case "call":
		if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
			return cliFail("用法: remote-assist --ai call <tool_name> [json_args|-]")
		}
		toolName := strings.TrimSpace(rest[0])
		route, ok := toolToRestRoute[toolName]
		if !ok {
			return cliFail(fmt.Sprintf("未知工具名称 %q（可选: bootstrap, sysinfo, backup_tx, list_files, read_file, read_lines, search_files, write_file, edit_file, mkdir, move_path, delete_path, exec_command, upload_file, download_file, upload_dir, download_dir, pull_project）", toolName))
		}
		if route == "/v1/bootstrap" {
			status, raw, err := callActiveSessionHTTP(ctx, sess, http.MethodGet, route, nil)
			if err != nil {
				return cliFail(err.Error())
			}
			writeRawOrPrettyJSON(os.Stdout, raw)
			if status >= 400 {
				return 1
			}
			return 0
		}
		rawJSON := "{}"
		if len(rest) >= 2 {
			rawJSON = strings.TrimSpace(strings.Join(rest[1:], " "))
			if rawJSON == "-" {
				b, rErr := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
				if rErr != nil {
					return cliFail("读取标准输入 JSON 失败: " + rErr.Error())
				}
				rawJSON = string(b)
			}
		}
		return execRoute(route, rawJSON)

	default:
		return cliFail(fmt.Sprintf("未知 --ai 子命令 %q（支持: bootstrap/status, help, sysinfo, tx, ls, read, grep, edit, write, mkdir, mv, rm, exec, call）", sub))
	}
}
