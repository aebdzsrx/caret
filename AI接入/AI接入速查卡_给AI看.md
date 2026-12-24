# 终端远程协助 v1.0.0 · AI 操控、事务备份与中继部署速查卡（直接喂给 AI Agent 阅读）

> **给人类用户**：无需手抄端口或 Token！把本文件直接丢给本地 AI Agent（或在 Windows 下运行一次 `.\AI接入\attach-ai.ps1` 注册永久 MCP），AI 即可通过 `--ai` 或 `--mcp-stdio` 自动发现当前会话，按三档备份策略协同保护远端数据，并在后续接入自建中继服务器时直接定位源码单点入口。
> 若被控端（B）需**无 A 端独行应急排障**，直接在主菜单选择 **`5  本机 AI 应急助手`**（支持本地 Ollama / vLLM 与外部 OpenAI 兼容 API，即用即关、思考过程静默屏蔽、变更逐条显屏入审计日志并可按会话回滚）。

---

## 1. AI 零配置接管优先级（免手抄端口与 Token）

你正在操控本机（A 端）运行的 **「终端远程协助 v1.0.0」**。每当 A↔B 接通且 B 端人工批准授权后，A 端自动在 `127.0.0.1:<随机端口>` 启动网关并以 `0600` 权限写入 `./assist-local/ai-session.json`（退出即删）。请按以下最优路径接入：

1. **【路径 A · 本地 Shell Agent 首选】`--ai` 免令牌 CLI 直通车**（自动读取探活 `ai-session.json`，脚本静默无 `pause`，纯 JSON 输出）：
   - Windows：`.\assist-windows.bat --ai` ｜ Linux：`./assist-linux.sh --ai`（或直接调用二进制 `remote-assist --workdir ./assist-local --ai`）
   - **在线时 (`active: true`)**：一次返回 `sysinfo`、`sandbox_mode`、`backup_mode`、`backup_guide`、`path_rule`、根目录前 50 项 `root_files` 与中继指南 `relay_guide`；随后直接执行 `--ai ls`、`--ai read`、`--ai grep`、`--ai tx`、`--ai edit`、`--ai write`、`--ai exec`、`--ai call <tool> '<json>'`。
   - **未连接离线时 (`active: false`)**：返回完整配对步骤 `connect_guide`、永久 MCP 配置 `mcp_permanent_setup` 与中继部署及源码入口指南 `relay_guide`（退出码 `0`）。
2. **【路径 B · IDE 原生 MCP 首选】`--mcp-stdio` 永久免改配置桥接**：
   - Windows 一键注册：`powershell -NoProfile -ExecutionPolicy Bypass -File .\AI接入\attach-ai.ps1`（自动写入 Cursor / Claude Code / Antigravity / Windsurf / VS Code；清理传 `-Remove`）。
   - 手动配置：`command` = `remote-assist(.exe)` 路径，`args` = `["--workdir", "<assist-local绝对路径>", "--mcp-stdio"]`。跨会话换端口/换令牌自动热桥接，免重启 IDE；连接后首调 MCP **`bootstrap`** 工具。
3. **【路径 C · 单场会话 HTTP MCP / REST 直连】**（读取 `assist-local/ai-session.json` 或由人类在 A 端输入 `ai` 提供）：
   - **HTTP MCP（Streamable HTTP POST JSON-RPC 2.0）**：`http://127.0.0.1:<PORT>/mcp/<TOKEN>`（`GET /mcp` 返 `405`）。
   - **HTTP REST**：基地址 `http://127.0.0.1:<PORT>`，所有请求带头 `Authorization: Bearer <TOKEN>`；**`Host` 必须严格为 `127.0.0.1:<PORT>`（禁写 `localhost`，禁带 `Origin` 头，外部 `curl` 须确保 `NO_PROXY=127.0.0.1,localhost`）**。首调 `GET /v1/bootstrap`（`GET /` 与 `GET /v1` 同效）。

---

## 2. 冷启动标准起手、双模态路径铁律与三档备份事务协同（必读核心）

1. **首步必调 `bootstrap`**（`--ai` / MCP `bootstrap` / `GET /v1/bootstrap`）：从返回体读取 `peer_os`、`sandbox_mode`、`backup_mode`、`exec_allowed`、`path_rule` 与 `root_files`。
2. **严格遵守双模态路径坐标系**：
   - **当 `sandbox_mode == "single_folder"`（即选项 3 `backup_mode == "folder_full"`，`exec_allowed == false`）**：
     - 所有远端 `path` / `remote_path` / `remote_dir` **必须传相对于虚拟根 `.` 的相对路径**（如 `"."`、`"app.log"`、`"src/main.go"`），**严禁拼接 `sysinfo.default_dir` 宿主机绝对路径前缀**（误拼会被 `400` 拦截）！
     - **严禁调用 `exec_command`**（MCP `tools/list` 已自动隐藏该工具）；检索文本统一用 `search_files`（`--ai grep`）。
   - **当 `sandbox_mode == "full_access"`（即选项 1 `deep_tx` 或选项 2 `micro`，`exec_allowed == true`）**：
     - Linux 路径以 `"/"` 开头（如 `"/etc/nginx/nginx.conf"`）；
     - Windows 列磁盘驱动器传 `"/"` 或 `"."`（返回 `kind: "drive"`），读写具体文件/目录**必须带盘符前缀**（如 `"C:/Users/Public/a.txt"`）。
3. **三档备份策略与 AI `backup_tx` 事务协同协议**：
   - **`backup_mode == "deep_tx"`（选项 1：全量开放 · 深度备份，Fail-Closed 写前强保护）**：
     - **文件接口自动首触留底**：通过 `write_file`/`edit_file`/`move_path`/`delete_path`/`upload_file`/`upload_dir` 首次改动某路径前，B 端自动以 `SHA-256` 内容寻址保存会话前初版原件；**同一文件在同一会话内连续修改 100 次也仅存 1 份初版，零重复拷贝**。
     - **Shell 命令前必走事务预声明**：由于 `exec_command` 运行的是原生 PowerShell / bash（如 `sed -i`、Python 脚本、构建清理），**凡是即将执行会修改、覆盖、生成或删除文件的远程命令前，AI 必须先调用 `backup_tx`（`action: "prepare", paths: [...]`）或在 `exec_command` 中直接传入 `backup_paths: [...]` 锁定初版基线**！
     - **空间不足拒绝写入（Fail-Closed）**：当 B 端 `assist-local` 所在磁盘剩余空间 `< 原件体积 + 128 MiB` 时，系统会在触碰原文件前直接报错拒绝修改，绝不跳过备份裸覆写原文件。
   - **`backup_mode == "micro"`（选项 2：全量开放 · 微量备份，Fail-Open 轻量无阻塞）**：
     - 仅在首次改动时自动留存 `<= 2 MiB` 的普通小文件（配置/脚本/源码，单会话总上限 `64 MiB`）；对 `> 2 MiB` 大文件或配额已满时自动跳过备份且**绝不阻塞写入**。执行修改关键小配置文件的 `exec_command` 前同样推荐调用 `backup_tx` 或传 `backup_paths`。
   - **`backup_mode == "folder_full"`（选项 3：指定目录 · 全量备份）**：
     - 目录内所有文件增删改与归档解包均在写入前自动完成 100% 事务级快照，无需额外预声明即可在主菜单 `4` 一键无损还原。

---

## 3. 全量 18 项工具 ↔ HTTP REST ↔ `--ai` 子命令精确契约表

*(注：全部工具均开启 `DisallowUnknownFields` 严格字段校验，未知字段立即返 `400`；文件/目录不存在返 `404`；越界或禁命令返 `403`；单次 HTTP JSON 请求体上限 `8 MiB`。)*

| MCP 工具名 | HTTP REST 路由 | `--ai` CLI 快捷写法 | 请求 JSON 字段（`*` 为必填） | 核心响应 JSON 字段 | 阈值与关键契约 |
| --- | --- | --- | --- | --- | --- |
| `bootstrap` | `GET /v1/bootstrap` *(或 `GET /`, `POST`)* | `--ai` | `{}` | `{active, transport, peer_os, sandbox_mode, backup_mode, backup_guide, exec_allowed, path_rule, sysinfo, root_files, relay_guide}` | **首调必选**：一次拿齐环境、备份模式、路径规则、根目录文件与中继指南 |
| *(仅 REST)* | `GET /v1/help` | `--ai help` | *(无 Body)* | `{base_url, bootstrap_url, mcp_url_with_token, transport, backup_mode, path_rule, relay_guide, endpoints}` | 查看全部接口清单与参数示例 |
| `sysinfo` | `POST /v1/sysinfo` | `--ai sysinfo` | `{}` | `{os, arch, distro, hostname, cpus, scope, sandbox_mode, backup_mode, backup_protected_files, backup_bytes, exec_allowed, default_dir, drives, disk_free_bytes, cpu_usage_pct}` | 实时刷新硬件体征、磁盘余量与当前会话已保护文件统计 |
| `backup_tx` | `POST /v1/backup/tx` | `--ai tx [status\|<paths...> --note "..."]` | `{action?: "prepare"\|"status", paths?: ["..."], note?: "..."}` | `{ok, action, backup_mode, session_id, tx_id, newly_protected_files, already_protected_files, skipped_files, total_protected_files, backup_bytes, message}` | **AI 事务留底核心**：改文件命令或批量改造前传 `paths` 预锁初版基线（目录预扫自动跳过 `.git`/`node_modules`） |
| `list_files` | `POST /v1/files/list` | `--ai ls [path] [off] [lim]` | `{path?: ".", offset?: 0, limit?: 100}` | `{path, scope, total, offset, has_more, items:[{name, path, kind, size, mod_time}]}` | `limit` `1~500`；自动隐藏 B 端 `assist-local`；优先复用 `items[].path` |
| `read_lines` | `POST /v1/files/read_lines` | `--ai read <path> [s] [e]` | `{path*, start_line?: 1, end_line?: 200}` | `{path, start_line, end_line, total_lines, total_lines_known, has_more, content, sha256}` | **读文本首选**（1-based 闭区间，跨度 `<=2000` 行）；`<=32 MiB` 返回 `sha256` |
| `read_file` | `POST /v1/files/read` | `--ai read <bin_path>` | `{path*, offset?: 0, length?: 262144}` | `{path, offset, next_offset, size, done, is_binary, text \| b64}` | 适合大日志按字节偏移读或二进制读取；单次 `<=2 MiB`，续读用 `next_offset` |
| `search_files` | `POST /v1/files/search` | `--ai grep <query> [path]` | `{query*, path?: ".", is_regex?: false, case_sensitive?: false, max_results?: 100}` | `{matches:[{path, line, text}], truncated, scanned_files}` | 上限 `500` 条；跳过 `>8 MiB` 文件、子级 `.git` 与 `assist-local` |
| `edit_file` | `POST /v1/files/edit` | `--ai edit <p> <旧> <新> [--all]` | `{path*, target*, replacement*, replace_all?: false, expect_unique?: true, expected_sha256?}` | `{replaced, total_matches, sha256}` | **改已有文件首选**（支持 `<=64 MiB` 文件，`target <=1 MiB`）；`--ai edit` 自动带 `sha256` 乐观锁 |
| `write_file` | `POST /v1/files/write` | `--ai write <p> <文本\|->` | `{path*, text?: "...", b64?: "...", offset?: 0, truncate?: true}` | `{ok, size}` | 单次 `<=4 MiB`；**文本键名必须为 `"text"`（空文件传 `"text":""`，禁写 `"content"`）**；CLI 传 `-` 读 `stdin` |
| `mkdir` | `POST /v1/files/mkdir` | `--ai mkdir <path>` | `{path*}` | `{ok}` | 递归创建远端目录 |
| `move_path` | `POST /v1/files/move` | `--ai mv <src> <dst>` | `{src*, dst*}` | `{ok}` | 远端重命名或同盘移动 |
| `delete_path` | `POST /v1/files/delete` | `--ai rm <path> [-r]` | `{path*, recursive?: false}` | `{ok}` | 删非空目录须传 `"recursive": true`（CLI 加 `-r`） |
| `exec_command` | `POST /v1/exec` | `--ai exec [--backup <p>] "<命令>"` | `{command*, work_dir?: "", timeout_sec?: 60, raw_output?: false, backup_paths?: ["..."]}` | `{command, work_dir, exit_code, stdout, stderr, timed_out, truncated, duration_ms}` | **仅 `exec_allowed: true` 可用**；会改文件的命令务必传 `backup_paths` 或先调 `backup_tx` |
| `upload_file` | `POST /v1/transfer/upload` | `--ai call upload_file '<json>'` | `{local_path*, remote_path?: ""}` | `{saved_path, backup_path, verified_sha256, size}` | A 本机 → B 远端分块校验断点续传（`>4 MiB` 必用；`deep_tx`/`micro` 自动收纳至回滚仓，零 `.assist.bak` 散落） |
| `download_file` | `POST /v1/transfer/download` | `--ai call download_file '<json>'` | `{remote_path*, local_path?: ""}` | `{saved_path, ok}` | B 远端 → A 本机二进制流校验下载 |
| `upload_dir` | `POST /v1/archive/upload_dir` | `--ai call upload_dir '<json>'` | `{local_dir*, remote_dir?: ""}` | `{local_dir, remote_dir, file_count, archive_bytes}` | A 本机目录 → B 远端 `tar.gz` 传输（按实际解压条目精准留底，不扫无关兄弟文件） |
| `download_dir` | `POST /v1/archive/download_dir` | `--ai call download_dir '<json>'` | `{remote_dir*, local_dir?: ""}` | `{local_dir, remote_dir, file_count, archive_bytes}` | B 远端目录 → A 本机 `tar.gz` 防逃逸解包下载 |
| `pull_project` | `POST /v1/projects/pull` | `--ai call pull_project '<json>'` | `{remote_dir*}` | `{workspace_id, remote_dir, local_dir, file_count, archive_bytes}` | 拉取到 A 端 `assist-local/projects` 记录基线（自动跳过 `.git`/`node_modules`/`.venv`/`__pycache__`/`target`/`dist`）；**无 API 回传接口** |

---

## 4. 四大操控安全红线

1. **事务备份与乐观锁双保险**：全盘模式下跑改文件 Shell 命令前必调 `backup_tx`（或传 `exec_command.backup_paths`）；改已有文本文件优先用 `read_lines` 拿 `sha256` 后调 `edit_file`（传 `expected_sha256` 与 `expect_unique: true`）。
2. **断流 `502`/`504` 严禁盲目重放**：变更工具发包后若遇网络闪断会返回“为防重复执行已禁止自动重放”，此时**必须先调 `read_lines` / `list_files` 查明远端是否已生效**。
3. **`exec_command` 进程树即刻回收**：命令返回前会强杀整个 Windows Job Object / Unix 进程组，**不可用于启动常驻后台守护进程**；需原始未折叠输出请传 `"raw_output": true`。
4. **`pull_project` 手动回传与本地路径隔离**：无 `push_project` 工具（纯 AI 自动改远端直接用 `edit_file`/`write_file`）。调 `download_file`/`download_dir` 时 `local_path`/`local_dir` 必须限定在 A 端安全子目录内。

---

## 5. 后续中继服务器（`relay-server`）3 分钟极速部署 SOP 与源码接口地图（供 AI 快速接手改造）

当后续新增了公网中继服务器，无论是**免改源码直接接入**还是**将默认中继固化进二进制打包分发**，AI 可直接按下表零搜索完成（此信息亦实时暴露于 `bootstrap.relay_guide.code_entrypoints`）：

### 1. 源码接口精确坐标地图（`源码/`）
| 模块职责 | 源码文件位置 | 核心符号与改造说明 |
| --- | --- | --- |
| **【唯一单点固化入口】默认中继与令牌** | `源码/relay_config.go` | **`BuiltinDefaultRelayURL`** 与 **`BuiltinDefaultRelayToken`**：后续买好服务器想做“免配环境变量双击直连专属中继”定制版时，**只需填这两个常量并按发版 4 步重编译重签即可，其余源码一行不用改**！ |
| **CLI 与环境变量优先级解析** | `源码/main.go` & `源码/relay_config.go` | `ResolveEffectiveRelayURL`（`--relay` > `ASSIST_RELAY_URL` > `BuiltinDefaultRelayURL`）注入 `RuntimePaths.RelayURL` |
| **客户端中继握手与鉴权头注入** | `源码/relay_client.go` | `dialRendezvousRelay()`：拼接 `/relay/<RendezvousID>/{a\|b}`，由 `ResolveEffectiveRelayToken()`（`ASSIST_RELAY_TOKEN` > `BuiltinDefaultRelayToken`）注入 `X-Relay-Token` 头，读取 `RA05READY` 9 字节就绪帧 |
| **四级链路并行竞速与信标下发** | `源码/connector.go` | `HostEndpoint.acceptRelayLoop()`（B 端常驻挂起）与 `ConnectByKey()` 内 `startRelay`（A 端并行竞速 + `PeerBeacon.RelayURL` 自动引导） |
| **企业代理 CONNECT 穿透与 TLS 校验** | `源码/internal/ws/ws.go` | `DialWithHeaders()`：支持 `HTTPS_PROXY`/`HTTP_PROXY` `CONNECT` 隧道与系统根证书强校验 TLS WebSocket 升级 |
| **零依赖中继服务端守护进程** | `源码/cmd/relay-server/main.go` | 强制 `--token`（除非 `--allow-open`）、`--trusted-proxy` 解析反代 XFF、单 IP 挂起/活跃上限、单房间 `--max-room-mbps` / `--max-room-gb` 流量熔断与脱敏日志 |

### 2. 服务端 3 分钟极速上线与客户端接入硬契约
1. **公网机启动服务端**（二进制位于 `bin/relay-server/linux-amd64/relay-server` 或 `linux-arm64`；默认必须配置 `--token` 或 `ASSIST_RELAY_TOKEN` 才允许启动，按量付费云主机强烈建议开启限流与熔断）：
   - **有域名 · 原生 TLS 443（推荐）**：`./relay-server --listen :443 --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem --token "<SECRET>" --max-active-per-ip 16 --max-room-mbps 50 --max-room-gb 20` → 客户端 URL 为 `https://<域名>`。
   - **前置 Caddy/Nginx TLS 反代**：服务端监听 `127.0.0.1:8080` 并加 `--trusted-proxy 127.0.0.1/32,::1/128` 准确提取真实客户端 IP。
   - **无域名 · 纯公网 IP 秒开**：`./relay-server --listen :8080 --token "<SECRET>" --max-room-mbps 50 --max-room-gb 20` → 客户端 URL 为 `http://<公网IP>:8080`（**严禁用未导入系统根证书的自签名证书开 `https://<IP>`**）。
   - **验收**：`curl -fsSL http(s)://<地址>/healthz` 返回 `ok`（HTTP 200）。
2. **客户端免重编直接接入**：
   - URL 严禁带 `?query` 或 `#fragment`；客户端**无 `--relay-token` Flag**，鉴权令牌通过环境变量 `ASSIST_RELAY_TOKEN`（或固化 `BuiltinDefaultRelayToken`）传入。
   - Windows PowerShell：`$env:ASSIST_RELAY_URL="https://relay.example.com"; $env:ASSIST_RELAY_TOKEN="<SECRET>"; .\assist-windows.bat`
   - Linux：`ASSIST_RELAY_URL="https://relay.example.com" ASSIST_RELAY_TOKEN="<SECRET>" ./assist-linux.sh`


### v1.0.0 错误处理与扩展约定

- `backup_tx` 准备返回 `complete`、`filtered_dirs`（有过滤时）和 `warnings`。`complete` 仅代表纳入扫描的路径已处理；需要改过滤目录时显式声明它，Shell 会新建的路径也要提前显式声明。`deep_tx` 的 `exec_command.backup_paths` 遇到不完整会在执行前拒绝；成功执行的结果通过 `backup` 返回准备信息。
- `deep_tx` 只有查得到备份盘余量时才执行 128 MiB 预检。查不到不会一刀切禁止使用；实际原件备份失败仍然拒绝修改。
- `read_lines` 的 `total_lines` 仅在 `total_lines_known=true` 时准确。`--ai edit` 无法取得全文件 SHA-256 时不会修改远端。
- A/B 连线期支持在线回滚协议（`session.rollback_preview` / `session.rollback`）：A 端仅可回滚当前会话且禁止 `FORCE`；回滚后 B 端原地自动启用新 `session-*` 恢复点。
