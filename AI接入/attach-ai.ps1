#requires -Version 5.1
<#
  attach-ai.ps1 —— 终端远程协助 v0.7.0 · 本机 AI / MCP 一键接入器（UTF-8 with BOM）

  支持双模式：
    1) [推荐 · 默认] 永久免维护 stdio 桥接模式（无需粘贴端口与令牌！）：
       将 `remote-assist.exe --workdir <assist-local> --mcp-stdio` 一次性注册到 AI 客户端。
       此后每场远程协助会话重连、换端口或换令牌均自动热发现，无需重跑脚本或重启 IDE。
    2) 单场会话 Streamable HTTP 直连模式（传入 -McpUrl 或 -Mode http）：
       校验当场协助会话的 `http://127.0.0.1:<port>/mcp/<token>` 并写入客户端配置。

  用法示例：
    .\attach-ai.ps1                                         # 默认一键注册永久 --mcp-stdio 桥接（自动识别已装客户端）
    .\attach-ai.ps1 -Client cursor                          # 仅注册到 Cursor（亦支持 claude / antigravity / windsurf / vscode）
    .\attach-ai.ps1 -Client vscode -WorkspaceDir D:\MyProj  # 写入指定业务工程 .vscode\mcp.json（不传则写 VS Code 全局 User 配置）
    .\attach-ai.ps1 -McpUrl "http://127.0.0.1:51234/mcp/.." # 按单场会话 HTTP MCP URL 接入
    .\attach-ai.ps1 -Mode http                              # 自动读取在线 ai-session.json 或提示粘贴 HTTP MCP URL
    .\attach-ai.ps1 -DryRun                                 # 仅握手自检与预览，不改写任何配置文件
    .\attach-ai.ps1 -Remove                                 # 一键移除本工具在各客户端写入的 remote-assist 配置
#>
[CmdletBinding()]
param(
    [string]$McpUrl = "",
    [ValidateSet("auto", "stdio", "http")]
    [string]$Mode = "auto",
    [ValidateSet("auto", "cursor", "claude", "antigravity", "windsurf", "vscode", "none")]
    [string]$Client = "auto",
    [string]$ConfigRoot = $env:USERPROFILE,
    [string]$WorkspaceDir = "",
    [switch]$DryRun,
    [switch]$Remove
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ServerName = "remote-assist"

function Write-Head([string]$text) {
    Write-Host ""
    Write-Host "  $text" -ForegroundColor Cyan
    Write-Host ("  " + ("-" * 68)) -ForegroundColor DarkGray
}
function Write-Ok([string]$text) { Write-Host "  [OK]   $text" -ForegroundColor Green }
function Write-Warn2([string]$text) { Write-Host "  [注意] $text" -ForegroundColor Yellow }
function Write-Err2([string]$text) { Write-Host "  [失败] $text" -ForegroundColor Red }
function Write-Info([string]$text) { Write-Host "         $text" -ForegroundColor Gray }

$pkgRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$workDir = Join-Path $pkgRoot "assist-local"
$sessionJsonPath = Join-Path $workDir "ai-session.json"

function Resolve-AssistBinary {
    $arch = "amd64"
    try {
        $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToUpperInvariant()
        if ($osArch -eq "ARM64") { $arch = "arm64" }
    } catch {
        if ($env:PROCESSOR_ARCHITECTURE -match "ARM64") { $arch = "arm64" }
    }
    $localExe = Join-Path $workDir "bin\remote-assist.exe"
    $bundledExe = Join-Path $pkgRoot "bin\windows-$arch\remote-assist.exe"
    if (Test-Path -LiteralPath $bundledExe -PathType Leaf) {
        if (-not (Test-Path -LiteralPath $localExe -PathType Leaf)) {
            if (-not $DryRun) {
                $binDir = Split-Path -Parent $localExe
                New-Item -ItemType Directory -Force -Path $binDir | Out-Null
                Copy-Item -LiteralPath $bundledExe -Destination $localExe -Force
                return $localExe
            }
            return $bundledExe
        }
        return $localExe
    }
    if (Test-Path -LiteralPath $localExe -PathType Leaf) { return $localExe }
    throw "未找到 remote-assist.exe（请先运行一次 assist-windows.bat 或确认 bin\windows-$arch\remote-assist.exe 存在）"
}

function Resolve-VsCodeMcpPath {
    if (-not [string]::IsNullOrWhiteSpace($WorkspaceDir)) {
        $wsAbs = [System.IO.Path]::GetFullPath($WorkspaceDir)
        return (Join-Path $wsAbs ".vscode\mcp.json")
    }
    if ($ConfigRoot -ne $env:USERPROFILE -and -not [string]::IsNullOrWhiteSpace($ConfigRoot)) {
        return (Join-Path $ConfigRoot "AppData\Roaming\Code\User\mcp.json")
    }
    if (-not [string]::IsNullOrWhiteSpace($env:APPDATA)) {
        return (Join-Path $env:APPDATA "Code\User\mcp.json")
    }
    return (Join-Path $ConfigRoot "AppData\Roaming\Code\User\mcp.json")
}

function Read-JsonFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $raw = Get-Content -LiteralPath $path -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
    try { return ($raw | ConvertFrom-Json) } catch { return $null }
}

function Save-JsonFile([string]$path, $obj) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    if (Test-Path -LiteralPath $path) {
        $bak = "$path.bak-" + (Get-Date -Format "yyyyMMdd-HHmmss")
        Copy-Item -LiteralPath $path -Destination $bak -Force
        Write-Info "已备份原配置 -> $bak"
    }
    $json = $obj | ConvertTo-Json -Depth 16
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Set-ConfigEntry([string]$path, [string]$rootKey, $entry) {
    if ($DryRun) {
        Write-Warn2 "[DryRun] 将写入 $path  ($rootKey.$ServerName)"
        return
    }
    $doc = Read-JsonFile $path
    if ($null -eq $doc) { $doc = [pscustomobject]@{} }
    if ($null -eq $doc.$rootKey) {
        $doc | Add-Member -NotePropertyName $rootKey -NotePropertyValue ([pscustomobject]@{}) -Force
    }
    $doc.$rootKey | Add-Member -NotePropertyName $ServerName -NotePropertyValue $entry -Force
    Save-JsonFile -path $path -obj $doc
    Write-Ok "已写入 $path"
}

function Remove-ConfigEntry([string]$path, [string]$rootKey) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $doc = Read-JsonFile $path
    if ($null -eq $doc -or $null -eq $doc.$rootKey -or $null -eq $doc.$rootKey.$ServerName) {
        return
    }
    if ($DryRun) {
        Write-Warn2 "[DryRun] 将从 $path 移除 $rootKey.$ServerName"
        return
    }
    $doc.$rootKey.PSObject.Properties.Remove($ServerName)
    Save-JsonFile -path $path -obj $doc
    Write-Ok "已移除 $path 中的 $ServerName"
}

function Get-DetectedClients {
    $found = @()
    if (Test-Path -LiteralPath (Join-Path $ConfigRoot ".cursor")) { $found += "cursor" }
    if (Test-Path -LiteralPath (Join-Path $ConfigRoot ".gemini\antigravity")) { $found += "antigravity" }
    if (Test-Path -LiteralPath (Join-Path $ConfigRoot ".codeium\windsurf")) { $found += "windsurf" }
    if ((Test-Path -LiteralPath (Join-Path $ConfigRoot ".claude.json")) -or (Get-Command claude -ErrorAction SilentlyContinue)) {
        $found += "claude"
    }
    if (-not [string]::IsNullOrWhiteSpace($WorkspaceDir) -or (Get-Command code -ErrorAction SilentlyContinue)) {
        $found += "vscode"
    }
    return $found
}

function ConvertTo-McpEndpoint([string]$raw) {
    $t = ""
    if ($null -ne $raw) { $t = $raw.Trim() }
    $t = $t.Trim('"').Trim("'").Trim()
    if ([string]::IsNullOrWhiteSpace($t)) { throw "URL 为空" }

    if ($t -match '^(\d{2,5})\s*[/:]\s*([A-Za-z0-9_\-]{8,})$') {
        $t = "http://127.0.0.1:$($Matches[1])/mcp/$($Matches[2])"
    } elseif ($t -notmatch '^https?://') {
        $t = "http://$t"
    }

    $m = [regex]::Match($t, '^http://(?<host>[^/:]+):(?<port>\d{2,5})/mcp/(?<token>[A-Za-z0-9_\-]{8,})/?$')
    if (-not $m.Success) {
        throw "格式不正确。应形如 http://127.0.0.1:51234/mcp/<令牌>（不要带 /v1/ 路径）"
    }
    $hostName = $m.Groups['host'].Value
    if ($hostName -ne '127.0.0.1') {
        Write-Warn2 "检测到主机名 $hostName，已自动修正为 127.0.0.1（服务端仅接受 127.0.0.1 且强校验 Host 头）"
    }
    $port = $m.Groups['port'].Value
    $token = $m.Groups['token'].Value

    return [pscustomobject]@{
        Url       = "http://127.0.0.1:$port/mcp/$token"
        BaseUrl   = "http://127.0.0.1:$port"
        Port      = [int]$port
        Token     = $token
        HeaderUrl = "http://127.0.0.1:$port/mcp"
    }
}

function Invoke-McpRpc([string]$url, [string]$method, $params, [int]$id = 1, [int]$timeoutSec = 10) {
    $body = @{ jsonrpc = "2.0"; id = $id; method = $method }
    if ($null -ne $params) { $body["params"] = $params }
    $json = $body | ConvertTo-Json -Depth 10 -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)

    $req = [System.Net.HttpWebRequest]::Create($url)
    $req.Method = "POST"
    $req.Proxy = $null
    $req.KeepAlive = $false
    $req.ContentType = "application/json"
    $req.Timeout = $timeoutSec * 1000
    $req.ReadWriteTimeout = $timeoutSec * 1000
    $req.ContentLength = $bytes.Length
    $st = $req.GetRequestStream()
    $st.Write($bytes, 0, $bytes.Length)
    $st.Close()

    $resp = [System.Net.HttpWebResponse]$req.GetResponse()
    try {
        if ([int]$resp.StatusCode -ne 200) { throw "HTTP $([int]$resp.StatusCode)" }
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        $text = $sr.ReadToEnd()
        $sr.Close()
        return ($text | ConvertFrom-Json)
    } finally {
        $resp.Close()
    }
}

function Try-DiscoverActiveSession {
    if (-not (Test-Path -LiteralPath $sessionJsonPath -PathType Leaf)) { return $null }
    $doc = Read-JsonFile $sessionJsonPath
    if ($null -eq $doc -or [string]::IsNullOrWhiteSpace($doc.mcp_url_with_token)) { return $null }
    try {
        $ep = ConvertTo-McpEndpoint $doc.mcp_url_with_token
        $ping = Invoke-McpRpc -url $ep.Url -method "ping" -params @{} -id 90 -timeoutSec 2
        if ($null -ne $ping) {
            return [pscustomobject]@{
                Endpoint = $ep
                Record   = $doc
            }
        }
    } catch {}
    return $null
}

function Test-McpHttpEndpoint($ep) {
    Write-Head "HTTP MCP 连通性自检  ->  $($ep.Url)"
    $init = Invoke-McpRpc -url $ep.Url -method "initialize" -params @{
        protocolVersion = "2025-03-26"
        capabilities    = @{}
        clientInfo      = @{ name = "attach-ai"; version = "0.7.0" }
    } -id 1
    if ($null -eq $init.result) { throw "initialize 无 result 返回" }
    Write-Ok "MCP 握手成功：$($init.result.serverInfo.name) v$($init.result.serverInfo.version)（协议 $($init.result.protocolVersion)）"

    $list = Invoke-McpRpc -url $ep.Url -method "tools/list" -params @{} -id 2
    $tools = @($list.result.tools)
    Write-Ok "工具清单可用：共 $($tools.Count) 项"
    Write-Info (($tools | ForEach-Object { $_.name }) -join " · ")

    try {
        $sys = Invoke-McpRpc -url $ep.Url -method "tools/call" -params @{ name = "sysinfo"; arguments = @{} } -id 3
        if ($null -ne $sys.result -and -not $sys.result.isError) {
            $info = $sys.result.content[0].text | ConvertFrom-Json
            Write-Ok "远端设备在线：$($info.hostname) ($($info.os)/$($info.arch))  授权范围：$($info.scope)"
        }
    } catch {
        Write-Warn2 "sysinfo 探测跳过：$($_.Exception.Message)"
    }
}

function Test-McpStdioBridge([string]$exePath, [string]$wDir) {
    Write-Head "永久 stdio 桥接自检  ->  $exePath --mcp-stdio"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exePath
    $psi.Arguments = "--workdir `"$wDir`" --mcp-stdio"
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8

    $prevInEnc = $null
    $encChanged = $false
    try {
        $prevInEnc = [Console]::InputEncoding
        [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
        $encChanged = $true
    } catch {}

    $p = $null
    try {
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"attach-ai","version":"0.7.0"}}}')
        $p.StandardInput.WriteLine('{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
        $p.StandardInput.Close()

        $line1 = $p.StandardOutput.ReadLine()
        $line2 = $p.StandardOutput.ReadLine()
        [void]$p.WaitForExit(3000)

        if ([string]::IsNullOrWhiteSpace($line1) -or [string]::IsNullOrWhiteSpace($line2)) {
            throw "stdio 桥接未返回有效的 JSON-RPC 握手响应"
        }
        $initObj = $line1 | ConvertFrom-Json
        $listObj = $line2 | ConvertFrom-Json
        if ($null -eq $initObj.result -or $null -eq $listObj.result) {
            throw "stdio 握手返回异常：$line1"
        }
        $tools = @($listObj.result.tools)
        Write-Ok "MCP stdio 桥接握手成功：$($initObj.result.serverInfo.name) v$($initObj.result.serverInfo.version)（共 $($tools.Count) 项工具）"

        $active = Try-DiscoverActiveSession
        if ($null -ne $active) {
            Write-Ok "检测到当前活跃远端会话：$($active.Record.peer_hostname) ($($active.Record.peer_os)/$($active.Record.peer_arch)) · $($active.Record.scope)"
        } else {
            Write-Info "当前尚未建立远端会话（桥接处于常驻待命态；A 端接通远端 B 后免重启 IDE 自动生效）"
        }
    } finally {
        if ($encChanged -and $null -ne $prevInEnc) {
            try { [Console]::InputEncoding = $prevInEnc } catch {}
        }
        if ($null -ne $p) {
            if (-not $p.HasExited) { try { $p.Kill() } catch {} }
            $p.Dispose()
        }
    }
}

function Read-McpUrlInteractive {
    Write-Head "请粘贴 A 端操控台显示的 MCP 直连 URL"
    Write-Info "获取方式：A 端连上后，在操控台输入 ai 回车，复制「MCP 一键URL」那一行"
    Write-Info "形如：http://127.0.0.1:51234/mcp/9xQ2...（提示：不带参数直接运行本脚本可改用免维护的永久 stdio 模式）"
    Write-Host ""
    return (Read-Host "  MCP URL")
}

# ---------- 主流程 ----------
Write-Host ""
Write-Host "  终端远程协助 v0.7.0 · 本机 AI / MCP 接口接入器" -ForegroundColor Magenta
Write-Host "  仅在本机 127.0.0.1 回环 / 本地进程桥接通信，不向外网暴露任何控制端口" -ForegroundColor DarkGray

$cursorPath      = Join-Path $ConfigRoot ".cursor\mcp.json"
$antigravityPath = Join-Path $ConfigRoot ".gemini\antigravity\mcp_config.json"
$windsurfPath    = Join-Path $ConfigRoot ".codeium\windsurf\mcp_config.json"
$vscodePath      = Resolve-VsCodeMcpPath
$legacyPkgVscode = Join-Path $pkgRoot ".vscode\mcp.json"

if ($Remove) {
    Write-Head "移除已接入的 remote-assist 配置"
    Remove-ConfigEntry -path $cursorPath      -rootKey "mcpServers"
    Remove-ConfigEntry -path $antigravityPath -rootKey "mcpServers"
    Remove-ConfigEntry -path $windsurfPath    -rootKey "mcpServers"
    Remove-ConfigEntry -path $vscodePath      -rootKey "servers"
    if ($legacyPkgVscode -ne $vscodePath) {
        Remove-ConfigEntry -path $legacyPkgVscode -rootKey "servers"
    }
    if (Get-Command claude -ErrorAction SilentlyContinue) {
        if ($DryRun) {
            Write-Warn2 "[DryRun] 将执行 claude mcp remove $ServerName"
        } else {
            & claude mcp remove $ServerName 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { Write-Ok "已从 Claude Code 移除 $ServerName" }
            else { Write-Info "Claude Code 中未找到 $ServerName（可忽略）" }
        }
    }
    Write-Host ""
    exit 0
}

$effectiveMode = $Mode
if ($effectiveMode -eq "auto") {
    if ([string]::IsNullOrWhiteSpace($McpUrl)) {
        $effectiveMode = "stdio"
    } else {
        $effectiveMode = "http"
    }
}

$targets = @()
if ($Client -eq "auto") {
    $targets = Get-DetectedClients
    if ($targets.Count -eq 0) { $targets = @("none") }
} else {
    $targets = @($Client)
}

if ($effectiveMode -eq "stdio") {
    $exePath = Resolve-AssistBinary
    Test-McpStdioBridge -exePath $exePath -wDir $workDir
    $stdioArgs = @("--workdir", $workDir, "--mcp-stdio")

    Write-Head "写入客户端配置（永久免维护 --mcp-stdio 模式）"
    foreach ($t in $targets) {
        switch ($t) {
            "cursor" {
                Set-ConfigEntry -path $cursorPath -rootKey "mcpServers" -entry ([pscustomobject]@{ command = $exePath; args = $stdioArgs })
                Write-Info "Cursor：在 Settings > MCP 中确认 $ServerName 已启用（后续跨会话重连无需再改配置）"
            }
            "antigravity" {
                Set-ConfigEntry -path $antigravityPath -rootKey "mcpServers" -entry ([pscustomobject]@{ command = $exePath; args = $stdioArgs })
                Write-Info "Antigravity：刷新 MCP Servers 即可永久使用 $ServerName"
            }
            "windsurf" {
                Set-ConfigEntry -path $windsurfPath -rootKey "mcpServers" -entry ([pscustomobject]@{ command = $exePath; args = $stdioArgs })
                Write-Info "Windsurf：刷新 MCP 配置即可永久使用 $ServerName"
            }
            "vscode" {
                Set-ConfigEntry -path $vscodePath -rootKey "servers" -entry ([pscustomobject]@{ type = "stdio"; command = $exePath; args = $stdioArgs })
                Write-Info "VS Code：已写入 $vscodePath（如需写入特定工程目录请加 -WorkspaceDir <路径>）"
            }
            "claude" {
                if ($DryRun) {
                    Write-Warn2 "[DryRun] 将执行 claude mcp add --scope user $ServerName -- `"$exePath`" --workdir `"$workDir`" --mcp-stdio"
                } elseif (Get-Command claude -ErrorAction SilentlyContinue) {
                    & claude mcp remove $ServerName 2>$null | Out-Null
                    $out = & claude mcp add --scope user $ServerName -- $exePath --workdir $workDir --mcp-stdio 2>&1
                    if ($LASTEXITCODE -eq 0) {
                        Write-Ok "Claude Code：已注册永久 stdio 桥接 $ServerName"
                    } else {
                        Write-Warn2 "Claude Code 注册失败：$out"
                        Write-Info "可手动执行：claude mcp add --scope user $ServerName -- `"$exePath`" --workdir `"$workDir`" --mcp-stdio"
                    }
                } else {
                    Write-Warn2 "未检测到 claude 命令，可手动执行："
                    Write-Info "claude mcp add --scope user $ServerName -- `"$exePath`" --workdir `"$workDir`" --mcp-stdio"
                }
            }
            default {
                Write-Info "未检测到已安装的默认客户端目录，可手动将以下永久 stdio 配置填入任意 MCP 客户端："
                Write-Info "  command: $exePath"
                Write-Info "  args   : [`"--workdir`", `"$workDir`", `"--mcp-stdio`"]"
            }
        }
    }

    Write-Head "完成"
    Write-Ok "永久免配桥接已就绪！此后每场协助会话接通后自动生效，无需再次运行本脚本。"
    Write-Info "CLI 免令牌直连用法：.\assist-windows.bat --ai"
    Write-Info "清理配置：.\AI接入\attach-ai.ps1 -Remove"
    Write-Host ""
    exit 0
}

# ---------- HTTP 单场会话直连模式 ----------
if ([string]::IsNullOrWhiteSpace($McpUrl)) {
    $discovered = Try-DiscoverActiveSession
    if ($null -ne $discovered) {
        $McpUrl = $discovered.Endpoint.Url
        Write-Ok "已从 $sessionJsonPath 自动发现活跃会话 MCP 地址"
    } else {
        $McpUrl = Read-McpUrlInteractive
    }
}

try {
    $ep = ConvertTo-McpEndpoint $McpUrl
} catch {
    Write-Err2 "URL 解析失败：$($_.Exception.Message)"
    Write-Host ""
    exit 1
}

try {
    Test-McpHttpEndpoint $ep
} catch {
    Write-Err2 "自检失败：$($_.Exception.Message)"
    Write-Info "常见原因："
    Write-Info "  1) A 端操控台已退出 / 尚未获 B 端确认放行（推荐直接无参数运行 .\attach-ai.ps1 改用永久 --mcp-stdio 模式）"
    Write-Info "  2) 端口或令牌抄错、多空格或粘贴成了 REST 地址而非 /mcp/<令牌> 地址"
    Write-Host ""
    exit 1
}

Write-Head "写入客户端配置（单场会话 Streamable HTTP 模式）"
foreach ($t in $targets) {
    switch ($t) {
        "cursor" {
            Set-ConfigEntry -path $cursorPath -rootKey "mcpServers" -entry ([pscustomobject]@{ url = $ep.Url })
            Write-Info "Cursor：重启或在 Settings > MCP 里刷新，工具名 $ServerName"
        }
        "antigravity" {
            Set-ConfigEntry -path $antigravityPath -rootKey "mcpServers" -entry ([pscustomobject]@{ serverUrl = $ep.Url })
            Write-Info "Antigravity：刷新 MCP Servers 启用 $ServerName"
        }
        "windsurf" {
            Set-ConfigEntry -path $windsurfPath -rootKey "mcpServers" -entry ([pscustomobject]@{ url = $ep.Url })
            Write-Info "Windsurf：刷新 MCP 配置启用 $ServerName"
        }
        "vscode" {
            Set-ConfigEntry -path $vscodePath -rootKey "servers" -entry ([pscustomobject]@{ type = "http"; url = $ep.Url })
            Write-Info "VS Code：已写入 $vscodePath（如需写入特定工程目录请加 -WorkspaceDir <路径>）"
        }
        "claude" {
            if ($DryRun) {
                Write-Warn2 "[DryRun] 将执行 claude mcp add --transport http --scope user $ServerName $($ep.Url)"
            } elseif (Get-Command claude -ErrorAction SilentlyContinue) {
                & claude mcp remove $ServerName 2>$null | Out-Null
                $out = & claude mcp add --transport http --scope user $ServerName $ep.Url 2>&1
                if ($LASTEXITCODE -eq 0) {
                    Write-Ok "Claude Code：已注册 $ServerName"
                } else {
                    Write-Warn2 "Claude Code 注册失败：$out"
                    Write-Info "可手动执行：claude mcp add --transport http --scope user $ServerName $($ep.Url)"
                }
            } else {
                Write-Warn2 "未检测到 claude 命令，可手动执行："
                Write-Info "claude mcp add --transport http --scope user $ServerName $($ep.Url)"
            }
        }
        default {
            Write-Info "可手动填入任意支持 Streamable HTTP MCP 的客户端："
            Write-Info "  名称: $ServerName"
            Write-Info "  URL : $($ep.Url)"
            Write-Info "  或 Header 模式：POST $($ep.HeaderUrl)   Authorization: Bearer $($ep.Token)"
        }
    }
}

Write-Head "完成"
Write-Info "REST 自引导入口：$($ep.BaseUrl)/v1/bootstrap   （Authorization: Bearer $($ep.Token)）"
Write-Warn2 "HTTP URL 仅在本场协助会话内有效；提示：无参数运行 .\attach-ai.ps1 可切换为跨会话永久有效的 --mcp-stdio 模式。"
Write-Info "清理配置：.\AI接入\attach-ai.ps1 -Remove"
Write-Host ""
