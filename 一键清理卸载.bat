@echo off
chcp 65001 >nul 2>&1
setlocal DisableDelayedExpansion
set "HERE=%~dp0"
set "TARGET=%~dp0assist-local"
echo.
echo ╭──────────────────────────────────────────────────────────╮
echo │  终端远程协助 v1.1.0 · 一键彻底清理卸载工具              │
echo ╰──────────────────────────────────────────────────────────╯
echo.
if not exist "%TARGET%" goto no_target
echo   即将停止后台服务并彻底移除本地运行目录：
echo   %TARGET%
dir /b /a "%TARGET%\projects" 2>nul | findstr "." >nul && echo   [! 注意] 检测到 assist-local\projects 下存有拉取的本地项目副本，请确认已另存重要修改！
dir /b /a "%TARGET%\received" 2>nul | findstr "." >nul && echo   [! 注意] 检测到 assist-local\received 下存有已接收文件，请确认已移走需要保留的文件！
echo.
set "CONFIRM=Y"
set /p "CONFIRM=  确认执行彻底清理吗？[Y/n，默认 Y]: "
if /i "%CONFIRM%"=="N" goto cancelled
if /i "%CONFIRM%"=="NO" goto cancelled
set "KEEP_LOG=Y"
set /p "KEEP_LOG=  清理前是否将操作审计日志(audit-*.log)备份到当前目录？[Y/n，默认 Y]: "
if /i "%KEEP_LOG%"=="N" goto skip_log
if /i "%KEEP_LOG%"=="NO" goto skip_log
if not exist "%TARGET%\logs\audit-*.log" goto skip_log
copy /y "%TARGET%\logs\audit-*.log" "%HERE%" >nul 2>&1
if errorlevel 1 goto log_copy_failed
setlocal EnableDelayedExpansion
echo   [✓ 已备份] 操作审计日志已复制到：!HERE!
endlocal
goto skip_log
:log_copy_failed
echo   [! 警告] 日志未完整备份。继续会删除运行目录内的日志。
choice /C NY /N /M "  继续清理？[N/Y]: "
if not errorlevel 2 goto cancelled
if errorlevel 3 goto cancelled
:skip_log
if not exist "%TARGET%\bin\remote-assist.exe" goto lease_done
"%TARGET%\bin\remote-assist.exe" --workdir "%TARGET%" --cancel-transfer
if not errorlevel 1 goto lease_done
echo   [! 暂停卸载] 请先在主菜单 3 → 2 解除本机托管，再重试。
if not "%ASSIST_NO_PAUSE%"=="1" pause
exit /b 1
:lease_done
echo   [• 清理中] 正在停止本目录关联的后台服务与辅助进程...
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$raw=$env:TARGET; if(-not $raw){exit 0}; try{$full=[IO.Path]::GetFullPath($raw)}catch{$full=$raw}; $rp=Resolve-Path -LiteralPath $full -ErrorAction SilentlyContinue; if($rp){$full=$rp.Path}; $t=$full.TrimEnd('\') + '\'; if($t.Length -le 3){exit 0}; Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -ne $PID -and ( ($_.ExecutablePath -and $_.ExecutablePath.StartsWith($t, [StringComparison]::OrdinalIgnoreCase)) -or ($_.Name -in @('powershell.exe','pwsh.exe','curl.exe') -and $_.CommandLine -and $_.CommandLine.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0) ) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
timeout /t 1 /nobreak >nul 2>&1
rd /s /q "%TARGET%" >nul 2>&1
if not exist "%TARGET%" goto done_clean
timeout /t 1 /nobreak >nul 2>&1
rd /s /q "%TARGET%" >nul 2>&1
if exist "%TARGET%" goto partial_clean
:done_clean
echo   [✓ 完成] 已彻底清除 assist-local 及全部下载组件与临时缓存。
if not "%ASSIST_NO_PAUSE%"=="1" pause
exit /b 0
:partial_clean
setlocal EnableDelayedExpansion
echo   [! 提示] 部分文件正被外部程序（如资源管理器、终端或 IDE）占用，尚未完全删除：
echo            !TARGET!
endlocal
echo            请关闭占用该目录的窗口后重新运行本脚本。
if not "%ASSIST_NO_PAUSE%"=="1" pause
exit /b 1
:no_target
echo   [i 提示] 本地运行文件夹 assist-local 不存在，无需清理。
if not "%ASSIST_NO_PAUSE%"=="1" pause
exit /b 0
:cancelled
echo   [i 已取消] 未执行任何删除操作。
if not "%ASSIST_NO_PAUSE%"=="1" pause
exit /b 0
