@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
if exist "%~dp0assist-local\config\." (
    start "" "%SystemRoot%\explorer.exe" "%~dp0assist-local\config"
    exit /b
)
echo 请先运行 assist-windows.bat 并选择 5，生成配置文件。
pause
