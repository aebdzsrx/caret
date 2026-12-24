package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"remoteassist/internal/term"
)

type RuntimePaths struct {
	WorkDir  string
	LogsDir  string
	ToolsDir string
	RelayURL string
}

// isReleasePlatformDir 判断目录名是否为 bin/<os>-<arch> 预编译发布子目录，
// 避免直接双击运行 bin/windows-amd64/remote-assist.exe 时在 bin 子目录内留下脏 assist-local。
func isReleasePlatformDir(name string) bool {
	switch strings.ToLower(name) {
	case "windows-amd64", "windows-arm64",
		"linux-amd64", "linux-arm64":
		return true
	default:
		return false
	}
}

func resolveRuntimePaths(customWorkDir string) RuntimePaths {
	base := customWorkDir
	if base == "" {
		if env := os.Getenv("ASSIST_HOME"); env != "" {
			base = env
		} else if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			parentDir := filepath.Dir(exeDir)
			switch {
			case filepath.Base(exeDir) == "bin":
				// 位于 assist-local/bin/remote-assist(.exe)，直接以 assist-local 为运行根目录
				base = parentDir
			case filepath.Base(parentDir) == "bin" && isReleasePlatformDir(filepath.Base(exeDir)):
				// 位于 <root>/bin/<os>-<arch>/remote-assist(.exe)，统一收敛到 <root>/assist-local
				base = filepath.Join(filepath.Dir(parentDir), "assist-local")
			default:
				base = filepath.Join(exeDir, "assist-local")
			}
		} else {
			base = "assist-local"
		}
	}
	abs, err := filepath.Abs(base)
	if err == nil {
		base = abs
	}
	p := RuntimePaths{
		WorkDir:  base,
		LogsDir:  filepath.Join(base, "logs"),
		ToolsDir: filepath.Join(base, "tools"),
	}
	_ = os.MkdirAll(p.LogsDir, 0700)
	_ = os.MkdirAll(p.ToolsDir, 0755)
	return p
}

func main() {
	var workDirFlag string
	var relayURL string
	var showVersion bool
	var runSelfCheck bool
	var runMCPStdio bool
	var aiFlag aiCLIFlag
	var resumeID string
	var cancelTransfer bool
	flag.StringVar(&resumeID, "resume-transfer", "", "仅恢复本机已授权的单文件托管")
	flag.BoolVar(&cancelTransfer, "cancel-transfer", false, "解除本机托管并清理登录项")

	flag.StringVar(&workDirFlag, "workdir", "", "指定本地独立运行与日志文件夹路径")
	flag.StringVar(&relayURL, "relay", ResolveEffectiveRelayURL(""), "指定通用 HTTPS/WS 自建中继地址")
	flag.BoolVar(&showVersion, "version", false, "打印版本号并退出")
	flag.BoolVar(&runSelfCheck, "self-check", false, "执行本机回环闭环自检（加密握手、门禁、AI/MCP、命令与传输校验）")
	flag.BoolVar(&runMCPStdio, "mcp-stdio", false, "启动永久免配 MCP stdio 桥接服务（动态发现当前活跃协助会话，未连接时提供引导）")
	flag.Var(&aiFlag, "ai", "本机 AI 免令牌直通车（无子参数输出全景 bootstrap JSON；亦支持 ls/read/grep/edit/write/tx/exec/call 子命令）")
	flag.Parse()

	if showVersion {
		fmt.Printf("remote-assist v%s\n", AppVersion)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	paths := resolveRuntimePaths(workDirFlag)
	paths.RelayURL = ResolveEffectiveRelayURL(relayURL)

	if resumeID != "" || cancelTransfer {
		store, err := localLeaseStore(paths.WorkDir)
		if err == nil {
			if cancelTransfer {
				err = store.uninstall()
			} else {
				audit, _ := OpenAuditLogger(paths.LogsDir, "Transfer", nil)
				restore := term.EnableLineEditing()
				err = store.resume(ctx, paths, audit, resumeID)
				restore()
				if audit != nil {
					audit.Close()
				}
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "临时托管：", err)
			os.Exit(1)
		}
		return
	}
	if runMCPStdio {
		if err := RunMCPStdioBridge(ctx, paths); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "MCP stdio 桥接退出：%v\n", err)
			os.Exit(1)
		}
		return
	}

	if aiFlag.enabled {
		cliArgs := flag.Args()
		if aiFlag.inlineCmd != "" {
			cliArgs = append([]string{aiFlag.inlineCmd}, cliArgs...)
		}
		os.Exit(RunAICLI(ctx, paths, cliArgs))
	}

	if runSelfCheck {
		if err := ExecuteSelfCheck(ctx, paths); err != nil {
			fmt.Fprintf(os.Stderr, "自检未通过：%v\n", err)
			os.Exit(1)
		}
		fmt.Println("本机闭环自检通过（加密连接、权限门禁、AI/MCP 接口、命令执行与上传下载 SHA-256 校验）。")
		return
	}

	audit, err := OpenAuditLogger(paths.LogsDir, "System", nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "警告：初始化审计日志文件失败：%v\n", err)
	}
	defer audit.Close()

	restoreInput := term.EnableLineEditing()
	defer restoreInput()

	if s, e := localLeaseStore(paths.WorkDir); e == nil {
		s.prune()
	}
	go PrewarmPortableCloudflared(ctx, paths.ToolsDir)

	for {
		if ctx.Err() != nil {
			return
		}
		printMainBanner(paths.WorkDir, audit.Path(), paths.RelayURL)
		choice, err := promptChoice(ctx, []string{
			style(cBold+cCyan, "1") + "  我是操控者（A）      " + style(cDim, "输入对方 16 位短密钥 · 文件管理 / 远程命令 / 在线回滚 / AI & MCP"),
			style(cBold+cGreen, "2") + "  我是被操控者（B）    " + style(cDim, "生成临时配对短密钥 · 亲自授权目录与回滚 · 支持随时 rollback"),
			style(cBold+cMag, "3") + "  大文件弱网传输专线   " + style(cDim, "断网重连 · 可选三小时登录续传 · SHA-256 校验"),
			style(cBold+cYellow, "4") + "  B 端会话回滚恢复     " + style(cDim, "按起止时间与变更明细核对历史会话，精准隔离一键还原"),
			style(cBold+cBlue, "5") + "  本机 AI 应急助手     " + style(cDim, "无 A 端独行应急 · 本地模型 / 外部 API · 静默排查仅展清晰总结"),
			style(cDim, "0") + "  退出程序             " + style(cDim, "（用完如需彻底移除组件与临时目录，运行一键清理卸载脚本）"),
		}, 5)
		if err != nil || choice == 0 {
			uiBlank()
			uiLine(style(cDim, "已安全退出。本地审计日志: "+audit.Path()))
			return
		}

		var runErr error
		switch choice {
		case 1:
			runErr = RunRoleOperatorA(ctx, paths, audit)
		case 2:
			runErr = RunRoleEndpointB(ctx, paths, audit)
		case 3:
			runErr = RunRoleLargeTransfer(ctx, paths, audit)
		case 4:
			runErr = runRollbackMenu(ctx, paths.WorkDir, audit)
		case 5:
			runErr = RunRoleLocalAI(ctx, paths, audit)
		}
		if runErr != nil && ctx.Err() == nil {
			uiLine(style(cRed, "✗ 运行提示："+sanitizeSingleLine(runErr.Error())))
		}
	}
}
