package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"remoteassist/internal/term"
)

const (
	projectCustom        = "自定义编辑器"
	projectCursor        = "Cursor"
	projectVSCode        = "VS Code"
	projectWindsurf      = "Windsurf"
	projectTrae          = "Trae"
	projectIDEA          = "IntelliJ IDEA"
	projectGoLand        = "GoLand"
	projectPyCharm       = "PyCharm"
	projectNotepadPP     = "Notepad++"
	projectExplorer      = "系统文件管理器"
	localEditorPrefFile  = "editor-pref.json"
	localEditorNotepadID = "notepad"
	localEditorManualID  = "manual"
)

type localEditorOption struct {
	ID    string
	Label string
	Exe   string
	Args  []string
	IsTTY bool
}

type editorPreference struct {
	EditorID string `json:"editor_id"`
	Label    string `json:"label,omitempty"`
	Exe      string `json:"exe,omitempty"`
}

type editorPromptFn func(ctx context.Context, prompt string) (string, error)

type projectIDE struct {
	Name   string
	Dir    string
	editor string
	custom string
}

type editorLookupSpec struct {
	commands    []string
	winGUIExe   string
	winRelPaths []string
	winRegExes  []string
	jbAppNames  []string
	jbExeWin    string
	jbExeLinux  string
	linuxBins   []string
}

var editorSpecs = map[string]editorLookupSpec{
	projectVSCode: {
		commands:  []string{"code", "code-insiders"},
		winGUIExe: "Code.exe",
		winRelPaths: []string{
			`Microsoft VS Code\Code.exe`,
			`Microsoft VS Code Insiders\Code - Insiders.exe`,
		},
		winRegExes: []string{"Code.exe"},
		linuxBins:  []string{"/usr/bin/code", "/usr/local/bin/code", "/snap/bin/code", "/usr/share/code/code"},
	},
	projectCursor: {
		commands:  []string{"cursor"},
		winGUIExe: "Cursor.exe",
		winRelPaths: []string{
			`cursor\Cursor.exe`,
			`Cursor\Cursor.exe`,
		},
		winRegExes: []string{"Cursor.exe"},
		linuxBins:  []string{"/usr/bin/cursor", "/usr/local/bin/cursor", "/snap/bin/cursor"},
	},
	projectWindsurf: {
		commands:  []string{"windsurf"},
		winGUIExe: "Windsurf.exe",
		winRelPaths: []string{
			`Windsurf\Windsurf.exe`,
		},
		winRegExes: []string{"Windsurf.exe"},
		linuxBins:  []string{"/usr/bin/windsurf", "/usr/local/bin/windsurf"},
	},
	projectTrae: {
		commands:  []string{"trae"},
		winGUIExe: "Trae.exe",
		winRelPaths: []string{
			`Trae\Trae.exe`,
			`Trae CN\Trae CN.exe`,
		},
		winRegExes: []string{"Trae.exe", "Trae CN.exe"},
		linuxBins:  []string{"/usr/bin/trae", "/usr/local/bin/trae"},
	},
	projectIDEA: {
		commands:   []string{"idea", "idea.sh", "intellij-idea", "intellij-idea-ultimate", "intellij-idea-community"},
		jbAppNames: []string{"intellij idea", "intellij-idea", "idea"},
		jbExeWin:   "idea64.exe",
		jbExeLinux: "idea",
		linuxBins:  []string{"/usr/local/bin/idea", "/snap/bin/intellij-idea-community", "/snap/bin/intellij-idea-ultimate"},
	},
	projectGoLand: {
		commands:   []string{"goland", "goland.sh"},
		jbAppNames: []string{"goland"},
		jbExeWin:   "goland64.exe",
		jbExeLinux: "goland",
		linuxBins:  []string{"/usr/local/bin/goland", "/snap/bin/goland"},
	},
	projectPyCharm: {
		commands:   []string{"pycharm", "pycharm.sh", "pycharm-community", "pycharm-professional"},
		jbAppNames: []string{"pycharm"},
		jbExeWin:   "pycharm64.exe",
		jbExeLinux: "pycharm",
		linuxBins:  []string{"/usr/local/bin/pycharm", "/snap/bin/pycharm-community", "/snap/bin/pycharm-professional"},
	},
	projectNotepadPP: {
		commands: []string{"notepad++"},
		winRelPaths: []string{
			`Notepad++\notepad++.exe`,
		},
		winRegExes: []string{"notepad++.exe"},
	},
}

func hasLinuxGUIDisplay() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	return strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
}

// parseEditorCommand 解析 ASSIST_EDITOR / VISUAL / EDITOR 命令串（保留 Windows 路径反斜杠，仅处理引号与空白分隔）。
func parseEditorCommand(spec string) (string, []string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", nil
	}
	var tokens []string
	var cur strings.Builder
	var quote byte
	inTok := false

	for i := 0; i < len(spec); i++ {
		ch := spec[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			inTok = true
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inTok = true
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		inTok = true
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) == 0 {
		return "", nil
	}
	return tokens[0], tokens[1:]
}

func isTerminalTTYEditor(exePath string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(exePath)))
	ext := filepath.Ext(base)
	if ext != "" {
		base = strings.TrimSuffix(base, ext)
	}
	switch base {
	case "vi", "vim", "nvim", "view", "nano", "pico", "micro", "joe", "ed", "emacs", "emacsclient", "helix", "hx":
		return true
	default:
		return false
	}
}

func customEditorFromEnv() (envName, spec, exePath string, args []string) {
	for _, key := range []string{"ASSIST_EDITOR", "VISUAL", "EDITOR"} {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		cmd, extra := parseEditorCommand(raw)
		if cmd == "" {
			continue
		}
		resolved := cmd
		if !filepath.IsAbs(cmd) && !strings.ContainsAny(cmd, `/\`) {
			if p, err := exec.LookPath(cmd); err == nil {
				resolved = p
			} else {
				continue
			}
		} else if info, err := os.Stat(cmd); err != nil || info.IsDir() {
			continue
		}
		return key, raw, resolved, extra
	}
	return "", "", "", nil
}

func detectProjectIDEs(dir string) ([]projectIDE, error) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	var options []projectIDE
	reported := make(map[string]bool)
	add := func(dir, editor, projectType, customSpec string) {
		key := dir + "\x00" + editor + "\x00" + customSpec
		if reported[key] {
			return
		}
		reported[key] = true
		name := editor
		if projectType != "" {
			name += " · " + projectType
		}
		if dir != root {
			rel, _ := filepath.Rel(root, dir)
			name += " (" + sanitizeSingleLine(filepath.ToSlash(rel)) + ")"
		}
		options = append(options, projectIDE{Name: name, Dir: dir, editor: editor, custom: customSpec})
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	if envKey, envSpec, exePath, _ := customEditorFromEnv(); envKey != "" && !isTerminalTTYEditor(exePath) {
		add(root, projectCustom, filepath.Base(exePath)+" ("+envKey+")", envSpec)
	}

	available := make(map[string]bool)
	if hasLinuxGUIDisplay() {
		for _, ed := range []string{projectCursor, projectVSCode, projectWindsurf, projectTrae, projectGoLand, projectPyCharm, projectIDEA} {
			if findProjectEditor(ed) != "" {
				available[ed] = true
			}
		}
	}

	scan := func(scanDir string, entries []os.DirEntry) {
		var cpp, maven, gradle, java, goMod, pyProj, vscode bool
		for _, entry := range entries {
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := strings.ToLower(entry.Name())
			if entry.IsDir() {
				vscode = vscode || name == ".vscode"
				if name == "src" {
					javaSources, _ := os.Lstat(filepath.Join(scanDir, entry.Name(), "main", "java"))
					java = java || (javaSources != nil && javaSources.IsDir())
				}
				continue
			}
			switch name {
			case "pom.xml":
				maven = true
			case "settings.gradle", "settings.gradle.kts", "build.gradle", "build.gradle.kts":
				gradle = true
			case "cmakelists.txt", "meson.build":
				cpp = true
			case "go.mod":
				goMod = true
			case "pyproject.toml", "requirements.txt", "setup.py":
				pyProj = true
			}
			switch filepath.Ext(name) {
			case ".vcxproj", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp":
				cpp = true
			case ".java":
				java = true
			case ".py":
				pyProj = true
			}
		}
		switch {
		case maven && gradle:
			add(scanDir, projectIDEA, "Maven / Gradle", "")
		case maven:
			add(scanDir, projectIDEA, "Maven", "")
		case gradle:
			add(scanDir, projectIDEA, "Gradle", "")
		case java:
			add(scanDir, projectIDEA, "Java", "")
		}
		if goMod {
			if available[projectGoLand] {
				add(scanDir, projectGoLand, "Go", "")
			}
			if available[projectCursor] {
				add(scanDir, projectCursor, "Go", "")
			}
			if available[projectVSCode] {
				add(scanDir, projectVSCode, "Go", "")
			}
		}
		if pyProj {
			if available[projectPyCharm] {
				add(scanDir, projectPyCharm, "Python", "")
			}
			if available[projectCursor] {
				add(scanDir, projectCursor, "Python", "")
			}
			if available[projectVSCode] {
				add(scanDir, projectVSCode, "Python", "")
			}
		}
		switch {
		case cpp:
			add(scanDir, projectVSCode, "C / C++", "")
		case vscode:
			add(scanDir, projectVSCode, "", "")
		}
	}

	scan(root, entries)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || strings.HasPrefix(name, ".") || isProjectIgnoredDirName(name) {
			continue
		}
		switch strings.ToLower(name) {
		case "vendor", "build", "out":
			continue
		}
		child := filepath.Join(root, name)
		children, err := os.ReadDir(child)
		if err != nil {
			return nil, err
		}
		scan(child, children)
	}

	// 将本机实际探测到的通用编辑器排在前面
	for _, ed := range []string{projectCursor, projectVSCode, projectWindsurf, projectTrae, projectGoLand, projectPyCharm, projectIDEA} {
		if available[ed] {
			add(root, ed, "已检测到本机环境", "")
		}
	}
	// 保底选项：始终保证即便未装任何重型 IDE，也能直达本机副本目录撰写代码
	switch {
	case runtime.GOOS == "windows":
		add(root, projectExplorer, "打开本地文件夹 (explorer)", "")
	case hasLinuxGUIDisplay():
		add(root, projectExplorer, "打开本地文件夹", "")
	default:
		add(root, projectExplorer, "打印本机目录路径 (无图形界面)", "")
	}
	return options, nil
}

func (ide projectIDE) open() error {
	if ide.editor == projectExplorer && runtime.GOOS == "linux" && !hasLinuxGUIDisplay() {
		uiLine(style(cCyan, "本机副本目录: "+sanitizeSingleLine(ide.Dir)))
		uiLine(style(cDim, "当前处于无图形界面环境，请在另一个终端窗口直接修改上述目录内的文件后，返回本窗口选 2 回传或选 3 开启保存自动同步。"))
		return nil
	}
	exe, args, err := ide.command()
	if err != nil {
		return err
	}
	return spawnDetachedEditor(exe, args)
}

func (ide projectIDE) command() (string, []string, error) {
	if ide.editor == projectCustom {
		cmd, extra := parseEditorCommand(ide.custom)
		if cmd == "" {
			return "", nil, fmt.Errorf("自定义编辑器配置无效")
		}
		return cmd, append(extra, ide.Dir), nil
	}
	if ide.editor == projectExplorer {
		if runtime.GOOS == "windows" {
			return "explorer.exe", []string{ide.Dir}, nil
		}
		if p, err := exec.LookPath("xdg-open"); err == nil {
			return p, []string{ide.Dir}, nil
		}
		return "", nil, errors.New("未找到系统文件管理器 xdg-open")
	}
	exe := findProjectEditor(ide.editor)
	if exe == "" {
		return "", nil, fmt.Errorf("找不到 %s，请安装或设置 ASSIST_EDITOR 环境变量", ide.editor)
	}
	switch ide.editor {
	case projectVSCode, projectCursor, projectWindsurf, projectTrae:
		return exe, []string{"--new-window", ide.Dir}, nil
	default:
		return exe, []string{ide.Dir}, nil
	}
}

// spawnDetachedEditor 以后台分离进程启动本机编辑器，并在 350ms 窗口内探测即时崩溃或非零退出。
func spawnDetachedEditor(exe string, args []string) error {
	exe = strings.TrimSpace(exe)
	if exe == "" {
		return errors.New("未找到编辑器可执行文件路径")
	}
	cmd := exec.Command(exe, args...)
	if filepath.IsAbs(exe) {
		cmd.Dir = filepath.Dir(exe)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()
	timer := time.NewTimer(350 * time.Millisecond)
	defer timer.Stop()
	select {
	case waitErr := <-done:
		if waitErr != nil {
			return fmt.Errorf("启动后立即异常退出: %w", waitErr)
		}
		return nil
	case <-timer.C:
		return nil
	}
}

func normalizeEditorExeKey(exe string) string {
	clean := filepath.Clean(strings.TrimSpace(exe))
	if runtime.GOOS == "windows" {
		return strings.ToLower(clean)
	}
	return clean
}

func resolveWindowsNotepadPath() string {
	if sr := strings.TrimSpace(os.Getenv("SystemRoot")); sr != "" {
		cand := filepath.Join(sr, "System32", "notepad.exe")
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath("notepad.exe"); err == nil {
		return p
	}
	return "notepad.exe"
}

// detectLocalFileEditors 扫描当前系统环境中全部可用的本机编辑器，绝不强制锁定单一 IDE；Windows 始终内置记事本兜底选项。
func detectLocalFileEditors() []localEditorOption {
	var options []localEditorOption
	seenNoArgsExe := make(map[string]bool)

	if envKey, _, exe, extra := customEditorFromEnv(); envKey != "" {
		isTTY := isTerminalTTYEditor(exe)
		label := fmt.Sprintf("%s (环境变量 %s)", filepath.Base(exe), envKey)
		if isTTY {
			label += " [终端交互编辑器]"
		}
		options = append(options, localEditorOption{
			ID:    "env:" + strings.ToLower(envKey),
			Label: label,
			Exe:   exe,
			Args:  extra,
			IsTTY: isTTY,
		})
		if len(extra) == 0 {
			seenNoArgsExe[normalizeEditorExeKey(exe)] = true
		}
	}

	if hasLinuxGUIDisplay() {
		candidates := []struct {
			id   string
			name string
		}{
			{"vscode", projectVSCode},
			{"cursor", projectCursor},
			{"windsurf", projectWindsurf},
			{"trae", projectTrae},
			{"goland", projectGoLand},
			{"pycharm", projectPyCharm},
			{"idea", projectIDEA},
			{"notepad++", projectNotepadPP},
		}
		for _, c := range candidates {
			exe := findProjectEditor(c.name)
			if exe == "" {
				continue
			}
			key := normalizeEditorExeKey(exe)
			if seenNoArgsExe[key] {
				continue
			}
			seenNoArgsExe[key] = true
			options = append(options, localEditorOption{
				ID:    c.id,
				Label: c.name,
				Exe:   exe,
			})
		}
	}

	if runtime.GOOS == "linux" && hasLinuxGUIDisplay() {
		for _, bin := range []string{"gedit", "kate", "mousepad", "xed", "leafpad", "xdg-open"} {
			exe, err := exec.LookPath(bin)
			if err != nil {
				continue
			}
			key := normalizeEditorExeKey(exe)
			if seenNoArgsExe[key] {
				continue
			}
			seenNoArgsExe[key] = true
			label := bin
			if bin == "xdg-open" {
				label = "系统默认程序 (xdg-open)"
			}
			options = append(options, localEditorOption{
				ID:    "linux:" + bin,
				Label: label,
				Exe:   exe,
			})
		}
	}

	// 无论本地安装了多少 IDE，Windows 始终保留记事本作为最稳的系统兜底项
	if runtime.GOOS == "windows" {
		options = append(options, localEditorOption{
			ID:    localEditorNotepadID,
			Label: "记事本 (Windows Notepad · 系统兜底)",
			Exe:   resolveWindowsNotepadPath(),
		})
	}

	return options
}

func editorPrefPath(workDir string) string {
	dir := strings.TrimSpace(workDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, localEditorPrefFile)
}

func loadDefaultEditorPref(workDir string) editorPreference {
	p := editorPrefPath(workDir)
	if p == "" {
		return editorPreference{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return editorPreference{}
	}
	var pref editorPreference
	if err := json.Unmarshal(raw, &pref); err != nil {
		return editorPreference{}
	}
	pref.EditorID = strings.TrimSpace(pref.EditorID)
	pref.Label = strings.TrimSpace(pref.Label)
	pref.Exe = strings.TrimSpace(pref.Exe)
	if pref.EditorID == "" || pref.EditorID == localEditorManualID {
		return editorPreference{}
	}
	return pref
}

func saveDefaultEditorPref(workDir string, opt localEditorOption) error {
	p := editorPrefPath(workDir)
	if p == "" || opt.ID == "" || opt.ID == localEditorManualID {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(editorPreference{
		EditorID: opt.ID,
		Label:    opt.Label,
		Exe:      opt.Exe,
	}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(p), localEditorPrefFile+".tmp-*")
	if err != nil {
		return os.WriteFile(p, data, 0600)
	}
	tmpName := tmp.Name()
	if _, wErr := tmp.Write(data); wErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return wErr
	}
	_ = tmp.Chmod(0600)
	if cErr := tmp.Close(); cErr != nil {
		_ = os.Remove(tmpName)
		return cErr
	}
	if rErr := os.Rename(tmpName, p); rErr != nil {
		_ = os.Remove(tmpName)
		return os.WriteFile(p, data, 0600)
	}
	return nil
}

func clearDefaultEditorPref(workDir string) error {
	p := editorPrefPath(workDir)
	if p == "" {
		return nil
	}
	err := os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func launchLocalEditorOption(opt localEditorOption, filePath string) error {
	if opt.ID == localEditorManualID {
		return errors.New("当前选项仅提供手动编辑路径")
	}
	if opt.IsTTY {
		return errors.New("终端交互编辑器不能占用当前控制窗口标准输入")
	}
	exe := strings.TrimSpace(opt.Exe)
	if exe == "" {
		return errors.New("编辑器可执行文件路径为空")
	}
	if filepath.IsAbs(exe) || strings.ContainsAny(exe, `/\`) {
		info, err := os.Stat(exe)
		if err != nil || info.IsDir() {
			return fmt.Errorf("可执行文件不存在或不可访问: %s", exe)
		}
	} else {
		resolved, err := exec.LookPath(exe)
		if err != nil {
			return fmt.Errorf("系统 PATH 中找不到 %s: %w", exe, err)
		}
		exe = resolved
	}
	args := make([]string, 0, len(opt.Args)+1)
	args = append(args, opt.Args...)
	args = append(args, filePath)
	return spawnDetachedEditor(exe, args)
}

func findLocalEditorOption(options []localEditorOption, id string) (localEditorOption, bool) {
	for _, opt := range options {
		if opt.ID == id {
			return opt, true
		}
	}
	return localEditorOption{}, false
}

func printTTYEditorHint(opt localEditorOption, localFile string) {
	uiLine(style(cYellow, fmt.Sprintf("! 「%s」为终端交互编辑器，为避免与当前操控窗口快捷键冲突，请另开终端执行：", sanitizeSingleLine(opt.Label))))
	uiLine(style(cCyan, fmt.Sprintf("  %s %q", sanitizeSingleLine(opt.Exe), localFile)))
}

func maybeSaveDefaultEditorPref(ctx context.Context, workDir string, opt localEditorOption, saved *editorPreference, promptFn editorPromptFn) error {
	if strings.TrimSpace(workDir) == "" || opt.ID == "" || opt.ID == localEditorManualID || saved.EditorID == opt.ID {
		return nil
	}
	ans, err := promptFn(ctx, style(cDim, fmt.Sprintf("  是否将「%s」设为以后 edit 的默认编辑器？[y/N]: ", sanitizeSingleLine(opt.Label))))
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	ans = strings.TrimSpace(ans)
	if strings.EqualFold(ans, "y") || strings.EqualFold(ans, "yes") {
		if sErr := saveDefaultEditorPref(workDir, opt); sErr != nil {
			uiLine(style(cYellow, "  ⚠ 保存默认编辑器失败（不影响本次编辑）："+sanitizeSingleLine(sErr.Error())))
			return nil
		}
		saved.EditorID = opt.ID
		saved.Label = opt.Label
		saved.Exe = opt.Exe
		uiLine(style(cGreen, "  ✓ 已记住默认编辑器，后续 edit 将自动使用（随时可按 c 切换或取消默认）。"))
	}
	return nil
}

func renderLocalEditorMenu(localFile string, options []localEditorOption, saved editorPreference) {
	uiBlank()
	rows := []string{
		uiKV("本机副本", sanitizeSingleLine(localFile)),
	}
	if saved.EditorID != "" {
		defName := saved.Label
		if defName == "" {
			defName = saved.EditorID
		}
		rows = append(rows, uiKV("当前默认", style(cGreen, sanitizeSingleLine(defName))))
	} else {
		rows = append(rows, uiKV("探测结果", fmt.Sprintf("共发现 %d 个可用本机编辑器（支持设默认 · 记事本始终兜底）", len(options))))
	}
	uiCard("选择本机编辑器（单文件 edit）", cCyan, rows)
	uiBlank()
	for i, opt := range options {
		line := fmt.Sprintf("%d  %s", i+1, sanitizeSingleLine(opt.Label))
		if saved.EditorID != "" && opt.ID == saved.EditorID {
			line += "  " + badge(cGreen, "当前默认")
		}
		uiLine(line)
	}
	if len(options) == 0 {
		uiLine(style(cYellow, "（当前无图形桌面或环境变量编辑器，请选 0 并在另一个终端窗口直接编辑上述副本路径）"))
	}
	if saved.EditorID != "" {
		uiLine(style(cDim, "d  取消当前默认编辑器（以后每次 edit 都重新询问）"))
	}
	uiLine("0  仅显示本机文件路径（由我手动用其他工具打开）")
	uiBlank()
}

// selectAndOpenLocalFileEditor 按默认偏好（如有）或交互菜单自选本机编辑器；无论默认还是单次启动失败均立即重询绝不锁死。
func selectAndOpenLocalFileEditor(ctx context.Context, workDir, localFile string, forceAsk bool) (localEditorOption, bool, error) {
	return selectAndOpenLocalFileEditorWith(
		ctx,
		workDir,
		localFile,
		forceAsk,
		detectLocalFileEditors,
		launchLocalEditorOption,
		func(pCtx context.Context, prompt string) (string, error) {
			return term.Shared().Prompt(pCtx, prompt)
		},
	)
}

func reopenLocalFileEditor(ctx context.Context, workDir, localFile string, current localEditorOption) (localEditorOption, bool, error) {
	if current.ID == "" || current.ID == localEditorManualID {
		return selectAndOpenLocalFileEditor(ctx, workDir, localFile, true)
	}
	if current.IsTTY {
		printTTYEditorHint(current, localFile)
		return current, false, nil
	}
	if err := launchLocalEditorOption(current, localFile); err == nil {
		uiLine(style(cGreen, "✓ 已请求重新启动「"+sanitizeSingleLine(current.Label)+"」打开文件: "+sanitizeSingleLine(localFile)))
		return current, true, nil
	} else {
		uiLine(style(cRed, fmt.Sprintf("✗ 重新打开「%s」失败：%s", sanitizeSingleLine(current.Label), sanitizeSingleLine(err.Error()))))
		uiLine(style(cYellow, "请重新选择其他编辑器（或选记事本兜底）："))
		return selectAndOpenLocalFileEditor(ctx, workDir, localFile, true)
	}
}

func selectAndOpenLocalFileEditorWith(
	ctx context.Context,
	workDir, localFile string,
	forceAsk bool,
	detector func() []localEditorOption,
	launcher func(localEditorOption, string) error,
	promptFn editorPromptFn,
) (localEditorOption, bool, error) {
	options := detector()
	saved := loadDefaultEditorPref(workDir)

	if !forceAsk && saved.EditorID != "" {
		if defOpt, ok := findLocalEditorOption(options, saved.EditorID); ok {
			if defOpt.IsTTY {
				printTTYEditorHint(defOpt, localFile)
				uiLine(style(cDim, "  （当前为默认终端编辑器；编辑期间输入 c 可随时改选其他编辑器或记事本）"))
				return defOpt, false, nil
			}
			if err := launcher(defOpt, localFile); err == nil {
				uiLine(style(cGreen, fmt.Sprintf("✓ 已请求默认编辑器「%s」打开文件: %s", sanitizeSingleLine(defOpt.Label), sanitizeSingleLine(localFile))))
				uiLine(style(cDim, "  （如未弹窗可按 [o] 重试或 [c] 切换；也可取消默认）"))
				return defOpt, true, nil
			} else {
				uiLine(style(cRed, fmt.Sprintf("✗ 默认编辑器「%s」打开失败：%s", sanitizeSingleLine(defOpt.Label), sanitizeSingleLine(err.Error()))))
				uiLine(style(cYellow, "请重新选择其他编辑器（可选记事本兜底或按 d 取消默认）："))
			}
		} else {
			defName := saved.Label
			if defName == "" {
				defName = saved.EditorID
			}
			uiLine(style(cYellow, fmt.Sprintf("⚠ 默认编辑器「%s」在当前环境中未检测到（可能已卸载或路径变化），请重新选择：", sanitizeSingleLine(defName))))
		}
	}

	for {
		options = detector()
		renderLocalEditorMenu(localFile, options, saved)

		promptHint := style(cCyan+cBold, fmt.Sprintf("  › 请选择编辑器 [0-%d]: ", len(options)))
		if saved.EditorID != "" {
			promptHint = style(cCyan+cBold, fmt.Sprintf("  › 请选择编辑器 [0-%d / d取消默认]: ", len(options)))
		}

		for {
			raw, err := promptFn(ctx, promptHint)
			if err != nil {
				return localEditorOption{}, false, err
			}
			txt := strings.TrimSpace(raw)
			low := strings.ToLower(txt)
			if txt == "0" || low == "q" || low == "quit" {
				uiLine(style(cCyan, "本机副本路径: "+sanitizeSingleLine(localFile)))
				uiLine(style(cDim, "请使用你习惯的任意工具打开上述文件，保存后返回本窗口按回车或 w 回传。"))
				return localEditorOption{ID: localEditorManualID, Label: "手动编辑"}, false, nil
			}
			if saved.EditorID != "" && (low == "d" || low == "clear" || low == "reset") {
				if cErr := clearDefaultEditorPref(workDir); cErr != nil {
					uiLine(style(cYellow, "  ⚠ 清除默认编辑器文件失败："+sanitizeSingleLine(cErr.Error())))
				} else {
					saved = editorPreference{}
					uiLine(style(cGreen, "  ✓ 已取消默认编辑器，以后每次 edit 都将询问选择。"))
				}
				break
			}
			n, cErr := strconv.Atoi(txt)
			if cErr != nil || n < 1 || n > len(options) {
				if len(options) == 0 {
					uiLine(style(cYellow, "  请输入 0（仅显示文件路径手动编辑）"))
				} else {
					uiLine(style(cYellow, fmt.Sprintf("  请输入 1 ~ %d 之间的编号（0 仅显示路径）", len(options))))
				}
				continue
			}

			chosen := options[n-1]
			if chosen.IsTTY {
				printTTYEditorHint(chosen, localFile)
				if err := maybeSaveDefaultEditorPref(ctx, workDir, chosen, &saved, promptFn); err != nil {
					return chosen, false, err
				}
				return chosen, false, nil
			}
			if err := launcher(chosen, localFile); err != nil {
				uiLine(style(cRed, fmt.Sprintf("✗ 启动「%s」失败：%s", sanitizeSingleLine(chosen.Label), sanitizeSingleLine(err.Error()))))
				uiLine(style(cYellow, "请重新选择其他编辑器（Windows 可选记事本兜底，或选 0 手动打开）："))
				break
			}
			uiLine(style(cGreen, fmt.Sprintf("✓ 已请求启动「%s」打开文件: %s（未弹窗可按 [o] 重试或 [c] 切换）", sanitizeSingleLine(chosen.Label), sanitizeSingleLine(localFile))))
			if err := maybeSaveDefaultEditorPref(ctx, workDir, chosen, &saved, promptFn); err != nil {
				return chosen, true, err
			}
			return chosen, true, nil
		}
	}
}

func findProjectEditor(editor string) string {
	spec, ok := editorSpecs[editor]
	if !ok {
		return ""
	}
	commands := spec.commands
	if runtime.GOOS == "windows" && spec.jbExeWin != "" {
		commands = append([]string{spec.jbExeWin}, commands...)
	}

	for _, name := range commands {
		exe, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if runtime.GOOS != "windows" || strings.EqualFold(filepath.Ext(exe), ".exe") {
			return exe
		}
		// VS Code / Cursor / Windsurf / Trae 在 PATH 里常是 bin/*.cmd 包装器，优先定位上层 GUI .exe 避免闪黑框
		if spec.winGUIExe != "" {
			guiCand := filepath.Join(filepath.Dir(exe), "..", spec.winGUIExe)
			if resolved, rErr := exec.LookPath(guiCand); rErr == nil {
				return resolved
			}
			// Cursor 等部分版本位于 resources\app\bin\cursor.cmd -> ..\..\..\Cursor.exe
			guiDeep := filepath.Join(filepath.Dir(exe), "..", "..", "..", spec.winGUIExe)
			if resolved, rErr := exec.LookPath(guiDeep); rErr == nil {
				return resolved
			}
		}
		return exe
	}

	if runtime.GOOS == "windows" {
		var roots []string
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			roots = append(roots, filepath.Join(localApp, "Programs"))
		}
		for _, envKey := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if pf := strings.TrimSpace(os.Getenv(envKey)); pf != "" {
				roots = append(roots, pf)
			}
		}
		for _, root := range roots {
			if !filepath.IsAbs(root) {
				continue
			}
			for _, rel := range spec.winRelPaths {
				if exe, err := exec.LookPath(filepath.Join(root, rel)); err == nil {
					return exe
				}
			}
			if spec.jbExeWin != "" {
				for _, prefix := range spec.jbAppNames {
					if exe := findProjectIDEAInstall(root, prefix, spec.jbExeWin); exe != "" {
						return exe
					}
					if exe := findProjectIDEAInstall(filepath.Join(root, "JetBrains"), prefix, spec.jbExeWin); exe != "" {
						return exe
					}
				}
			}
		}
		// 扫描 JetBrains Toolbox 脚本与常见用户安装路径
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			if spec.jbExeWin != "" {
				stem := strings.TrimSuffix(spec.jbExeWin, "64.exe")
				for _, cand := range []string{
					filepath.Join(localApp, "JetBrains", "Toolbox", "scripts", stem+".cmd"),
					filepath.Join(localApp, "JetBrains", "Toolbox", "scripts", spec.jbExeWin),
				} {
					if info, err := os.Stat(cand); err == nil && !info.IsDir() {
						return cand
					}
				}
			}
		}
		if len(spec.winRegExes) > 0 {
			if regHit := findWindowsAppPathsRegistry(spec.winRegExes...); regHit != "" {
				return regHit
			}
		}
	}

	if runtime.GOOS == "linux" {
		home, _ := os.UserHomeDir()
		var extraCandidates []string
		extraCandidates = append(extraCandidates, spec.linuxBins...)
		if home != "" {
			for _, cmd := range spec.commands {
				extraCandidates = append(extraCandidates,
					filepath.Join(home, ".local", "bin", cmd),
					filepath.Join(home, ".local", "share", "JetBrains", "Toolbox", "scripts", cmd),
				)
			}
		}
		for _, cand := range extraCandidates {
			if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0111 != 0 {
				return cand
			}
		}
		if spec.jbExeLinux != "" {
			if home != "" {
				apps := filepath.Join(home, ".local", "share", "JetBrains", "Toolbox", "apps")
				for _, prefix := range spec.jbAppNames {
					if exe := findProjectIDEAInstall(apps, prefix, spec.jbExeLinux); exe != "" {
						return exe
					}
				}
			}
			for _, prefix := range spec.jbAppNames {
				if exe := findProjectIDEAInstall("/opt", prefix, spec.jbExeLinux+".sh"); exe != "" {
					return exe
				}
			}
		}
	}
	return ""
}

func findWindowsAppPathsRegistry(exeNames ...string) string {
	regExe := "reg.exe"
	if sr := strings.TrimSpace(os.Getenv("SystemRoot")); sr != "" {
		regExe = filepath.Join(sr, "System32", "reg.exe")
	}
	for _, exeName := range exeNames {
		for _, hive := range []string{"HKCU", "HKLM"} {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			keyPath := hive + `\Software\Microsoft\Windows\CurrentVersion\App Paths\` + exeName
			out, err := exec.CommandContext(ctx, regExe, "query", keyPath, "/ve").Output()
			cancel()
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(out), "\n") {
				idx := strings.Index(line, "REG_SZ")
				if idx < 0 {
					continue
				}
				val := strings.TrimSpace(line[idx+len("REG_SZ"):])
				val = strings.Trim(val, `"'`)
				if val != "" {
					if info, sErr := os.Stat(val); sErr == nil && !info.IsDir() {
						return val
					}
				}
			}
		}
	}
	return ""
}

func findProjectIDEAInstall(root, prefix, program string) string {
	entries, _ := os.ReadDir(root)
	for i := len(entries) - 1; i >= 0; i-- {
		name := entries[i].Name()
		if strings.HasPrefix(strings.ToLower(name), prefix) {
			if exe, err := exec.LookPath(filepath.Join(root, name, "bin", program)); err == nil {
				return exe
			}
		}
	}
	return ""
}
