package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const projectManifestName = "baseline.json"

type projectSnapshot struct {
	RemoteDir string            `json:"remote_dir"`
	PeerID    string            `json:"peer_id"`
	Files     map[string]string `json:"files"`
}

type projectChange struct {
	Path      string
	OldSHA256 string
	NewSHA256 string
}

func loadProjectSnapshot(rootDir string) (*projectSnapshot, error) {
	data, err := os.ReadFile(filepath.Join(rootDir, projectManifestName))
	if err != nil {
		return nil, err
	}
	var snapshot projectSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, err
	}
	if snapshot.RemoteDir == "" || snapshot.PeerID == "" || snapshot.Files == nil {
		return nil, errors.New("项目基准记录不完整")
	}
	for name, digest := range snapshot.Files {
		if err := validateProjectPath(name); err != nil {
			return nil, err
		}
		if decoded, err := hex.DecodeString(digest); err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("项目基准中的 SHA-256 无效：%q", name)
		}
		snapshot.Files[name] = strings.ToLower(digest)
	}
	return &snapshot, nil
}

func (snapshot *projectSnapshot) save(rootDir string) error {
	tmp, err := os.CreateTemp(rootDir, ".baseline-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	encodeErr := json.NewEncoder(tmp).Encode(snapshot)
	if err := errors.Join(encodeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(rootDir, projectManifestName))
}

func (snapshot *projectSnapshot) seed(ctx context.Context, projectDir string) error {
	files, err := scanProjectFiles(ctx, projectDir, nil)
	if err != nil {
		return err
	}
	snapshot.Files = files
	return nil
}

func (snapshot *projectSnapshot) changes(ctx context.Context, projectDir string) ([]projectChange, error) {
	current, err := scanProjectFiles(ctx, projectDir, snapshot.Files)
	if err != nil {
		return nil, err
	}

	caseNames := make(map[string]string, len(snapshot.Files))
	for name := range snapshot.Files {
		caseNames[strings.ToLower(name)] = name
	}
	var changes []projectChange
	for name, digest := range current {
		old := snapshot.Files[name]
		if old == "" {
			folded := strings.ToLower(name)
			if other, exists := caseNames[folded]; exists && other != name {
				return nil, fmt.Errorf("路径 %q 与 %q 仅大小写不同。请先改用不同的名称", name, other)
			}
			caseNames[folded] = name
		}
		if old != digest {
			changes = append(changes, projectChange{Path: name, OldSHA256: old, NewSHA256: digest})
		}
	}
	for name, digest := range snapshot.Files {
		if _, exists := current[name]; !exists {
			changes = append(changes, projectChange{Path: name, OldSHA256: digest})
		}
	}
	slices.SortFunc(changes, func(a, b projectChange) int { return strings.Compare(a.Path, b.Path) })
	return changes, nil
}

func scanProjectFiles(ctx context.Context, projectDir string, baseline map[string]string) (map[string]string, error) {
	info, err := os.Lstat(projectDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("本地项目副本须为普通目录")
	}
	root, err := os.OpenRoot(projectDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	// 保留基准中已有的 IDE 配置，并跳过仅在本机生成的目录及其文件。
	knownDirs := make(map[string]struct{})
	for name := range baseline {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if _, known := knownDirs[parent]; known {
				break
			}
			knownDirs[parent] = struct{}{}
		}
	}
	hasher := sha256.New()
	buffer := make([]byte, 32*1024)
	var digest [sha256.Size]byte
	files := make(map[string]string, len(baseline))
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			return nil
		}

		base := entry.Name()
		_, trackedFile := baseline[name]
		_, trackedDir := knownDirs[name]
		if strings.EqualFold(base, ".git") {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entry.IsDir() && !trackedDir && isProjectIgnoredDirName(base) {
			return fs.SkipDir
		}
		if baseline != nil && !trackedFile && !trackedDir && projectLocalMetadata(name) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if err := validateProjectPath(name); err != nil {
			return err
		}
		if (trackedDir && !entry.IsDir()) || (trackedFile && !entry.Type().IsRegular()) {
			return fmt.Errorf("已跟踪路径 %q 的文件类型已改变。请先恢复其文件或目录类型", name)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		file, err := root.Open(filepath.FromSlash(name))
		if err != nil {
			return err
		}
		hasher.Reset()
		_, hashErr := io.CopyBuffer(hasher, downloadHashReader{ctx: ctx, source: file}, buffer)
		if err := errors.Join(hashErr, file.Close()); err != nil {
			return fmt.Errorf("读取项目文件 %q 失败：%w", name, err)
		}
		files[name] = hex.EncodeToString(hasher.Sum(digest[:0]))
		return nil
	})
	return files, err
}

func isProjectIgnoredDirName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case ".git", "node_modules", ".venv", "venv", "__pycache__",
		".pytest_cache", ".mypy_cache", ".ruff_cache",
		".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache",
		".gradle", ".dart_tool", "dist", "target":
		return true
	}
	return strings.HasPrefix(lower, "cmake-build-")
}

func projectLocalMetadata(name string) bool {
	for dir := name; dir != "."; dir = path.Dir(dir) {
		base := strings.ToLower(path.Base(dir))
		switch base {
		case ".idea", ".vscode", ".gradle", "cmakefiles":
			return true
		}
		if strings.HasPrefix(base, "cmake-build-") {
			return true
		}
	}
	return false
}

func validateProjectPath(name string) error {
	normalized, rootPath, err := sanitizeTarEntryPath(name)
	if err == nil && !rootPath && normalized == name {
		for part := range strings.SplitSeq(name, "/") {
			if !validProjectPathPart(part) {
				return fmt.Errorf("路径 %q 含有 Windows 不支持的名称 %q", name, part)
			}
		}
		return nil
	}
	return fmt.Errorf("项目文件路径无法跨平台传输：%q", name)
}

func validProjectPathPart(part string) bool {
	if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
		strings.ContainsAny(part, `<>:"\|?*`) || strings.IndexFunc(part, func(r rune) bool { return r < ' ' }) >= 0 {
		return false
	}
	stem, _, _ := strings.Cut(part, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT") {
		switch stem[3:] {
		case "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³":
			return false
		}
	}
	return true
}
