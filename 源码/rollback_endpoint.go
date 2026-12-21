package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func isDestructiveAncestorAction(action string) bool {
	switch action {
	case "fs.delete", "fs.move":
		return true
	default:
		return false
	}
}

var errAssistWorkDirProtected = errors.New("禁止访问或修改被操控端本地运行目录 assist-local")

func (b *FSBox) checkRollbackPaths(paths []string) error {
	return b.checkRollbackPathsForAction("", paths)
}

func (b *FSBox) protectedBaseDir() (string, error) {
	if b == nil || b.rollbackWorkDir == "" {
		return "", nil
	}
	if !b.fullAccess {
		return resolveRollbackPath(b.rollbackWorkDir)
	}
	return resolveRollbackPath(filepath.Join(b.rollbackWorkDir, "rollback"))
}

func (b *FSBox) checkRollbackPathsForAction(action string, paths []string) error {
	if b == nil || b.rollbackWorkDir == "" {
		return nil
	}
	protected, err := b.protectedBaseDir()
	if err != nil || protected == "" {
		return err
	}
	checkAncestor := b.rollback != nil || action == "" || isDestructiveAncestorAction(action)
	for _, target := range paths {
		root, closeRoot, _, _, absolute, virtualRoot, err := b.resolveRoot(target)
		if closeRoot {
			_ = root.Close()
		}
		if err != nil {
			return err
		}
		if virtualRoot {
			return errors.New("请选择具体磁盘或目录")
		}
		actual, err := resolveRollbackPath(absolute)
		if err != nil {
			return err
		}
		if containsRollbackPath(protected, actual) || (checkAncestor && containsRollbackPath(actual, protected)) {
			if !b.fullAccess {
				return errAssistWorkDirProtected
			}
			return errors.New("该操作会影响 B 端的回滚存档")
		}
	}
	return nil
}

// isBlockedAssistWorkDir 判断单目录沙箱下的宿主机路径是否指向或位于 B 端自身工作目录 assist-local 内。
func (b *FSBox) isBlockedAssistWorkDir(hostPath string) bool {
	if b == nil || b.fullAccess || b.rollbackWorkDir == "" || hostPath == "" {
		return false
	}
	workAbs, err := resolveRollbackPath(b.rollbackWorkDir)
	if err != nil {
		return false
	}
	actual, err := resolveRollbackPath(hostPath)
	if err != nil {
		return false
	}
	return containsRollbackPath(workAbs, actual)
}

// isAncestorOfAssistWorkDir 判断单目录沙箱下的宿主机路径是否为 B 端 assist-local 的父级/祖先目录。
func (b *FSBox) isAncestorOfAssistWorkDir(hostPath string) bool {
	if b == nil || b.fullAccess || b.rollbackWorkDir == "" || hostPath == "" {
		return false
	}
	workAbs, err := resolveRollbackPath(b.rollbackWorkDir)
	if err != nil {
		return false
	}
	actual, err := resolveRollbackPath(hostPath)
	if err != nil {
		return false
	}
	return !containsRollbackPath(workAbs, actual) && containsRollbackPath(actual, workAbs)
}

// isProtectedRollbackTarget 判断给定宿主机绝对路径是否命中受保护运行目录（单目录沙箱保护整个 assist-local，全盘保护 assist-local/rollback）。
func (b *FSBox) isProtectedRollbackTarget(hostPath string) bool {
	if b == nil || b.rollbackWorkDir == "" || hostPath == "" {
		return false
	}
	if !b.fullAccess {
		return b.isBlockedAssistWorkDir(hostPath)
	}
	protected, err := resolveRollbackPath(filepath.Join(b.rollbackWorkDir, "rollback"))
	if err != nil {
		return false
	}
	actual, err := resolveRollbackPath(hostPath)
	if err != nil {
		return false
	}
	return containsRollbackPath(protected, actual)
}

// isWorkDirRoot 判断给定宿主机目录是否为当前 assist-local 运行目录本身（遍历/打包时自动跳过以防泄露回滚存档或捆绑工具链）。
func (b *FSBox) isWorkDirRoot(hostPath string) bool {
	if b == nil || b.rollbackWorkDir == "" || hostPath == "" {
		return false
	}
	workAbs, err := resolveRollbackPath(b.rollbackWorkDir)
	if err != nil {
		return false
	}
	actual, err := resolveRollbackPath(hostPath)
	if err != nil {
		return false
	}
	return containsRollbackPath(workAbs, actual) && containsRollbackPath(actual, workAbs)
}

func containsRollbackPath(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// resolveRollbackPath resolves existing symlinks even if the tail of the path is new.
func resolveRollbackPath(name string) (string, error) {
	var missing []string
	for {
		actual, err := filepath.EvalSymlinks(name)
		if err == nil {
			for i := len(missing) - 1; i >= 0; i-- {
				actual = filepath.Join(actual, missing[i])
			}
			return filepath.Abs(actual)
		}
		if !errors.Is(err, os.ErrNotExist) || filepath.Dir(name) == name {
			return "", err
		}
		missing = append(missing, filepath.Base(name))
		name = filepath.Dir(name)
	}
}

func (b *FSBox) mutateWithRollback(action string, paths []string, mutate func() error) error {
	if err := b.checkRollbackPathsForAction(action, paths); err != nil {
		return err
	}
	if b.rollback != nil {
		return b.rollback.applyWithAbort(b.abortDone(), action, paths, mutate)
	}
	if b.fullBackup != nil {
		return b.fullBackup.ApplyMutation(b.abortDone(), action, paths, mutate)
	}
	return mutate()
}

// commitStagedRollbackUpload publishes a verified upload only after its target is journaled.
// Upload data stays outside the authorized tree until this callback starts, and multi-GB staging copy runs outside exclusive treeMu.Lock().
func (b *FSBox) commitStagedRollbackUpload(ctx context.Context, sessionDone <-chan struct{}, job *activeReceiveJob, digest string) (info os.FileInfo, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	err = b.mutateWithRollback("transfer.commit", []string{job.destVirtPath}, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.treeMu.Lock()
		parentErr := checkProjectParents(job.root, job.relFinal, job.targetSHA == "" || job.targetSHA == transferTargetMissing)
		b.treeMu.Unlock()
		if parentErr != nil {
			return parentErr
		}

		source, err := os.Open(job.externalPart)
		if err != nil {
			return err
		}
		defer source.Close()

		tmp := filepath.Join(filepath.Dir(job.relFinal), ".assist-rollback-upload-"+rand.Text())
		file, err := job.root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer job.root.Remove(tmp)

		hash := sha256.New()
		input := downloadHashReader{
			ctx:         ctx,
			sessionDone: sessionDone,
			abortCh:     job.abortCh,
			closeCh:     b.abortDone(),
			source:      io.LimitReader(source, job.fileSize+1),
		}
		n, copyErr := io.Copy(io.MultiWriter(file, hash), input)
		var syncErr error
		if copyErr == nil {
			syncErr = file.Sync()
		}
		if err := errors.Join(copyErr, syncErr, file.Close()); err != nil {
			return err
		}
		if n != job.fileSize || hex.EncodeToString(hash.Sum(nil)) != digest {
			return errors.New("上传暂存文件在提交前已改变")
		}

		b.treeMu.Lock()
		defer b.treeMu.Unlock()

		if err := checkProjectParents(job.root, job.relFinal, false); err != nil {
			return err
		}
		if job.targetSHA != "" {
			info, err = commitProjectFile(ctx, sessionDone, job.root, tmp, job.relFinal, job.fileMode, job.targetSHA, digest)
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-sessionDone:
			return errors.New("会话已断开，取消文件提交")
		case <-b.abortDone():
			return errTransferAborted
		default:
		}
		if err := job.root.Chmod(tmp, job.fileMode); err != nil {
			return err
		}
		if err := job.root.Rename(tmp, job.relFinal); err != nil {
			return err
		}
		info, _ = job.root.Lstat(job.relFinal)
		return nil
	})
	return info, err
}
