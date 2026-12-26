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
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"remoteassist/internal/term"
)

type syncSourceItem struct {
	RelPath   string
	LocalPath string
	Size      int64
	ModTime   int64
	Mode      uint32
	LocalSHA  string
}

type syncSourceScan struct {
	InputPath       string
	IsDir           bool
	WrapRoot        bool
	Items           []syncSourceItem
	TotalBytes      int64
	SkippedSymlinks int
	SkippedJunk     int
}

func scanSyncSource(ctx context.Context, inputPath string, wrapRoot bool) (*syncSourceScan, error) {
	cleaned := CleanUserPath(inputPath)
	if cleaned == "" {
		return nil, errors.New("路径不能为空")
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return nil, err
	}
	linfo, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("不支持直接发送符号链接，请指定真实文件或文件夹")
	}

	scan := &syncSourceScan{
		InputPath: abs,
		IsDir:     linfo.IsDir(),
		WrapRoot:  wrapRoot,
	}
	if !linfo.IsDir() {
		if !linfo.Mode().IsRegular() {
			return nil, errors.New("待发送目标必须是普通文件或文件夹")
		}
		base := filepath.Base(abs)
		if err := validateProjectPath(base); err != nil {
			return nil, err
		}
		scan.Items = []syncSourceItem{{
			RelPath:   base,
			LocalPath: abs,
			Size:      linfo.Size(),
			ModTime:   linfo.ModTime().UTC().Unix(),
			Mode:      uint32(linfo.Mode().Perm()),
		}}
		scan.TotalBytes = linfo.Size()
		return scan, nil
	}

	outer := filepath.Base(abs)
	if wrapRoot {
		if err := validateProjectPath(outer); err != nil {
			return nil, fmt.Errorf("外层文件夹名称无法跨平台同步：%w", err)
		}
	}

	seenFolded := make(map[string]string)
	walkErr := filepath.WalkDir(abs, func(cur string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if cur == abs {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			scan.SkippedSymlinks++
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if isSyncIgnoredJunkName(d.Name()) {
			scan.SkippedJunk++
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}

		relNative, err := filepath.Rel(abs, cur)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(relNative)
		if wrapRoot {
			relSlash = path.Join(outer, relSlash)
		}
		if err := validateProjectPath(relSlash); err != nil {
			return err
		}

		folded := strings.ToLower(relSlash)
		if prev, exists := seenFolded[folded]; exists && prev != relSlash {
			return fmt.Errorf("待发送文件夹存在仅大小写不同的重名文件（%s 与 %s），在 Windows 接收端会互相冲突，请先重命名后再发送", prev, relSlash)
		}
		seenFolded[folded] = relSlash

		info, err := d.Info()
		if err != nil {
			return err
		}
		scan.Items = append(scan.Items, syncSourceItem{
			RelPath:   relSlash,
			LocalPath: cur,
			Size:      info.Size(),
			ModTime:   info.ModTime().UTC().Unix(),
			Mode:      uint32(info.Mode().Perm()),
		})
		scan.TotalBytes += info.Size()
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if len(scan.Items) == 0 {
		return nil, errors.New("待发送文件夹内没有可同步的常规文件")
	}
	slices.SortFunc(scan.Items, func(a, b syncSourceItem) int {
		return strings.Compare(a.RelPath, b.RelPath)
	})
	return scan, nil
}

func promptSyncWrapRoot(ctx context.Context, folderPath string) (wrapRoot bool, canceled bool, err error) {
	base := sanitizeSingleLine(filepath.Base(folderPath))
	uiBlank()
	uiLine(style(cBold, "请选择文件夹落点方式（直接回车默认选 1）："))
	uiLine(fmt.Sprintf("  %s  内容直接同步到接收目录  %s", style(cBold+cCyan, "1"), style(cDim, "("+base+"/文件 → <接收目录>/文件)")))
	uiLine(fmt.Sprintf("  %s  保留外层文件夹名放入    %s", style(cBold+cCyan, "2"), style(cDim, "("+base+"/文件 → <接收目录>/"+base+"/文件)")))
	uiLine(fmt.Sprintf("  %s  返回上一级", style(cDim, "0")))
	con := term.Shared()
	for {
		raw, pErr := con.Prompt(ctx, style(cCyan+cBold, "  › 请选择 [默认1 / 2 / 0]: "))
		if pErr != nil {
			return false, false, pErr
		}
		txt := strings.TrimSpace(raw)
		switch strings.ToLower(txt) {
		case "", "1":
			return false, false, nil
		case "2":
			return true, false, nil
		case "0", "exit", "q":
			return false, true, nil
		default:
			uiLine(style(cYellow, "请输入 1、2 或直接回车默认 1（输入 0 返回）"))
		}
	}
}

func confirmLargeSyncSize(ctx context.Context, totalBytes int64) (bool, error) {
	if totalBytes <= syncMaxTotalRecommend {
		return true, nil
	}
	uiBlank()
	uiCard("大体积同步提醒", cYellow, []string{
		fmt.Sprintf("待发送文件总体积为 %s，超过推荐的 5 GiB 弱网单次同步阈值。", style(cBold+cYellow, FormatBytes(totalBytes))),
		"专线支持断网重连与断点续传，但在高丢包弱网下耗时可能较长。",
	})
	n, err := promptChoice(ctx, []string{
		"1  继续传输",
		"0  取消返回",
	}, 1)
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

func callSyncRPCWithReconnect(
	ctx context.Context,
	ref *SessionRef,
	method string,
	arg any,
	reply any,
	timeout time.Duration,
	onNote func(string),
) error {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		sess, _, sErr := ref.AcquireForTransfer(ctx, attempt)
		if sErr != nil {
			if ctx.Err() != nil || errors.Is(sErr, ErrTransferReconnectDenied) || errors.Is(sErr, errUploadReconnectUnavailable) {
				return sErr
			}
			if onNote != nil {
				onNote(fmt.Sprintf("重连失败（%v），正在重试...", sErr))
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1200 * time.Millisecond):
			}
			continue
		}
		if !sess.PeerHasCap(CapSyncManifestV1) {
			return errors.New("对端版本不支持增量同步协议")
		}
		err := sess.CallContext(ctx, method, arg, reply, timeout, nil)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if !uploadRPCNeedsReconnect(sess, err) {
			return err
		}
		go sess.ForceClose(fmt.Errorf("同步链路中断重连：%w", err))
		if onNote != nil {
			onNote(fmt.Sprintf("检测到弱网抖动或链路中断（%v），正在自动重连...", err))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1200 * time.Millisecond):
		}
	}
}

type syncPlannedItem struct {
	Source syncSourceItem
	Plan   SyncPlanItem
	Policy string
}

type syncPreflightResult struct {
	Scan          *syncSourceScan
	Items         []syncPlannedItem
	NewItems      []*syncPlannedItem
	SkippedItems  []*syncPlannedItem
	DiffItems     []*syncPlannedItem
	TypeConflicts []*syncPlannedItem
	SimilarItems  []*syncPlannedItem
	LongPathCount int
	SavedBytes    int64
	NewBytes      int64
}

func computeLocalFileSampleAndSHA(ctx context.Context, item *syncSourceItem, needFull bool) (sampleHex string, fullHex string, err error) {
	f, err := os.Open(item.LocalPath)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", "", errors.New("本地待发文件不可用")
	}
	if st.Size() != item.Size {
		item.Size = st.Size()
		item.ModTime = st.ModTime().UTC().Unix()
	}
	if item.Size > 128*1024 {
		sampleHex, err = computeSyncContentSampleHash(f, item.Size)
		if err != nil {
			return "", "", err
		}
		if !needFull {
			return sampleHex, "", nil
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", "", err
		}
	}
	if item.LocalSHA != "" {
		return sampleHex, item.LocalSHA, nil
	}
	reader := io.LimitReader(f, item.Size)
	if item.Size >= 8<<20 {
		reader = withHashProgress(reader, item.Size, "比对本机 SHA-256: "+filepath.Base(item.RelPath), uiLine)
	}
	fullHex, err = hashDownloadFile(ctx, nil, reader)
	if err != nil {
		return "", "", err
	}
	item.LocalSHA = fullHex
	return sampleHex, fullHex, nil
}

func runSyncPreflight(ctx context.Context, ref *SessionRef, scan *syncSourceScan, onNote func(string)) (*syncPreflightResult, error) {
	if scan == nil || len(scan.Items) == 0 {
		return nil, errors.New("同步清单为空")
	}

	planned := make([]syncPlannedItem, len(scan.Items))
	for i, it := range scan.Items {
		planned[i] = syncPlannedItem{Source: it}
	}

	uiLine(fmt.Sprintf("正在向接收端预检清单（共 %d 个文件，%s）…", len(scan.Items), FormatBytes(scan.TotalBytes)))
	for start := 0; start < len(scan.Items); start += syncPlanBatchLimit {
		end := min(start+syncPlanBatchLimit, len(scan.Items))
		batch := make([]SyncPlanEntryReq, 0, end-start)
		for i := start; i < end; i++ {
			it := scan.Items[i]
			batch = append(batch, SyncPlanEntryReq{
				RelPath: it.RelPath,
				Size:    it.Size,
				ModTime: it.ModTime,
				Mode:    it.Mode,
			})
		}
		var rep SyncPlanReply
		if err := callSyncRPCWithReconnect(ctx, ref, "transfer.sync_plan", SyncPlanReq{Items: batch}, &rep, 60*time.Second, onNote); err != nil {
			return nil, fmt.Errorf("清单元数据核对失败：%w", err)
		}
		if len(rep.Items) != len(batch) {
			return nil, errors.New("接收端返回的预检结果数量不匹配")
		}
		for idx, res := range rep.Items {
			planned[start+idx].Plan = res
		}
	}

	var needHashIndices []int
	for i := range planned {
		if planned[i].Plan.Status == SyncStatusNeedHash {
			needHashIndices = append(needHashIndices, i)
		}
	}

	if len(needHashIndices) > 0 {
		uiLine(fmt.Sprintf("发现 %d 个同大小重名文件，正在核对内容哈希…", len(needHashIndices)))
		for pos, idx := range needHashIndices {
			p := &planned[idx]
			needFull := p.Source.Size <= 128*1024
			sampleHex, fullHex, err := computeLocalFileSampleAndSHA(ctx, &p.Source, needFull)
			if err != nil {
				return nil, fmt.Errorf("计算本地文件指纹失败（%s）：%w", p.Source.RelPath, err)
			}

			var rep SyncHashReply
			hErr := callSyncRPCWithReconnect(ctx, ref, "transfer.sync_hash", SyncHashReq{
				RelPath:          p.Source.RelPath,
				ExpectedSize:     p.Source.Size,
				QuickFingerprint: sampleHex,
				FullSHA256:       fullHex,
			}, &rep, downloadHashTimeout(p.Source.Size)+30*time.Second, onNote)
			if hErr != nil {
				return nil, fmt.Errorf("比对文件 %s 失败：%w", p.Source.RelPath, hErr)
			}

			if rep.Status == SyncStatusNeedHash {
				if len(needHashIndices) > 1 && p.Source.Size >= 1<<20 {
					uiLine(style(cDim, fmt.Sprintf("  · [%d/%d] 抽样一致，核验全量 SHA-256: %s", pos+1, len(needHashIndices), sanitizeSingleLine(p.Source.RelPath))))
				}
				_, fullHex, err = computeLocalFileSampleAndSHA(ctx, &p.Source, true)
				if err != nil {
					return nil, fmt.Errorf("计算全量 SHA-256 失败（%s）：%w", p.Source.RelPath, err)
				}
				hErr = callSyncRPCWithReconnect(ctx, ref, "transfer.sync_hash", SyncHashReq{
					RelPath:          p.Source.RelPath,
					ExpectedSize:     p.Source.Size,
					QuickFingerprint: sampleHex,
					FullSHA256:       fullHex,
				}, &rep, downloadHashTimeout(p.Source.Size)+30*time.Second, onNote)
				if hErr != nil {
					return nil, fmt.Errorf("全量核对文件 %s 失败：%w", p.Source.RelPath, hErr)
				}
			}

			p.Plan.Status = rep.Status
			p.Plan.Reason = rep.Reason
		}
	}

	res := &syncPreflightResult{
		Scan:  scan,
		Items: planned,
	}
	for i := range res.Items {
		it := &res.Items[i]
		if it.Plan.LongPathWarn {
			res.LongPathCount++
		}
		if len(it.Plan.SimilarMatches) > 0 {
			res.SimilarItems = append(res.SimilarItems, it)
		}
		switch it.Plan.Status {
		case SyncStatusNew:
			res.NewItems = append(res.NewItems, it)
			res.NewBytes += it.Source.Size
		case SyncStatusIdentical:
			res.SkippedItems = append(res.SkippedItems, it)
			res.SavedBytes += it.Source.Size
		case SyncStatusConflictDiff:
			res.DiffItems = append(res.DiffItems, it)
		case SyncStatusTypeConflict:
			res.TypeConflicts = append(res.TypeConflicts, it)
		}
	}
	return res, nil
}

func formatSyncTimeShort(unixSec int64) string {
	if unixSec <= 0 {
		return "--"
	}
	return time.Unix(unixSec, 0).Local().Format("01-02 15:04")
}

func renderSyncSummaryCard(pre *syncPreflightResult) {
	rows := []string{
		uiKV("待发来源", sanitizeSingleLine(pre.Scan.InputPath)),
		uiKV("新增待传", style(cGreen+cBold, fmt.Sprintf("%d 个文件（%s）", len(pre.NewItems), FormatBytes(pre.NewBytes)))),
		uiKV("同内容跳过", fmt.Sprintf("%d 个文件（已省 %s 流量）", len(pre.SkippedItems), FormatBytes(pre.SavedBytes))),
	}
	if len(pre.DiffItems) == 0 {
		rows = append(rows, uiKV("重名改动", style(cGreen, "0 个（无重名冲突）")))
	} else {
		rows = append(rows, uiKV("重名改动", style(cYellow+cBold, fmt.Sprintf("%d 个需要确认覆盖或跳过：", len(pre.DiffItems)))))
		limit := min(len(pre.DiffItems), 20)
		for i := 0; i < limit; i++ {
			it := pre.DiffItems[i]
			line := fmt.Sprintf("  · %s | 对端 %s·%s → 本机 %s·%s",
				sanitizeSingleLine(it.Source.RelPath),
				FormatBytes(it.Plan.RemoteSize), formatSyncTimeShort(it.Plan.RemoteModTime),
				FormatBytes(it.Source.Size), formatSyncTimeShort(it.Source.ModTime),
			)
			if isSensitiveConfigFile(it.Source.RelPath) {
				line += " " + style(cYellow+cBold, "[配置/数据库防手滑提醒]")
			}
			if it.Plan.CaseMismatch && it.Plan.RemoteDiskName != "" {
				line += " " + style(cCyan, "[磁盘名:"+sanitizeSingleLine(it.Plan.RemoteDiskName)+"]")
			}
			rows = append(rows, line)
		}
		if len(pre.DiffItems) > limit {
			rows = append(rows, style(cDim, fmt.Sprintf("  … 其余 %d 个重名改动项已省略", len(pre.DiffItems)-limit)))
		}
	}

	if len(pre.TypeConflicts) > 0 {
		rows = append(rows, uiKV("类型冲突", style(cRed, fmt.Sprintf("%d 个文件/目录类型冲突（将自动跳过）：", len(pre.TypeConflicts)))))
		limit := min(len(pre.TypeConflicts), 8)
		for i := 0; i < limit; i++ {
			tc := pre.TypeConflicts[i]
			rows = append(rows, fmt.Sprintf("  · %s (%s)", sanitizeSingleLine(tc.Source.RelPath), sanitizeSingleLine(tc.Plan.Reason)))
		}
	}

	if len(pre.SimilarItems) > 0 {
		rows = append(rows, uiKV("相似文件名", style(cCyan+cBold, fmt.Sprintf("目标目录检测到 %d 组相似文件名，请核对：", len(pre.SimilarItems)))))
		limit := min(len(pre.SimilarItems), 12)
		for i := 0; i < limit; i++ {
			it := pre.SimilarItems[i]
			var parts []string
			for _, m := range it.Plan.SimilarMatches {
				parts = append(parts, fmt.Sprintf("%s (%s, %s, %s)",
					sanitizeSingleLine(m.Name), FormatBytes(m.Size), formatSyncTimeShort(m.ModTime), formatSimilarReasonLabel(m.Reason)))
			}
			rows = append(rows, fmt.Sprintf("  · %s ↔ %s", sanitizeSingleLine(it.Source.RelPath), strings.Join(parts, "；")))
		}
		if len(pre.SimilarItems) > limit {
			rows = append(rows, style(cDim, fmt.Sprintf("  … 其余 %d 组相似文件名已省略", len(pre.SimilarItems)-limit)))
		}
	}

	if pre.LongPathCount > 0 {
		rows = append(rows, uiKV("长路径提示", style(cYellow, fmt.Sprintf("%d 个路径在接收端接近 Windows 260 字符阈值，建议接收方选较短目录", pre.LongPathCount))))
	}
	if pre.Scan.SkippedSymlinks > 0 || pre.Scan.SkippedJunk > 0 {
		rows = append(rows, uiKV("自动过滤", style(cDim, fmt.Sprintf("跳过 %d 个软链接、%d 个临时/系统垃圾文件", pre.Scan.SkippedSymlinks, pre.Scan.SkippedJunk))))
	}

	uiBlank()
	color := cCyan
	if len(pre.DiffItems) > 0 {
		color = cYellow
	} else if len(pre.SimilarItems) == 0 {
		color = cGreen
	}
	uiCard("增量同步预检对账摘要", color, rows)
}

func promptSyncDecisions(ctx context.Context, pre *syncPreflightResult) (proceed bool, err error) {
	renderSyncSummaryCard(pre)

	for _, it := range pre.NewItems {
		it.Policy = SyncPolicyCreateOnly
	}

	if len(pre.NewItems) == 0 && len(pre.DiffItems) == 0 {
		if len(pre.TypeConflicts) > 0 {
			uiLine(style(cYellow, "当前无可传输文件（存在文件/目录类型冲突已跳过）。"))
		} else {
			uiLine(style(cGreen+cBold, "✓ 所有文件均与接收端完全一致，无需重复传输。"))
		}
		return false, nil
	}

	if len(pre.DiffItems) == 0 {
		if len(pre.SimilarItems) == 0 {
			uiLine(style(cGreen, "✓ 没有重名或相似冲突文件，直接把所有待传文件全放进去…"))
			return true, nil
		}
		raw, pErr := term.Shared().Prompt(ctx, style(cCyan+cBold, "  › 目标目录存在上述相似文件名，按 [回车] 继续全放进去，输入 0 取消: "))
		if pErr != nil {
			return false, pErr
		}
		t := strings.TrimSpace(strings.ToLower(raw))
		if t == "0" || t == "n" || t == "exit" || t == "q" {
			return false, nil
		}
		return true, nil
	}

	n, err := promptChoice(ctx, []string{
		style(cBold+cYellow, "1") + "  全部覆盖（覆前备份可回滚）",
		style(cBold+cCyan, "2") + "  全部跳过重名（只放新文件）",
		style(cBold+cBlue, "3") + "  逐个确认 [y/n/a/s]",
		style(cDim, "0") + "  取消传输",
	}, 3)
	if err != nil || n == 0 {
		return false, err
	}

	switch n {
	case 1:
		for _, it := range pre.DiffItems {
			it.Policy = SyncPolicyOverwriteBackup
		}
		return true, nil
	case 2:
		for _, it := range pre.DiffItems {
			it.Policy = "skip"
		}
		if len(pre.NewItems) == 0 {
			uiLine("已跳过全部重名文件，且没有新增文件需要发送。")
			return false, nil
		}
		return true, nil
	case 3:
		con := term.Shared()
		restPolicy := ""
		for idx, it := range pre.DiffItems {
			if restPolicy != "" {
				it.Policy = restPolicy
				continue
			}
			warn := ""
			if isSensitiveConfigFile(it.Source.RelPath) {
				warn = " " + style(cYellow+cBold, "[配置/数据库文件!]")
			}
			uiLine(fmt.Sprintf("[%d/%d] %s%s", idx+1, len(pre.DiffItems), style(cBold, sanitizeSingleLine(it.Source.RelPath)), warn))
			uiLine(fmt.Sprintf("      对端: %s · %s  →  本机: %s · %s",
				FormatBytes(it.Plan.RemoteSize), formatSyncTimeShort(it.Plan.RemoteModTime),
				FormatBytes(it.Source.Size), formatSyncTimeShort(it.Source.ModTime)))
			if len(it.Plan.SimilarMatches) > 0 {
				var names []string
				for _, m := range it.Plan.SimilarMatches {
					names = append(names, fmt.Sprintf("%s(%s)", sanitizeSingleLine(m.Name), formatSimilarReasonLabel(m.Reason)))
				}
				uiLine(style(cCyan, "      相似兄弟: "+strings.Join(names, ", ")))
			}
			for {
				raw, pErr := con.Prompt(ctx, style(cCyan+cBold, "      › [y]覆盖 / [n]跳过 / [a]余下全覆盖 / [s]余下全跳过 / [0]取消: "))
				if pErr != nil {
					return false, pErr
				}
				switch strings.ToLower(strings.TrimSpace(raw)) {
				case "y", "yes":
					it.Policy = SyncPolicyOverwriteBackup
				case "n", "no":
					it.Policy = "skip"
				case "a", "all":
					it.Policy = SyncPolicyOverwriteBackup
					restPolicy = SyncPolicyOverwriteBackup
				case "s", "skip":
					it.Policy = "skip"
					restPolicy = "skip"
				case "0", "q", "exit":
					return false, nil
				default:
					uiLine(style(cYellow, "      请输入 y / n / a / s 或 0"))
					continue
				}
				break
			}
		}
		hasWork := len(pre.NewItems) > 0
		if !hasWork {
			for _, it := range pre.DiffItems {
				if it.Policy == SyncPolicyOverwriteBackup {
					hasWork = true
					break
				}
			}
		}
		if !hasWork {
			uiLine("没有需要传输或覆盖的文件，已结束。")
			return false, nil
		}
		return true, nil
	}
	return false, nil
}

func buildSyncIDAndApproveReq(pre *syncPreflightResult) (string, SyncApproveReq) {
	sigHasher := sha256.New()
	idHasher := sha256.New()
	_, _ = fmt.Fprintf(idHasher, "%s|%v|", pre.Scan.InputPath, pre.Scan.WrapRoot)

	var overwrites []SyncApproveFileItem
	var similarNotes []SyncApproveSimilarNote
	for _, it := range pre.Items {
		_, _ = fmt.Fprintf(idHasher, "%s|%d|%d\n", it.Source.RelPath, it.Source.Size, it.Source.ModTime)
		_, _ = fmt.Fprintf(sigHasher, "%s|%d|%s\n", it.Source.RelPath, it.Source.Size, it.Policy)
		if it.Policy == SyncPolicyOverwriteBackup || it.Policy == SyncPolicyOverwrite {
			overwrites = append(overwrites, SyncApproveFileItem{
				RelPath:       it.Source.RelPath,
				Size:          it.Source.Size,
				SHA256:        it.Source.LocalSHA,
				Policy:        it.Policy,
				RemoteSize:    it.Plan.RemoteSize,
				RemoteModTime: it.Plan.RemoteModTime,
				CaseMismatch:  it.Plan.CaseMismatch,
			})
		}
		if len(it.Plan.SimilarMatches) > 0 && (it.Policy == SyncPolicyCreateOnly || it.Policy == SyncPolicyOverwriteBackup || it.Policy == SyncPolicyOverwrite) {
			similarNotes = append(similarNotes, SyncApproveSimilarNote{
				RelPath: it.Source.RelPath,
				Matches: it.Plan.SimilarMatches,
			})
		}
	}
	policySig := hex.EncodeToString(sigHasher.Sum(nil))[:24]
	_, _ = sigHasher.Write([]byte(policySig))
	_, _ = idHasher.Write([]byte(policySig))
	syncID := "sync-" + hex.EncodeToString(idHasher.Sum(nil))[:16]

	req := SyncApproveReq{
		SyncID:          syncID,
		PolicySignature: policySig,
		NewCount:        len(pre.NewItems),
		NewBytes:        pre.NewBytes,
		SkippedCount:    len(pre.SkippedItems),
		OverwriteFiles:  overwrites,
		SimilarNotes:    similarNotes,
	}
	return syncID, req
}

type persistedSyncItem struct {
	RelPath     string `json:"rel_path"`
	LocalPath   string `json:"local_path"`
	Size        int64  `json:"size"`
	ModTime     int64  `json:"mod_time"`
	Mode        uint32 `json:"mode,omitempty"`
	SHA         string `json:"sha256,omitempty"`
	Policy      string `json:"policy"`
	Done        bool   `json:"done"`
	VerifiedSHA string `json:"verified_sha,omitempty"`
	BackupPath  string `json:"backup_path,omitempty"`
	LastError   string `json:"last_error,omitempty"`
}

type persistedSyncTask struct {
	SyncID          string              `json:"sync_id"`
	SourcePath      string              `json:"source_path"`
	WrapRoot        bool                `json:"wrap_root"`
	PolicySignature string              `json:"policy_signature"`
	Approved        bool                `json:"approved"`
	ApproveMode     string              `json:"approve_mode"`
	RollbackID      string              `json:"rollback_id,omitempty"`
	CreatedAt       time.Time           `json:"created_at"`
	UpdatedAt       time.Time           `json:"updated_at"`
	Finished        bool                `json:"finished"`
	Items           []persistedSyncItem `json:"items"`
}

func syncTaskFilePath(workDir, syncID string) string {
	if strings.TrimSpace(workDir) == "" || syncID == "" {
		return ""
	}
	return filepath.Join(workDir, "sync-tasks", syncID+".json")
}

func saveSyncTaskState(path string, task *persistedSyncTask) {
	if path == "" || task == nil {
		return
	}
	task.UpdatedAt = time.Now().UTC()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return
	}
	data, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".sync-task-*")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err == nil {
		_ = os.Rename(tmp.Name(), path)
	}
}

func loadSyncTaskState(path string) (*persistedSyncTask, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var task persistedSyncTask
	if err := json.Unmarshal(raw, &task); err != nil {
		return nil, err
	}
	return &task, nil
}

func runSyncTransfer(ctx context.Context, cfg RuntimePaths, audit *AuditLogger, ref *SessionRef, scan *syncSourceScan) error {
	t0 := time.Now()
	noteFn := func(msg string) {
		fmt.Println()
		uiLine(style(cYellow, "⚠ "+sanitizeSingleLine(msg)))
	}

	pre, err := runSyncPreflight(ctx, ref, scan, noteFn)
	if err != nil {
		return err
	}
	proceed, err := promptSyncDecisions(ctx, pre)
	if err != nil || !proceed {
		return err
	}

	syncID, approveReq := buildSyncIDAndApproveReq(pre)
	if len(approveReq.OverwriteFiles) > 0 {
		uiLine("等待接收方确认覆盖操作…")
	}
	var approveRep SyncApproveReply
	if err := callSyncRPCWithReconnect(ctx, ref, "transfer.sync_approve", approveReq, &approveRep, 130*time.Second, noteFn); err != nil {
		return fmt.Errorf("同步审批失败：%w", err)
	}
	if !approveRep.Approved || approveRep.Mode == "rejected" {
		msg := approveRep.Reason
		if msg == "" {
			msg = "接收方拒绝了本次文件同步请求"
		}
		uiLine(style(cRed, "✗ "+sanitizeSingleLine(msg)))
		return nil
	}
	if approveRep.Mode == "new_only" {
		skippedOverwrite := 0
		for _, it := range pre.DiffItems {
			if it.Policy == SyncPolicyOverwriteBackup || it.Policy == SyncPolicyOverwrite {
				it.Policy = "skip"
				skippedOverwrite++
			}
		}
		if skippedOverwrite > 0 {
			uiLine(style(cCyan, fmt.Sprintf("接收方选择仅接收新文件，已自动跳过 %d 个重名文件。", skippedOverwrite)))
		}
	}

	task := &persistedSyncTask{
		SyncID:          syncID,
		SourcePath:      scan.InputPath,
		WrapRoot:        scan.WrapRoot,
		PolicySignature: approveReq.PolicySignature,
		Approved:        true,
		ApproveMode:     approveRep.Mode,
		RollbackID:      approveRep.RollbackID,
		CreatedAt:       time.Now().UTC(),
		Items:           make([]persistedSyncItem, 0, len(pre.Items)),
	}
	preSkipped := len(pre.TypeConflicts)
	for _, it := range pre.Items {
		pol := it.Policy
		done := false
		if it.Plan.Status == SyncStatusIdentical {
			pol = "identical"
			done = true
			preSkipped++
		} else if pol == "skip" {
			done = true
			preSkipped++
		} else if it.Plan.Status == SyncStatusTypeConflict {
			pol = "type_conflict"
			done = true
		}
		task.Items = append(task.Items, persistedSyncItem{
			RelPath:   it.Source.RelPath,
			LocalPath: it.Source.LocalPath,
			Size:      it.Source.Size,
			ModTime:   it.Source.ModTime,
			Mode:      it.Source.Mode,
			SHA:       it.Source.LocalSHA,
			Policy:    pol,
			Done:      done,
		})
	}
	taskPath := syncTaskFilePath(cfg.WorkDir, syncID)
	saveSyncTaskState(taskPath, task)

	if audit != nil {
		audit.Record("Sender", "sync_start", scan.InputPath, fmt.Sprintf("sync_id=%s files=%d", syncID, len(task.Items)), true, nil)
	}

	stats, execErr := executeSyncTaskItems(ctx, audit, ref, task, taskPath, preSkipped, time.Time{}, true, noteFn)
	if execErr != nil {
		if audit != nil {
			audit.Record("Sender", "sync_failed", scan.InputPath, execErr.Error(), false, nil)
		}
		return execErr
	}

	cost := time.Since(t0).Round(100 * time.Millisecond)
	var finishRep SyncFinishReply
	_ = callSyncRPCWithReconnect(ctx, ref, "transfer.sync_finish", SyncFinishReq{
		SyncID:       syncID,
		AddedCount:   stats.AddedCount,
		UpdatedCount: stats.UpdatedCount,
		SkippedCount: stats.SkippedCount,
		FailedCount:  stats.FailedCount,
		TotalBytes:   stats.TransferredBytes,
	}, &finishRep, 15*time.Second, noteFn)

	rbID := finishRep.RollbackID
	if rbID == "" {
		rbID = approveRep.RollbackID
	}
	task.Finished = stats.FailedCount == 0 && !stats.Aborted
	saveSyncTaskState(taskPath, task)

	if audit != nil {
		audit.Record("Sender", "sync_done", scan.InputPath,
			fmt.Sprintf("sync_id=%s added=%d updated=%d skipped=%d failed=%d bytes=%d cost=%s",
				syncID, stats.AddedCount, stats.UpdatedCount, stats.SkippedCount, stats.FailedCount, stats.TransferredBytes, cost),
			stats.FailedCount == 0 && !stats.Aborted, nil)
	}

	renderSyncFinalReport(stats, pre.SavedBytes, cost, rbID)
	return nil
}

type syncExecStats struct {
	AddedCount       int
	UpdatedCount     int
	SkippedCount     int
	FailedCount      int
	TransferredBytes int64
	Aborted          bool
	Failures         []string
}

func promptLockedFileAction(ctx context.Context, relPath, errMsg string) (string, error) {
	fmt.Println()
	uiLine(style(cYellow+cBold, "⚠ 目标文件正被其他程序占用，暂时无法落盘："+sanitizeSingleLine(relPath)))
	uiLine(style(cDim, "  详情："+sanitizeSingleLine(errMsg)))
	uiLine("  （已接收校验的分块断点已保留在接收端，关闭占用软件后按 r 可直接秒级落盘）")
	con := term.Shared()
	for {
		raw, err := con.Prompt(ctx, style(cCyan+cBold, "  › 请选择 [r]重试 / [s]跳过继续剩余文件 / [a]中止: "))
		if err != nil {
			return "", err
		}
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "r", "retry":
			return "r", nil
		case "s", "skip":
			return "s", nil
		case "a", "abort", "0", "q", "exit":
			return "a", nil
		default:
			uiLine(style(cYellow, "  请输入 r（重试）、s（跳过）或 a（中止）"))
		}
	}
}

func buildSmallBatchItemReq(it *persistedSyncItem) (SmallBatchItemReq, error) {
	f, err := os.Open(it.LocalPath)
	if err != nil {
		return SmallBatchItemReq{}, fmt.Errorf("无法打开本地文件 %s：%w", it.RelPath, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return SmallBatchItemReq{}, fmt.Errorf("本地文件不可用：%s", it.RelPath)
	}
	if st.Size() != it.Size {
		return SmallBatchItemReq{}, fmt.Errorf("本地文件 %s 在预检后大小发生变化", it.RelPath)
	}
	raw, err := io.ReadAll(io.LimitReader(f, syncSmallFileMaxBytes+1))
	if err != nil {
		return SmallBatchItemReq{}, err
	}
	if int64(len(raw)) != it.Size {
		return SmallBatchItemReq{}, fmt.Errorf("读取文件 %s 长度不符", it.RelPath)
	}
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])
	if it.SHA != "" && !stringsEqualFoldHex(it.SHA, shaHex) {
		return SmallBatchItemReq{}, fmt.Errorf("本地文件 %s 内容在预检后发生变化", it.RelPath)
	}
	it.SHA = shaHex
	wireData, compressed := maybeCompressBlock(raw, isLikelyCompressedExt(it.RelPath))
	return SmallBatchItemReq{
		RelPath:        it.RelPath,
		Size:           it.Size,
		Mode:           it.Mode,
		SHA256:         shaHex,
		ConflictPolicy: it.Policy,
		Compressed:     compressed,
		Data:           wireData,
	}, nil
}

func executeSyncTaskItems(
	ctx context.Context,
	audit *AuditLogger,
	ref *SessionRef,
	task *persistedSyncTask,
	taskPath string,
	initialSkipped int,
	leaseUntil time.Time,
	interactiveLockedPrompt bool,
	onNote func(string),
) (syncExecStats, error) {
	stats := syncExecStats{SkippedCount: initialSkipped}

	var smallIndices []int
	var largeIndices []int
	for i := range task.Items {
		it := &task.Items[i]
		if it.Done || (it.Policy != SyncPolicyCreateOnly && it.Policy != SyncPolicyOverwriteBackup && it.Policy != SyncPolicyOverwrite) {
			continue
		}
		if it.Size <= syncSmallFileMaxBytes {
			smallIndices = append(smallIndices, i)
		} else {
			largeIndices = append(largeIndices, i)
		}
	}

	markDone := func(it *persistedSyncItem, verifiedSHA, backupPath string) {
		it.Done = true
		it.VerifiedSHA = verifiedSHA
		it.BackupPath = backupPath
		it.LastError = ""
		if it.Policy == SyncPolicyCreateOnly {
			stats.AddedCount++
		} else {
			stats.UpdatedCount++
		}
		stats.TransferredBytes += it.Size
	}

	var lockedSmallIndices []int

	// 轨道 1：<= 256 KiB 小文件聚合批传（单批 <= 16 个、<= 1 MiB）
	if len(smallIndices) > 0 {
		uiLine(fmt.Sprintf("正在批量同步 %d 个小文件（<= 256 KiB 快速批传通道）…", len(smallIndices)))
		pos := 0
		batchDone := 0
		for pos < len(smallIndices) && !stats.Aborted {
			var reqItems []SmallBatchItemReq
			var batchIdx []int
			var rawSum int64

			for pos < len(smallIndices) && len(reqItems) < syncSmallBatchMaxCount {
				idx := smallIndices[pos]
				it := &task.Items[idx]
				if rawSum+it.Size > syncSmallBatchMaxBytes && len(reqItems) > 0 {
					break
				}
				reqItem, rErr := buildSmallBatchItemReq(it)
				if rErr != nil {
					it.LastError = rErr.Error()
					stats.FailedCount++
					stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, rErr.Error()))
					pos++
					continue
				}
				reqItems = append(reqItems, reqItem)
				batchIdx = append(batchIdx, idx)
				rawSum += it.Size
				pos++
			}
			if len(reqItems) == 0 {
				continue
			}

			var rep SmallBatchReply
			err := callSyncRPCWithReconnect(ctx, ref, "transfer.small_batch", SmallBatchReq{
				SyncID: task.SyncID,
				Items:  reqItems,
			}, &rep, 60*time.Second, onNote)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, ErrTransferReconnectDenied) {
					return stats, err
				}
				for _, idx := range batchIdx {
					it := &task.Items[idx]
					it.LastError = err.Error()
					stats.FailedCount++
					stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, err.Error()))
				}
				saveSyncTaskState(taskPath, task)
				continue
			}

			resMap := make(map[string]SmallBatchItemResult, len(rep.Results))
			for _, r := range rep.Results {
				resMap[r.RelPath] = r
			}
			for i, idx := range batchIdx {
				it := &task.Items[idx]
				r, ok := resMap[it.RelPath]
				if !ok {
					r = SmallBatchItemResult{RelPath: it.RelPath, Error: "未收到该文件的落盘回执"}
				}
				switch {
				case r.OK:
					markDone(it, reqItems[i].SHA256, r.BackupPath)
					batchDone++
				case r.Skipped:
					it.Done = true
					it.LastError = r.Error
					stats.SkippedCount++
				case r.Locked || strings.HasPrefix(r.Error, fileLockedErrPrefix):
					it.LastError = r.Error
					lockedSmallIndices = append(lockedSmallIndices, idx)
				default:
					it.LastError = r.Error
					stats.FailedCount++
					stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, r.Error))
				}
			}
			saveSyncTaskState(taskPath, task)
			uiLine(style(cDim, fmt.Sprintf("  · 小文件批传进度：%d / %d", batchDone, len(smallIndices))))
		}
	}

	// 处理小文件遇到的 FILE_LOCKED
	for _, idx := range lockedSmallIndices {
		if stats.Aborted {
			break
		}
		it := &task.Items[idx]
		if !interactiveLockedPrompt {
			return stats, fmt.Errorf("%s%s", fileLockedErrPrefix, it.RelPath)
		}
		for {
			act, aErr := promptLockedFileAction(ctx, it.RelPath, it.LastError)
			if aErr != nil {
				return stats, aErr
			}
			if act == "a" {
				stats.Aborted = true
				stats.FailedCount++
				stats.Failures = append(stats.Failures, it.RelPath+": 目标被占用，用户中止")
				break
			}
			if act == "s" {
				it.Done = true
				stats.SkippedCount++
				stats.Failures = append(stats.Failures, it.RelPath+": 目标被占用（已跳过）")
				break
			}
			reqItem, rErr := buildSmallBatchItemReq(it)
			if rErr != nil {
				it.LastError = rErr.Error()
				stats.FailedCount++
				stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, rErr.Error()))
				break
			}
			var rep SmallBatchReply
			err := callSyncRPCWithReconnect(ctx, ref, "transfer.small_batch", SmallBatchReq{
				SyncID: task.SyncID,
				Items:  []SmallBatchItemReq{reqItem},
			}, &rep, 60*time.Second, onNote)
			if err != nil {
				if ctx.Err() != nil {
					return stats, err
				}
				it.LastError = err.Error()
				continue
			}
			if len(rep.Results) == 1 && rep.Results[0].OK {
				markDone(it, reqItem.SHA256, rep.Results[0].BackupPath)
				uiLine(style(cGreen, "  ✓ 重试落盘成功："+sanitizeSingleLine(it.RelPath)))
				break
			}
			if len(rep.Results) == 1 {
				r := rep.Results[0]
				if r.Skipped {
					it.Done = true
					stats.SkippedCount++
					break
				}
				if r.Locked || strings.HasPrefix(r.Error, fileLockedErrPrefix) {
					it.LastError = r.Error
					continue
				}
				it.LastError = r.Error
				stats.FailedCount++
				stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, r.Error))
				break
			}
			break
		}
		saveSyncTaskState(taskPath, task)
	}

	// 轨道 2：> 256 KiB 大文件走 SendFileWithOptions（AIMD 并发滑窗 + 位图断点续传 + 整文件校验）
	if len(largeIndices) > 0 && !stats.Aborted {
		uiLine(fmt.Sprintf("正在同步 %d 个大文件（> 256 KiB 并发断点续传通道）…", len(largeIndices)))
		for pos, idx := range largeIndices {
			if stats.Aborted || ctx.Err() != nil {
				break
			}
			it := &task.Items[idx]
			uiLine(style(cCyan, fmt.Sprintf("  [%d/%d] %s（%s）", pos+1, len(largeIndices), sanitizeSingleLine(it.RelPath), FormatBytes(it.Size))))

			progress := renderProgressBar
			if !leaseUntil.IsZero() {
				progress = func(p TransferProgress) { p.LeaseUntil = leaseUntil; renderProgressBar(p) }
			}
			if runtime.GOOS == "linux" {
				var mu sync.Mutex
				var last time.Time
				progress = func(p TransferProgress) {
					mu.Lock()
					defer mu.Unlock()
					if p.Stage != "" {
						uiLine(sanitizeSingleLine(p.Stage))
						last = time.Now()
						return
					}
					if time.Since(last) < 3*time.Second {
						return
					}
					last = time.Now()
					line := transferLine("发送 "+p.FileName, p.AckedBytes, p.TotalBytes, p.SpeedBps)
					if !leaseUntil.IsZero() {
						line += " · 托管至 " + leaseUntil.Local().Format("15:04:05")
					}
					uiLine(line)
				}
			}

			for {
				res, err := SendFileWithOptions(ctx, ref.AcquireForTransfer, it.LocalPath, SendFileOptions{
					RemoteDestPath:   it.RelPath,
					ExpectedLocalSHA: it.SHA,
					SyncID:           task.SyncID,
					ConflictPolicy:   it.Policy,
				}, progress, onNote)
				if runtime.GOOS != "linux" {
					fmt.Println()
				}
				if err == nil {
					markDone(it, res.VerifiedSHA, res.BackupPath)
					saveSyncTaskState(taskPath, task)
					break
				}
				if ctx.Err() != nil || errors.Is(err, ErrTransferReconnectDenied) {
					saveSyncTaskState(taskPath, task)
					return stats, err
				}
				if isFileLockedError(err) || strings.Contains(err.Error(), fileLockedErrPrefix) {
					it.LastError = err.Error()
					if !interactiveLockedPrompt {
						saveSyncTaskState(taskPath, task)
						return stats, err
					}
					act, aErr := promptLockedFileAction(ctx, it.RelPath, err.Error())
					if aErr != nil {
						saveSyncTaskState(taskPath, task)
						return stats, aErr
					}
					if act == "r" {
						continue
					}
					if act == "s" {
						it.Done = true
						stats.SkippedCount++
						stats.Failures = append(stats.Failures, it.RelPath+": 目标被占用（已跳过）")
						saveSyncTaskState(taskPath, task)
						break
					}
					stats.Aborted = true
					stats.FailedCount++
					stats.Failures = append(stats.Failures, it.RelPath+": 目标被占用，用户中止")
					saveSyncTaskState(taskPath, task)
					break
				}

				if strings.Contains(err.Error(), "目标文件已存在，已按不覆盖策略跳过") {
					it.Done = true
					it.LastError = err.Error()
					stats.SkippedCount++
					saveSyncTaskState(taskPath, task)
					break
				}

				it.LastError = err.Error()
				stats.FailedCount++
				stats.Failures = append(stats.Failures, fmt.Sprintf("%s: %s", it.RelPath, err.Error()))
				saveSyncTaskState(taskPath, task)

				if !interactiveLockedPrompt && !isNonRetryableTransferErr(err) {
					return stats, err
				}
				if strings.Contains(err.Error(), "空间不足") || strings.Contains(err.Error(), "磁盘写入失败") || strings.Contains(err.Error(), "磁盘同步失败") {
					stats.Aborted = true
				}
				break
			}
		}
	}

	_ = audit
	return stats, nil
}

func renderSyncFinalReport(stats syncExecStats, savedBytes int64, cost time.Duration, rollbackID string) {
	title := "弱网增量同步 & SHA-256 核验完成"
	color := cGreen
	shaLabel := style(cGreen+cBold, "100% 校验通过")
	if stats.Aborted || stats.FailedCount > 0 {
		title = "弱网增量同步已结束（存在未完成项）"
		color = cYellow
		shaLabel = style(cYellow, "已完成文件均已通过 SHA-256 核验")
	}
	rows := []string{
		uiKV("传输统计", fmt.Sprintf("新增 %d · 覆盖 %d · 跳过 %d · 失败 %d", stats.AddedCount, stats.UpdatedCount, stats.SkippedCount, stats.FailedCount)),
		uiKV("实际传送", fmt.Sprintf("%s（同内容免传节省 %s · 总耗时 %s）", FormatBytes(stats.TransferredBytes), FormatBytes(savedBytes), cost)),
		uiKV("完整性", shaLabel),
	}
	if rollbackID != "" {
		rows = append(rows, uiKV("回滚保护", style(cCyan, "对端已生成回滚会话 "+rollbackID+"（主菜单选 4 可一键还原）")))
	}
	if len(stats.Failures) > 0 {
		rows = append(rows, uiKV("异常明细", style(cRed, fmt.Sprintf("共 %d 项未落盘：", len(stats.Failures)))))
		limit := min(len(stats.Failures), 10)
		for i := 0; i < limit; i++ {
			rows = append(rows, "  · "+sanitizeSingleLine(stats.Failures[i]))
		}
	}
	uiBlank()
	uiCard(title, color, rows)
}
