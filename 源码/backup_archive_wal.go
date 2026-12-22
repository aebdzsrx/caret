package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

const archiveWALName = "full_state.wal"

type archiveIntent struct {
	Seq     uint64          `json:"seq"`
	Changes []archiveChange `json:"changes"`
}

type archiveChange struct {
	Entry  fullBackupEntry `json:"entry"`
	Before fullFileSnap    `json:"before"`
	After  fullFileSnap    `json:"after"`
}

func (s *fullBackupSession) startArchive() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := filepath.Join(s.dir, archiveWALName)
	if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if s.state.ArchiveSeq != s.archiveSeq {
		return errors.New("上一次归档仍有未完成的恢复日志，请结束会话后检查恢复点")
	}
	if err := s.persistLocked(); err != nil {
		return err
	}
	return os.Remove(name)
}

// beforeArchivePublish journals only this pathname and its previously missing
// ancestors. No full-map serialization occurs in the extraction loop.
func (s *fullBackupSession) beforeArchivePublish(abort <-chan struct{}, host string, after fullFileSnap) (*archiveIntent, error) {
	resolved, err := resolveRollbackPath(host)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.baselineHostPathLocked(abort, resolved, filepath.ToSlash(host), false, false, nil, nil); err != nil {
		return nil, err
	}
	intent := archiveIntent{Seq: s.archiveSeq + 1}
	for p := resolved; p != filepath.Dir(p); p = filepath.Dir(p) {
		key := canonicalFullBackupKey(p)
		entry := s.state.Entries[key]
		if p == resolved {
			if entry == nil {
				return nil, fmt.Errorf("归档覆盖前未能留底 %s", host)
			}
			before, err := inspectCurrentHostSnap(abort, p, "", math.MaxInt64)
			if err != nil {
				return nil, err
			}
			if before.Existed && !before.IsDir && !validTransferSHA(before.SHA) {
				return nil, fmt.Errorf("归档覆盖前未能验证当前文件 %s", host)
			}
			intent.Changes = append(intent.Changes, archiveChange{Entry: *entry, Before: before, After: after})
			continue
		}
		if !after.IsDir || entry == nil || entry.Baseline.Existed {
			break
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			break
		}
		intent.Changes = append(intent.Changes, archiveChange{Entry: *entry, After: fullFileSnap{Existed: true, IsDir: true}})
	}
	if err := syncRollbackDirectory(s.originals); err != nil {
		return nil, err
	}
	name := filepath.Join(s.dir, archiveWALName)
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		if err := syncRollbackDirectory(s.dir); err != nil {
			_ = f.Close()
			return nil, err
		}
	} else if errors.Is(err, os.ErrExist) {
		f, err = os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0600)
	}
	if err != nil {
		return nil, err
	}
	writeErr := json.NewEncoder(f).Encode(intent)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return nil, fmt.Errorf("保存归档写前日志失败，未覆盖 %s：%w", host, err)
	}
	s.archiveSeq = intent.Seq
	return &intent, nil
}

func (s *fullBackupSession) afterArchivePublish(intent archiveIntent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range intent.Changes {
		entry := s.state.Entries[c.Entry.Key]
		entry.LastKnown, entry.Touched = c.After, true
	}
	s.state.ArchiveSeq = intent.Seq
}

func applyArchiveIntent(st *fullBackupPersistedState, intent archiveIntent) error {
	if st.Entries == nil {
		st.Entries = make(map[string]*fullBackupEntry)
	}
	if st.StoredDigests == nil {
		st.StoredDigests = make(map[string]int64)
	}
	for _, c := range intent.Changes {
		e := c.Entry
		if e.Key == "" || !filepath.IsAbs(e.HostPath) || e.Key != canonicalFullBackupKey(e.HostPath) {
			return errors.New("归档写前日志含有无效路径记录")
		}
		cur, err := inspectCurrentHostSnap(nil, e.HostPath, "", math.MaxInt64)
		if err != nil {
			return fmt.Errorf("检查归档日志中的 %s：%w", e.VirtPath, err)
		}
		// Prefer a content hash for files. If neither side matches, retain the
		// intended result so ordinary rollback's conflict precheck stops safely.
		e.LastKnown = c.After
		if snapsContentMatch(cur, c.Before) {
			e.LastKnown = c.Before
		}
		e.Touched = true
		st.Entries[e.Key] = &e
		if digest := e.Baseline.SHA; validTransferSHA(digest) {
			if _, exists := st.StoredDigests[digest]; !exists {
				st.StoredDigests[digest] = e.Baseline.Size
				st.BackupBytes += e.Baseline.Size
			}
		}
	}
	st.ArchiveSeq = intent.Seq
	return nil
}

func readFullBackupState(dir string) (fullBackupPersistedState, error) {
	st, err := readRollbackJSON[fullBackupPersistedState](filepath.Join(dir, "full_state.json"))
	if err != nil {
		return st, err
	}
	f, err := os.Open(filepath.Join(dir, archiveWALName))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer f.Close()

	// Only the last intent per pathname can describe what is on disk now.
	latest := make(map[string]archiveChange)
	seq := st.ArchiveSeq
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if err == io.EOF {
			break
		} // a torn final line was never a publishable intent
		if err != nil {
			return st, err
		}
		var intent archiveIntent
		if err := json.Unmarshal(line, &intent); err != nil {
			return st, fmt.Errorf("归档写前日志损坏：%w", err)
		}
		if intent.Seq <= st.ArchiveSeq {
			continue
		}
		if intent.Seq != seq+1 || len(intent.Changes) == 0 {
			return st, errors.New("归档写前日志序号不连续")
		}
		seq = intent.Seq
		for _, c := range intent.Changes {
			latest[c.Entry.Key] = c
		}
	}
	if len(latest) == 0 {
		return st, nil
	}
	batch := archiveIntent{Seq: seq, Changes: make([]archiveChange, 0, len(latest))}
	for _, c := range latest {
		batch.Changes = append(batch.Changes, c)
	}
	err = applyArchiveIntent(&st, batch)
	return st, err
}
