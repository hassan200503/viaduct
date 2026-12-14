package relay

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/hassan200503/viaduct/internal/proto"
)

// presenceRecord is one node's persisted dashboard diagnostics: when it was
// last seen connected, its last self-report, and its last failed reachability
// attempt. Persisting these across relay restarts keeps an enrolled device
// from regressing to "never seen" every time the relay is redeployed.
type presenceRecord struct {
	LastSeen    *time.Time      `json:"last_seen,omitempty"`
	Node        *proto.NodeInfo `json:"node,omitempty"`
	LastAttempt *time.Time      `json:"last_attempt,omitempty"`
	LastError   string          `json:"last_error,omitempty"`
}

// presenceFile is the on-disk form of the relay's advisory diagnostics.
type presenceFile struct {
	Nodes map[string]presenceRecord `json:"nodes"`
	Geo   map[string]string         `json:"geo,omitempty"`
}

// loadPresence restores diagnostics written by a previous relay process.
// A missing, unreadable or corrupt file is never fatal: the relay starts
// with empty diagnostics (the pre-persistence behavior) and overwrites the
// file on the next change.
func (s *Server) loadPresence() {
	if s.presencePath == "" {
		return
	}
	data, err := os.ReadFile(s.presencePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.log.Warn("presence load failed; starting with empty diagnostics",
			"path", s.presencePath, "err", err)
		return
	}
	var pf presenceFile
	if err := json.Unmarshal(data, &pf); err != nil {
		s.log.Warn("presence file is corrupt; starting with empty diagnostics",
			"path", s.presencePath, "err", err)
		return
	}
	if s.lastSeen == nil {
		s.lastSeen = make(map[string]time.Time)
	}
	if s.nodeMeta == nil {
		s.nodeMeta = make(map[string]*proto.NodeInfo)
	}
	if s.lastAttempt == nil {
		s.lastAttempt = make(map[string]attemptRec)
	}
	if s.geoCache == nil {
		s.geoCache = make(map[string]string)
	}
	for id, rec := range pf.Nodes {
		if rec.LastSeen != nil {
			s.lastSeen[id] = rec.LastSeen.UTC()
		}
		if rec.Node != nil {
			cp := *rec.Node
			s.nodeMeta[id] = &cp
		}
		if rec.LastAttempt != nil {
			s.lastAttempt[id] = attemptRec{at: rec.LastAttempt.UTC(), err: rec.LastError}
		}
	}
	for ip, label := range pf.Geo {
		s.geoCache[ip] = label
	}
}

// kickPresence asks the background writer to snapshot diagnostics soon. The
// call is non-blocking and safe to issue on every topology change: multiple
// changes before the writer runs coalesce into one atomic file replace.
func (s *Server) kickPresence() {
	if s.presencePath == "" || s.persistKick == nil {
		return
	}
	select {
	case s.persistKick <- struct{}{}:
	default:
	}
}

// presenceLoop owns all persistence writes so slow disk I/O never blocks a
// connection handler or holds the relay mutex. A final flush runs on
// shutdown so the most recent state is on disk before the process exits.
func (s *Server) presenceLoop(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-stop:
			s.writePresence()
			return
		case <-s.persistKick:
			s.writePresence()
		}
	}
}

// writePresence snapshots the diagnostics under the relay mutex, releases
// it, then atomically replaces presence.json (temp file + rename, mode
// 0600). Every failure is logged and otherwise ignored: diagnostics must
// never take the relay down.
func (s *Server) writePresence() {
	if s.presencePath == "" {
		return
	}
	pf := presenceFile{Nodes: make(map[string]presenceRecord)}
	s.mu.Lock()
	for id, at := range s.lastSeen {
		t := at.UTC()
		rec := pf.Nodes[id]
		rec.LastSeen = &t
		pf.Nodes[id] = rec
	}
	for id, mi := range s.nodeMeta {
		if mi == nil {
			continue
		}
		cp := *mi
		rec := pf.Nodes[id]
		rec.Node = &cp
		pf.Nodes[id] = rec
	}
	for id, la := range s.lastAttempt {
		t := la.at.UTC()
		rec := pf.Nodes[id]
		rec.LastAttempt = &t
		rec.LastError = la.err
		pf.Nodes[id] = rec
	}
	if len(s.geoCache) > 0 {
		pf.Geo = make(map[string]string, len(s.geoCache))
		for ip, label := range s.geoCache {
			pf.Geo[ip] = label
		}
	}
	s.mu.Unlock()

	data, err := json.MarshalIndent(pf, "", "  ")
	if err != nil {
		s.log.Warn("presence encode failed", "err", err)
		return
	}
	dir := filepath.Dir(s.presencePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.log.Warn("presence save failed", "path", s.presencePath, "err", err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".presence-*.tmp")
	if err != nil {
		s.log.Warn("presence save failed", "path", s.presencePath, "err", err)
		return
	}
	tmpName := tmp.Name()
	fail := func(err error) {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		s.log.Warn("presence save failed", "path", s.presencePath, "err", err)
	}
	if _, err := tmp.Write(data); err != nil {
		fail(err)
		return
	}
	if err := tmp.Sync(); err != nil {
		fail(err)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		s.log.Warn("presence save failed", "path", s.presencePath, "err", err)
		return
	}
	_ = os.Chmod(tmpName, 0o600)
	if err := os.Rename(tmpName, s.presencePath); err != nil {
		_ = os.Remove(tmpName)
		s.log.Warn("presence save failed", "path", s.presencePath, "err", err)
		return
	}
	s.log.Debug("presence saved", "path", s.presencePath, "nodes", len(pf.Nodes))
}
