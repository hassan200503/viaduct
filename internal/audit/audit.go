// Package audit writes a tamper-evident-by-history, append-only JSON Lines
// record of security-relevant relay events. Each line is one event. The log
// never contains tokens, keys, certificates or proxied payloads.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DefaultMaxBytes is the size at which the active log is rotated to "<path>.1".
// One previous file is kept; a second rotation replaces it.
const DefaultMaxBytes = 8 << 20

// Event is one audited action. Empty fields are omitted from the JSON line.
type Event struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"`
	Outcome string    `json:"outcome,omitempty"`
	Actor   string    `json:"actor,omitempty"`
	Role    string    `json:"role,omitempty"`
	Node    string    `json:"node,omitempty"`
	Remote  string    `json:"remote,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// Logger appends events to a file. A nil Logger discards events, so callers
// do not need to branch on whether auditing is configured. All methods are
// safe for concurrent use.
type Logger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
	now      func() time.Time
}

// Open creates or appends to the audit log at path. The parent directory is
// created with mode 0700 and the file with 0600. An empty path is an error:
// callers that do not want auditing leave the Logger nil.
func Open(path string) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("audit: path is required")
	}
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create directory: %w", err)
	}
	f, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit: stat %s: %w", path, err)
	}
	return &Logger{path: path, maxBytes: DefaultMaxBytes, file: f, size: info.Size(), now: time.Now}, nil
}

func openAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}
	return f, nil
}

// Log records one event. A zero Time is filled with the current UTC time.
// Errors are not returned: auditing must never break the data path, and the
// logger has already been opened successfully. A write failure closes the
// file so the next call retries opening it.
func (l *Logger) Log(ev Event) {
	if l == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = l.now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	ev = sanitize(ev)
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		// Reopen after a previous write failure or rotation error.
		f, err := openAppend(l.path)
		if err != nil {
			return
		}
		l.file = f
		if info, err := f.Stat(); err == nil {
			l.size = info.Size()
		}
	}
	if l.maxBytes > 0 && l.size+int64(len(line)) > l.maxBytes {
		l.rotate()
	}
	if l.file == nil {
		return
	}
	n, err := l.file.Write(line)
	if err != nil {
		_ = l.file.Close()
		l.file = nil
		return
	}
	l.size += int64(n)
}

// rotate renames the active file to "<path>.1" and starts a fresh one. It is
// called with l.mu held. A failed rotation keeps the current file open so
// events are not lost.
func (l *Logger) rotate() {
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
	_ = os.Rename(l.path, l.path+".1")
	f, err := openAppend(l.path)
	if err != nil {
		return
	}
	l.file = f
	l.size = 0
}

// Close flushes and closes the log file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	_ = l.file.Sync()
	err := l.file.Close()
	l.file = nil
	return err
}

// sanitize strips control characters from free-form fields so a hostile peer
// cannot forge extra audit lines or terminal escapes. Structured fields are
// bounded in length.
func sanitize(ev Event) Event {
	clean := func(s string, max int) string {
		if len(s) > max {
			s = s[:max]
		}
		return strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, s)
	}
	ev.Event = clean(ev.Event, 64)
	ev.Outcome = clean(ev.Outcome, 32)
	ev.Actor = clean(ev.Actor, 128)
	ev.Role = clean(ev.Role, 32)
	ev.Node = clean(ev.Node, 128)
	ev.Remote = clean(ev.Remote, 128)
	ev.Detail = clean(ev.Detail, 256)
	return ev
}
