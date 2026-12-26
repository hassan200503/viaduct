// Package audit writes an append-only, hash-chained JSON Lines record of
// security-relevant events. Each line links to the previous line's SHA-256;
// Verify checks the chain offline. The log never contains tokens, keys,
// certificates or proxied payloads.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// GenesisHash is the prev_hash value of the first entry in a fresh chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Event is one audited action. Empty fields are omitted from the JSON line.
// Seq, PrevHash and Hash form a SHA-256 hash chain over the sanitized events:
// changing, inserting, removing or reordering a chained line breaks Verify.
type Event struct {
	Time     time.Time `json:"time"`
	Seq      uint64    `json:"seq,omitempty"`
	PrevHash string    `json:"prev_hash,omitempty"`
	Hash     string    `json:"hash,omitempty"`
	Event    string    `json:"event"`
	Outcome  string    `json:"outcome,omitempty"`
	Actor    string    `json:"actor,omitempty"`
	Role     string    `json:"role,omitempty"`
	Node     string    `json:"node,omitempty"`
	Remote   string    `json:"remote,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

// Logger appends events to a file. A nil Logger discards events, so callers
// do not need to branch on whether auditing is configured. All methods are
// safe for concurrent use. Each rotation starts a new self-contained chain.
type Logger struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
	now      func() time.Time
	seq      uint64
	head     string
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
	seq, head, err := readChainState(path)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Logger{path: path, maxBytes: DefaultMaxBytes, file: f, size: info.Size(), now: time.Now, seq: seq, head: head}, nil
}

// hashEvent returns the hex SHA-256 of the sanitized event with Hash cleared.
// encoding/json uses the fixed struct field order, so this is stable across
// writes and verification.
func hashEvent(ev Event) string {
	ev.Hash = ""
	b, err := json.Marshal(ev)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hashRawLine(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// readChainState scans an existing log so a restarted process can continue
// the chain. A leading block of legacy (unchained) lines is accepted: the
// first chained event links to the raw SHA-256 of the last legacy line.
func readChainState(path string) (seq uint64, head string, err error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, GenesisHash, nil
		}
		return 0, "", fmt.Errorf("audit: read %s: %w", path, err)
	}
	defer f.Close()
	head = GenesisHash
	var legacy bool
	var chained bool
	var lineNo uint64
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		lineNo++
		raw := sc.Bytes()
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		var ev Event
		if jerr := json.Unmarshal(raw, &ev); jerr != nil {
			return 0, "", fmt.Errorf("audit: %s line %d is not valid JSON; archive or repair the log", path, lineNo)
		}
		if ev.Hash == "" {
			if chained {
				return 0, "", fmt.Errorf("audit: %s line %d is unchained after chained entries; archive or repair the log", path, lineNo)
			}
			legacy = true
			head = hashRawLine(raw)
			seq = lineNo
			continue
		}
		if ev.Seq != lineNo {
			return 0, "", fmt.Errorf("audit: %s line %d has seq %d; archive or repair the log", path, lineNo, ev.Seq)
		}
		if ev.Seq == 1 && !legacy {
			if ev.PrevHash != GenesisHash {
				return 0, "", fmt.Errorf("audit: %s line %d has an invalid genesis hash", path, lineNo)
			}
		} else if ev.PrevHash != head {
			return 0, "", fmt.Errorf("audit: %s line %d does not link to the previous hash", path, lineNo)
		}
		if hashEvent(ev) != ev.Hash {
			return 0, "", fmt.Errorf("audit: %s line %d hash mismatch; the log was changed", path, lineNo)
		}
		chained = true
		head = ev.Hash
		seq = ev.Seq
	}
	if err := sc.Err(); err != nil {
		return 0, "", fmt.Errorf("audit: scan %s: %w", path, err)
	}
	return seq, head, nil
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
		if seq, head, err := readChainState(l.path); err == nil {
			l.seq, l.head = seq, head
		}
	}
	line := l.encode(&ev)
	if l.maxBytes > 0 && l.size+int64(len(line)) > l.maxBytes {
		l.rotate()
		line = l.encode(&ev)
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
	l.seq = ev.Seq
	l.head = ev.Hash
}

// encode assigns the next chain position and returns one JSON line. It is
// called with l.mu held and a usable chain state.
func (l *Logger) encode(ev *Event) []byte {
	if l.head == "" {
		l.head = GenesisHash
	}
	ev.Seq = l.seq + 1
	ev.PrevHash = l.head
	ev.Hash = hashEvent(*ev)
	line, err := json.Marshal(*ev)
	if err != nil {
		return nil
	}
	return append(line, '\n')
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
	l.seq = 0
	l.head = GenesisHash
}

// Path returns the configured log path, or an empty string for a nil logger.
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Filter selects audit events. Empty fields match all values. Since and Until
// are inclusive bounds when non-zero.
type Filter struct {
	Event   string
	Outcome string
	Actor   string
	Node    string
	Since   time.Time
	Until   time.Time
}

// Page is one bounded slice of matching audit events, newest first or oldest
// first. Total is the number of matches before offset and limit.
type Page struct {
	Events []Event `json:"events"`
	Total  int     `json:"total"`
	Offset int     `json:"offset"`
	Limit  int     `json:"limit"`
}

// Read scans the active log and its rotated predecessor, applies filter, and
// returns one bounded page. Invalid JSON fails instead of silently skipping a
// damaged record. A missing log returns an empty page; the chain is not
// verified by Read (use Verify for that).
func Read(path string, filter Filter, offset, limit int, newestFirst bool) (Page, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	page := Page{Events: []Event{}, Offset: offset, Limit: limit}
	if strings.TrimSpace(path) == "" {
		return page, errors.New("audit: path is required")
	}
	var matches []Event
	// Previous segment first, active last: this is oldest-to-newest. Scan
	// only the one rotated file and the active file; older history is not
	// silently read from arbitrary paths.
	for _, file := range []string{path + ".1", path} {
		if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return page, fmt.Errorf("audit: stat %s: %w", file, err)
		}
		f, err := os.Open(file)
		if err != nil {
			return page, fmt.Errorf("audit: open %s: %w", file, err)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			raw := sc.Bytes()
			if len(strings.TrimSpace(string(raw))) == 0 {
				continue
			}
			var ev Event
			if err := json.Unmarshal(raw, &ev); err != nil {
				_ = f.Close()
				return page, fmt.Errorf("audit: %s line %d is not valid JSON", filepath.Base(file), lineNo)
			}
			if filter.Event != "" && ev.Event != filter.Event {
				continue
			}
			if filter.Outcome != "" && ev.Outcome != filter.Outcome {
				continue
			}
			if filter.Actor != "" && ev.Actor != filter.Actor {
				continue
			}
			if filter.Node != "" && ev.Node != filter.Node {
				continue
			}
			if !filter.Since.IsZero() && ev.Time.Before(filter.Since) {
				continue
			}
			if !filter.Until.IsZero() && ev.Time.After(filter.Until) {
				continue
			}
			matches = append(matches, ev)
		}
		serr := sc.Err()
		cerr := f.Close()
		if serr != nil {
			return page, fmt.Errorf("audit: scan %s: %w", filepath.Base(file), serr)
		}
		if cerr != nil {
			return page, fmt.Errorf("audit: close %s: %w", filepath.Base(file), cerr)
		}
	}
	page.Total = len(matches)
	if offset >= len(matches) {
		return page, nil
	}
	if newestFirst {
		for i, j := 0, len(matches)-1; i < j; i, j = i+1, j-1 {
			matches[i], matches[j] = matches[j], matches[i]
		}
	}
	end := offset + limit
	if end > len(matches) {
		end = len(matches)
	}
	page.Events = matches[offset:end]
	return page, nil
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

// VerifyReport summarizes a verified audit file.
type VerifyReport struct {
	Entries int
	Legacy  int
	Head    string
}

// Verify checks the hash chain of an audit file. Leading legacy lines without
// chain fields are allowed and counted, but the first chained entry must link
// to the raw hash of the last legacy line. Any edit, insertion, deletion or
// reorder in the chained part returns an error naming the first bad line.
func Verify(path string) (VerifyReport, error) {
	f, err := os.Open(path)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("audit: open %s: %w", path, err)
	}
	defer f.Close()
	var rep VerifyReport
	head := GenesisHash
	var legacy, chained bool
	var lineNo int
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lineNo++
		raw := sc.Bytes()
		if len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return rep, fmt.Errorf("audit: line %d is not valid JSON", lineNo)
		}
		if ev.Hash == "" {
			if ev.Seq != 0 || ev.PrevHash != "" {
				return rep, fmt.Errorf("audit: line %d has partial chain fields", lineNo)
			}
			if chained {
				return rep, fmt.Errorf("audit: line %d is unchained after chained entries", lineNo)
			}
			legacy = true
			rep.Legacy++
			rep.Entries++
			head = hashRawLine(raw)
			continue
		}
		if ev.Seq == 0 {
			return rep, fmt.Errorf("audit: line %d has no sequence number", lineNo)
		}
		if ev.Seq != uint64(lineNo) {
			return rep, fmt.Errorf("audit: line %d has seq %d, want %d", lineNo, ev.Seq, lineNo)
		}
		if ev.Seq == 1 && !legacy {
			if ev.PrevHash != GenesisHash {
				return rep, fmt.Errorf("audit: line %d has an invalid genesis hash", lineNo)
			}
		} else if ev.PrevHash != head {
			return rep, fmt.Errorf("audit: line %d does not link to the previous hash", lineNo)
		}
		if hashEvent(ev) != ev.Hash {
			return rep, fmt.Errorf("audit: line %d hash mismatch", lineNo)
		}
		chained = true
		rep.Entries++
		head = ev.Hash
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("audit: scan %s: %w", path, err)
	}
	if rep.Entries == 0 {
		return rep, errors.New("audit: file has no entries")
	}
	rep.Head = head
	return rep, nil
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
