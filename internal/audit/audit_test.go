package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func readLines(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	var out []Event
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad audit line %q: %v", sc.Text(), err)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan: %v", err)
	}
	return out
}

func TestNilLoggerIsNoOp(t *testing.T) {
	var l *Logger
	l.Log(Event{Event: "test"})
	if err := l.Close(); err != nil {
		t.Fatalf("Close on nil = %v, want nil", err)
	}
}

func TestLogAppendsStructuredEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	l.Log(Event{Time: at, Event: "auth.success", Outcome: "ok", Role: "agent", Node: "n1", Remote: "10.0.0.2:5"})
	l.Log(Event{Event: "auth.failed", Outcome: "denied", Role: "client", Remote: "10.0.0.3:5", Detail: "invalid token proof"})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("audit file mode = %o, want 600", perm)
		}
	}
	events := readLines(t, path)
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	if !events[0].Time.Equal(at) || events[0].Event != "auth.success" || events[0].Node != "n1" {
		t.Fatalf("event 0 = %+v", events[0])
	}
	if events[1].Event != "auth.failed" || events[1].Detail != "invalid token proof" {
		t.Fatalf("event 1 = %+v", events[1])
	}
}

func TestLogSanitizesControlCharacters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	l.Log(Event{Event: "auth.failed", Remote: "1.2.3.4\n{\"event\":\"forged\"}", Detail: "bad\x1b[31m"})
	_ = l.Close()
	events := readLines(t, path)
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	if strings.ContainsAny(events[0].Remote, "\n\r") || strings.ContainsAny(events[0].Detail, "\x1b") {
		t.Fatalf("control characters survived: %+v", events[0])
	}
}

func TestLogRotatesAtMaxBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	l.maxBytes = 200
	for i := 0; i < 10; i++ {
		l.Log(Event{Event: "auth.success", Outcome: "ok", Node: "node-0123456789"})
	}
	_ = l.Close()
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated file: %v", err)
	}
	active := readLines(t, path)
	if len(active) == 0 || len(active) >= 10 {
		t.Fatalf("active log has %d events, want a fresh file with some events", len(active))
	}
}

func TestLogConcurrentWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				l.Log(Event{Event: "auth.success", Outcome: "ok"})
			}
		}()
	}
	wg.Wait()
	_ = l.Close()
	if got := len(readLines(t, path)); got != 200 {
		t.Fatalf("got %d events, want 200", got)
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open("   "); err == nil {
		t.Fatal("Open with empty path succeeded, want error")
	}
}
