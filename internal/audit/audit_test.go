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

func TestLogHashChainAndVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		l.Log(Event{Event: "auth.success", Outcome: "ok", Node: "node-1"})
	}
	_ = l.Close()
	rep, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify fresh chain: %v", err)
	}
	if rep.Entries != 3 || rep.Legacy != 0 || rep.Head == "" {
		t.Fatalf("report = %+v", rep)
	}
	events := readLines(t, path)
	for i, ev := range events {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("event %d seq = %d, want %d", i, ev.Seq, i+1)
		}
		if ev.Hash == "" || ev.PrevHash == "" {
			t.Fatalf("event %d has no chain fields: %+v", i, ev)
		}
		if i == 0 && ev.PrevHash != GenesisHash {
			t.Fatalf("event 0 prev hash = %q", ev.PrevHash)
		}
		if i > 0 && ev.PrevHash != events[i-1].Hash {
			t.Fatalf("event %d does not link to the previous event", i)
		}
	}
	// Reopening continues the chain instead of starting again.
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l2.Log(Event{Event: "policy.decision", Outcome: "allow", Actor: "user:alice"})
	l2.Log(Event{Event: "policy.decision", Outcome: "deny", Actor: "user:bob"})
	_ = l2.Close()
	rep, err = Verify(path)
	if err != nil {
		t.Fatalf("Verify continued chain: %v", err)
	}
	if rep.Entries != 5 {
		t.Fatalf("entries after reopen = %d, want 5", rep.Entries)
	}
}

func TestReadFiltersPagesAndReadsRotatedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	l.Log(Event{Time: base, Event: "auth.success", Outcome: "ok", Actor: "alice", Node: "node-1"})
	l.Log(Event{Time: base.Add(time.Minute), Event: "policy.decision", Outcome: "deny", Actor: "alice", Node: "node-1"})
	l.mu.Lock()
	l.rotate()
	l.mu.Unlock()
	l.Log(Event{Time: base.Add(2 * time.Minute), Event: "policy.decision", Outcome: "allow", Actor: "bob", Node: "node-2"})
	_ = l.Close()
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected rotated predecessor: %v", err)
	}

	page, err := Read(path, Filter{}, 0, 2, true)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if page.Total != 3 || len(page.Events) != 2 || page.Events[0].Outcome != "allow" || page.Events[1].Outcome != "deny" {
		t.Fatalf("newest page = %+v", page)
	}
	page, err = Read(path, Filter{}, 2, 2, true)
	if err != nil || len(page.Events) != 1 || page.Events[0].Outcome != "ok" {
		t.Fatalf("last page = %+v err=%v", page, err)
	}
	page, err = Read(path, Filter{Event: "policy.decision", Actor: "alice"}, 0, 10, false)
	if err != nil || page.Total != 1 || page.Events[0].Outcome != "deny" {
		t.Fatalf("filtered page = %+v err=%v", page, err)
	}
	page, err = Read(path, Filter{Since: base.Add(time.Minute), Until: base.Add(time.Minute)}, 0, 10, true)
	if err != nil || page.Total != 1 || page.Events[0].Outcome != "deny" {
		t.Fatalf("time bound page = %+v err=%v", page, err)
	}
	missing := filepath.Join(t.TempDir(), "missing.jsonl")
	if page, err = Read(missing, Filter{}, 0, 0, true); err != nil || page.Total != 0 || len(page.Events) != 0 || page.Limit != 100 {
		t.Fatalf("missing log page = %+v err=%v", page, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Log(Event{Event: "auth.success", Outcome: "ok", Node: "node-1"})
	l.Log(Event{Event: "auth.failed", Outcome: "denied", Node: "node-1", Detail: "bad proof"})
	l.Log(Event{Event: "policy.decision", Outcome: "deny", Actor: "user:mallory"})
	_ = l.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines", len(lines))
	}
	cases := map[string][]string{
		"edited":   {lines[0], strings.Replace(lines[1], "auth.failed", "auth.success", 1), lines[2]},
		"deleted":  {lines[0], lines[2]},
		"swapped":  {lines[1], lines[0], lines[2]},
		"inserted": {lines[0], lines[1], lines[1], lines[2]},
	}
	for name, content := range cases {
		p := filepath.Join(dir, name+".jsonl")
		if err := os.WriteFile(p, []byte(strings.Join(content, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(p); err == nil {
			t.Errorf("%s: tampered log verified", name)
		}
	}
}

func TestVerifyLegacyPrefixThenChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	legacy := []Event{
		{Time: at, Event: "auth.success", Outcome: "ok"},
		{Time: at.Add(time.Second), Event: "auth.failed", Outcome: "denied", Detail: "bad proof"},
	}
	var sb strings.Builder
	for _, ev := range legacy {
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Open(path)
	if err != nil {
		t.Fatalf("Open existing legacy log: %v", err)
	}
	l.Log(Event{Event: "policy.decision", Outcome: "allow", Actor: "user:alice"})
	l.Log(Event{Event: "policy.decision", Outcome: "deny", Actor: "user:bob"})
	_ = l.Close()
	rep, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify legacy+chain: %v", err)
	}
	if rep.Legacy != 2 || rep.Entries != 4 {
		t.Fatalf("report = %+v, want 2 legacy and 4 entries", rep)
	}
	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), "user:bob", "user:eve", 1)
	p := filepath.Join(t.TempDir(), "tampered.jsonl")
	if err := os.WriteFile(p, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p); err == nil {
		t.Fatal("tampered chained suffix verified")
	}
}
