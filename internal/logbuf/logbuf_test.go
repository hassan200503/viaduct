package logbuf

import (
	"sync"
	"testing"
)

func TestRingKeepsRecentEntries(t *testing.T) {
	b := New(3)
	for _, m := range []string{"one", "two", "three", "four", "five"} {
		b.Add("info", "%s", m)
	}
	got := b.Snapshot()
	if len(got) != 3 {
		t.Fatalf("snapshot len = %d, want 3", len(got))
	}
	want := []string{"three", "four", "five"}
	for i, e := range got {
		if e.Message != want[i] {
			t.Errorf("entry %d = %q, want %q", i, e.Message, want[i])
		}
		if e.Level != "info" || e.Time.IsZero() {
			t.Errorf("entry %d missing level/time: %+v", i, e)
		}
	}
}

func TestNewClampsSize(t *testing.T) {
	b := New(0)
	b.Add("warn", "only")
	if got := b.Snapshot(); len(got) != 1 || got[0].Message != "only" {
		t.Fatalf("snapshot = %+v", got)
	}
}

func TestSnapshotIsCopy(t *testing.T) {
	b := New(2)
	b.Add("info", "a")
	s := b.Snapshot()
	s[0].Message = "mutated"
	if got := b.Snapshot()[0].Message; got != "a" {
		t.Fatalf("snapshot alias leaked: %q", got)
	}
}

func TestNilBuffer(t *testing.T) {
	var b *Buffer
	b.Add("info", "ignored")
	if b.Snapshot() != nil {
		t.Fatal("nil buffer snapshot should be nil")
	}
}

func TestConcurrentAdd(t *testing.T) {
	b := New(100)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				b.Add("info", "x")
			}
		}()
	}
	wg.Wait()
	if got := len(b.Snapshot()); got != 100 {
		t.Fatalf("snapshot len = %d, want 100", got)
	}
}
