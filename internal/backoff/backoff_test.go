package backoff

import (
	"testing"
	"time"
)

func TestDurationBounds(t *testing.T) {
	for attempt := -1; attempt < 20; attempt++ {
		d := Duration(attempt)
		if d < 700*time.Millisecond {
			t.Fatalf("attempt %d: duration %v below jitter floor", attempt, d)
		}
		if d > 36*time.Second {
			t.Fatalf("attempt %d: duration %v above cap", attempt, d)
		}
	}
	if Duration(0) > 2*time.Second {
		t.Fatal("first attempt should be about one second")
	}
}

// TestBackoffCoversVirtualDay models a full day of consecutive connection
// failures. The policy must never give up, never spin, and stay capped, so the
// number of attempts in 24 hours has a tight finite bound.
func TestBackoffCoversVirtualDay(t *testing.T) {
	const day = 24 * time.Hour
	for run := 0; run < 256; run++ {
		elapsed := time.Duration(0)
		attempts := 0
		for elapsed < day {
			d := Duration(attempts)
			if d <= 0 {
				t.Fatalf("run %d attempt %d: non-positive delay %v", run, attempts, d)
			}
			if d > 36*time.Second+time.Millisecond {
				t.Fatalf("run %d attempt %d: delay %v above cap", run, attempts, d)
			}
			elapsed += d
			attempts++
			if attempts > 4000 {
				t.Fatalf("run %d: attempt count is unbounded", run)
			}
		}
		if attempts < 2000 {
			t.Fatalf("run %d: only %d attempts in a day, policy gives up", run, attempts)
		}
	}
}

func TestSleepCancel(t *testing.T) {
	done := make(chan struct{})
	close(done)
	if Sleep(time.Hour, done) {
		t.Fatal("sleep was not canceled")
	}
	start := time.Now()
	if !Sleep(5*time.Millisecond, nil) {
		t.Fatal("sleep without done channel should complete")
	}
	if time.Since(start) < 5*time.Millisecond {
		t.Fatal("sleep returned too early")
	}
}
