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
