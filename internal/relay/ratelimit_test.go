package relay

import (
	"testing"
	"time"
)

func TestFailureLimiterBlocksAfterMaxFailures(t *testing.T) {
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	l := newFailureLimiter(3, time.Minute)
	l.now = func() time.Time { return now }

	if !l.Allow("10.0.0.1") {
		t.Fatal("fresh key blocked")
	}
	for i := 0; i < 3; i++ {
		l.Fail("10.0.0.1")
	}
	if l.Allow("10.0.0.1") {
		t.Fatal("key allowed after 3 failures (max 3)")
	}
	if !l.Allow("10.0.0.2") {
		t.Fatal("other key blocked by first key's failures")
	}
	if got := l.RetryAfter("10.0.0.1"); got != time.Minute {
		t.Fatalf("RetryAfter = %v, want 1m", got)
	}

	now = now.Add(time.Minute)
	if !l.Allow("10.0.0.1") {
		t.Fatal("key still blocked after window expired")
	}
	if got := l.RetryAfter("10.0.0.1"); got != 0 {
		t.Fatalf("RetryAfter after expiry = %v, want 0", got)
	}
}

func TestFailureLimiterResetClearsOnSuccess(t *testing.T) {
	l := newFailureLimiter(2, time.Minute)
	l.Fail("a")
	l.Fail("a")
	if l.Allow("a") {
		t.Fatal("key should be blocked")
	}
	l.Reset("a")
	if !l.Allow("a") {
		t.Fatal("key still blocked after reset")
	}
}

func TestFailureLimiterDisabledAndNil(t *testing.T) {
	l := newFailureLimiter(0, time.Minute)
	for i := 0; i < 100; i++ {
		l.Fail("a")
	}
	if !l.Allow("a") {
		t.Fatal("disabled limiter blocked a key")
	}
	var nilLimiter *failureLimiter
	if !nilLimiter.Allow("a") {
		t.Fatal("nil limiter blocked a key")
	}
	nilLimiter.Fail("a")
	nilLimiter.Reset("a")
	if got := nilLimiter.RetryAfter("a"); got != 0 {
		t.Fatalf("nil limiter RetryAfter = %v, want 0", got)
	}
}

func TestFailureLimiterBoundsMemory(t *testing.T) {
	l := newFailureLimiter(1, time.Hour)
	for i := 0; i < maxLimiterEntries+500; i++ {
		l.Fail(itoa(i))
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > maxLimiterEntries {
		t.Fatalf("limiter kept %d entries, want <= %d", n, maxLimiterEntries)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
