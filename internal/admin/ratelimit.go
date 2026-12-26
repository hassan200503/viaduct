package admin

import (
	"sync"
	"time"
)

// failureLimiter blocks a source key after max failed attempts within window.
// Keys are remote IPs, so one noisy or hostile peer cannot lock out others.
// The map is bounded: expired entries are swept, and a live flood resets it
// instead of growing without limit.
type failureLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]*failureEntry
	now     func() time.Time
}

type failureEntry struct {
	failures int
	resetAt  time.Time
}

const maxLimiterEntries = 4096

func newFailureLimiter(max int, window time.Duration) *failureLimiter {
	if max < 0 {
		max = 0
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &failureLimiter{
		max:     max,
		window:  window,
		entries: make(map[string]*failureEntry),
		now:     time.Now,
	}
}

// allow reports whether key may attempt authentication now. A disabled or nil
// limiter always allows.
func (l *failureLimiter) allow(key string) bool {
	if l == nil || l.max == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return true
	}
	if !l.now().Before(e.resetAt) {
		delete(l.entries, key)
		return true
	}
	return e.failures < l.max
}

// fail records one failed attempt for key and starts a new window when the
// previous one expired.
func (l *failureLimiter) fail(key string) {
	if l == nil || l.max == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= maxLimiterEntries {
		for k, e := range l.entries {
			if !now.Before(e.resetAt) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxLimiterEntries {
			l.entries = make(map[string]*failureEntry)
		}
	}
	e, ok := l.entries[key]
	if !ok || !now.Before(e.resetAt) {
		l.entries[key] = &failureEntry{failures: 1, resetAt: now.Add(l.window)}
		return
	}
	e.failures++
}

// reset clears failure history for key after a successful authentication.
func (l *failureLimiter) reset(key string) {
	if l == nil || l.max == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// retryAfter returns how long key must wait, or 0 when it is allowed.
func (l *failureLimiter) retryAfter(key string) time.Duration {
	if l == nil || l.max == 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return 0
	}
	now := l.now()
	if !now.Before(e.resetAt) {
		delete(l.entries, key)
		return 0
	}
	if e.failures < l.max {
		return 0
	}
	return e.resetAt.Sub(now)
}
