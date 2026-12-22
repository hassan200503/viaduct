package relay

import (
	"sync"
	"time"
)

// failureLimiter blocks a source key after it accumulates max failures within
// window. It is keyed by remote IP so one noisy or hostile peer cannot lock out
// other peers. Successful authentication clears the key. The map is bounded:
// expired entries are swept when a new key arrives and the map is full.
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

// Allow reports whether key may attempt authentication now. Disabled limiters
// (max == 0) always allow.
func (l *failureLimiter) Allow(key string) bool {
	if l == nil || l.max == 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return true
	}
	now := l.now()
	if !now.Before(e.resetAt) {
		delete(l.entries, key)
		return true
	}
	return e.failures < l.max
}

// Fail records one failed attempt for key and starts a new window when the
// previous one expired.
func (l *failureLimiter) Fail(key string) {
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
		// Still full of live entries: drop the oldest window rather than grow
		// without bound under a distributed flood.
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

// Reset clears the failure history for key after a successful authentication.
func (l *failureLimiter) Reset(key string) {
	if l == nil || l.max == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// RetryAfter returns how long key remains blocked, or 0 when it may attempt
// now.
func (l *failureLimiter) RetryAfter(key string) time.Duration {
	if l == nil || l.max == 0 {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok || e.failures < l.max {
		return 0
	}
	now := l.now()
	if !now.Before(e.resetAt) {
		delete(l.entries, key)
		return 0
	}
	return e.resetAt.Sub(now)
}
