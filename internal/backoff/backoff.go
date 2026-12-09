// Package backoff computes capped exponential delays with jitter for
// reconnecting peers.
package backoff

import (
	"math/rand/v2"
	"time"
)

const (
	base = time.Second
	max  = 30 * time.Second
)

// Duration returns the delay before the next attempt. Attempt 0 is roughly one
// second; the cap is 30 seconds. Jitter is +/-20%.
func Duration(attempt int) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if attempt > 5 {
		attempt = 5
	}
	d := base << attempt
	if d > max {
		d = max
	}
	jitter := 0.8 + 0.4*rand.Float64()
	return time.Duration(float64(d) * jitter)
}

// Sleep waits for d or until done is closed.
func Sleep(d time.Duration, done <-chan struct{}) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-done:
		return false
	}
}
