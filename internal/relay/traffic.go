package relay

import (
	"context"
	"math"
	"sync"
	"time"
)

const (
	// trafficWindow is the number of one-second samples kept for the
	// dashboard chart.
	trafficWindow = 90
	// trafficSampleInterval is how often the relay samples its forwarded-byte
	// counters. The dashboard always shows measured bytes from the relay, not
	// a browser-side estimate.
	trafficSampleInterval = time.Second
	// trafficMinGap keeps overlapping dashboard polls from producing extra
	// samples; a sample taken sooner than this is skipped and the next one
	// covers the full interval.
	trafficMinGap = 750 * time.Millisecond
)

// TrafficPoint is one measured relay traffic sample. Down is phone-to-PC
// (agent to client) and Up is PC-to-phone (client to agent).
type TrafficPoint struct {
	At      time.Time `json:"at"`
	DownBps uint64    `json:"down_bps"`
	UpBps   uint64    `json:"up_bps"`
}

// TrafficView is the dashboard's view of the relay's real forwarded bytes.
// Totals are frame bytes forwarded since the relay process started. Rates are
// derived from deltas of those counters over the sampler interval.
type TrafficView struct {
	WindowSeconds   int            `json:"window_seconds"`
	IntervalSeconds int            `json:"interval_seconds"`
	DownBps         uint64         `json:"down_bps"`
	UpBps           uint64         `json:"up_bps"`
	PeakDownBps     uint64         `json:"peak_down_bps"`
	PeakUpBps       uint64         `json:"peak_up_bps"`
	DownTotal       uint64         `json:"down_total"`
	UpTotal         uint64         `json:"up_total"`
	Samples         int            `json:"samples"`
	History         []TrafficPoint `json:"history"`
}

// trafficTracker keeps a short rate history from two monotonic byte counters.
// The zero value is ready to use; the first observe only sets the baseline.
type trafficTracker struct {
	mu       sync.Mutex
	primed   bool
	lastAt   time.Time
	lastDown uint64
	lastUp   uint64
	history  []TrafficPoint
	peakDown uint64
	peakUp   uint64
}

// observe records one counter reading. Calls closer together than
// trafficMinGap are ignored so several open dashboards cannot distort the
// rate calculation.
func (t *trafficTracker) observe(down, up uint64, now time.Time) {
	now = now.UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.primed {
		t.primed = true
		t.lastAt = now
		t.lastDown = down
		t.lastUp = up
		t.history = append(t.history, TrafficPoint{At: now})
		return
	}
	dt := now.Sub(t.lastAt)
	if dt < trafficMinGap {
		return
	}
	if dt <= 0 {
		// The wall clock jumped backwards. Reset the baseline without
		// reporting a negative or invented rate.
		t.lastAt = now
		t.lastDown = down
		t.lastUp = up
		return
	}
	var downDelta, upDelta uint64
	if down >= t.lastDown {
		downDelta = down - t.lastDown
	}
	if up >= t.lastUp {
		upDelta = up - t.lastUp
	}
	secs := dt.Seconds()
	rawDown := float64(downDelta) / secs
	rawUp := float64(upDelta) / secs
	// Very large per-second rates cannot be represented after the rounding
	// conversion; clamp before converting to avoid wrapping.
	const maxRate = float64(^uint64(0))
	downRate := uint64(math.Round(math.Min(rawDown, maxRate)))
	upRate := uint64(math.Round(math.Min(rawUp, maxRate)))
	point := TrafficPoint{At: now, DownBps: downRate, UpBps: upRate}
	t.history = append(t.history, point)
	if len(t.history) > trafficWindow {
		// Copy so the dropped prefix can be freed.
		trimmed := make([]TrafficPoint, trafficWindow)
		copy(trimmed, t.history[len(t.history)-trafficWindow:])
		t.history = trimmed
	}
	if downRate > t.peakDown {
		t.peakDown = downRate
	}
	if upRate > t.peakUp {
		t.peakUp = upRate
	}
	t.lastAt = now
	t.lastDown = down
	t.lastUp = up
}

// view returns a consistent copy of the latest rates and history.
func (t *trafficTracker) view(downTotal, upTotal uint64) TrafficView {
	t.mu.Lock()
	defer t.mu.Unlock()
	history := make([]TrafficPoint, len(t.history))
	copy(history, t.history)
	v := TrafficView{
		WindowSeconds:   trafficWindow,
		IntervalSeconds: int(trafficSampleInterval / time.Second),
		PeakDownBps:     t.peakDown,
		PeakUpBps:       t.peakUp,
		DownTotal:       downTotal,
		UpTotal:         upTotal,
		Samples:         len(history),
		History:         history,
	}
	if len(history) > 0 {
		last := history[len(history)-1]
		v.DownBps = last.DownBps
		v.UpBps = last.UpBps
	}
	return v
}

// trafficLoop samples the relay's forwarded-byte counters once per second.
// It runs only while the relay process is running, so the dashboard has real
// history before the first browser opens the page.
func (s *Server) trafficLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	sample := func() {
		s.traffic.observe(s.bytesAgent.Load(), s.bytesClient.Load(), time.Now())
	}
	sample()
	ticker := time.NewTicker(trafficSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sample()
		}
	}
}
