package relay

import (
	"testing"
	"time"
)

func TestTrafficTrackerMeasuresRatesAndPeaks(t *testing.T) {
	var tr trafficTracker
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	tr.observe(0, 0, base)
	tr.observe(4000, 1000, base.Add(time.Second))
	tr.observe(7000, 3000, base.Add(2*time.Second))

	v := tr.view(7000, 3000)
	if v.DownBps != 3000 || v.UpBps != 2000 {
		t.Fatalf("latest rates = %d/%d, want 3000/2000", v.DownBps, v.UpBps)
	}
	if v.PeakDownBps != 4000 || v.PeakUpBps != 2000 {
		t.Fatalf("peaks = %d/%d, want 4000/2000", v.PeakDownBps, v.PeakUpBps)
	}
	if v.DownTotal != 7000 || v.UpTotal != 3000 {
		t.Fatalf("totals = %d/%d, want 7000/3000", v.DownTotal, v.UpTotal)
	}
	if v.Samples != 3 || len(v.History) != 3 {
		t.Fatalf("samples = %d, history = %d, want 3/3", v.Samples, len(v.History))
	}
	if v.History[1].DownBps != 4000 || v.History[1].UpBps != 1000 {
		t.Fatalf("first measured point = %+v", v.History[1])
	}
	if v.WindowSeconds != trafficWindow || v.IntervalSeconds != 1 {
		t.Fatalf("meta = %d/%d, want %d/1", v.WindowSeconds, v.IntervalSeconds, trafficWindow)
	}
}

func TestTrafficTrackerSkipsOverlappingPolls(t *testing.T) {
	var tr trafficTracker
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	tr.observe(0, 0, base)
	tr.observe(500, 500, base.Add(300*time.Millisecond))
	if got := tr.view(500, 500).Samples; got != 1 {
		t.Fatalf("samples after early poll = %d, want 1", got)
	}
	// The full delta from the original baseline is measured at the next
	// valid sample, not only the part after the skipped poll.
	tr.observe(2000, 1000, base.Add(time.Second))
	v := tr.view(2000, 1000)
	if v.Samples != 2 || v.DownBps != 2000 || v.UpBps != 1000 {
		t.Fatalf("view = %+v, want 2 samples at 2000/1000 B/s", v)
	}
}

func TestTrafficTrackerKeepsWindowBounded(t *testing.T) {
	var tr trafficTracker
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var down uint64
	tr.observe(0, 0, base)
	for i := 1; i <= trafficWindow+20; i++ {
		down += 1000
		tr.observe(down, 0, base.Add(time.Duration(i)*time.Second))
	}
	v := tr.view(down, 0)
	if len(v.History) != trafficWindow || v.Samples != trafficWindow {
		t.Fatalf("history = %d samples = %d, want %d", len(v.History), v.Samples, trafficWindow)
	}
	if v.DownBps != 1000 {
		t.Fatalf("latest down rate = %d, want 1000", v.DownBps)
	}
	first := v.History[0].At
	wantFirst := base.Add((time.Duration(20) + 1) * time.Second)
	if !first.Equal(wantFirst) {
		t.Fatalf("oldest sample = %v, want %v", first, wantFirst)
	}
}

func TestTrafficTrackerHandlesCounterReset(t *testing.T) {
	var tr trafficTracker
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	tr.observe(50000, 50000, base)
	tr.observe(100, 200, base.Add(time.Second))
	v := tr.view(100, 200)
	if v.DownBps != 0 || v.UpBps != 0 {
		t.Fatalf("rates after counter reset = %d/%d, want 0/0", v.DownBps, v.UpBps)
	}
}
