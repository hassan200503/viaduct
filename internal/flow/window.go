// Package flow implements byte-based, auto-tuned, memory-bounded flow control
// for Viaduct multiplexed streams.
//
// Each session shares a SessionBudget (default 32 MiB) so even 1,000
// concurrent slow streams cannot exhaust memory. Uncongested streams start at
// DefaultInitialStreamWindow (4 MiB) and auto-tune up to MaxStreamWindow
// (8 MiB), giving enough in-flight data to exceed 100 Mbps at 300 ms RTT on
// a single stream.
package flow

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
)

const (
	// MinStreamWindow is the smallest advertised per-stream receive window
	// (matches one maximum 32 KiB DATA frame).
	MinStreamWindow = 32 << 10
	// DefaultInitialStreamWindow is the starting receive window offered to a
	// fresh stream when the session budget allows it.
	DefaultInitialStreamWindow = 4 << 20
	// MaxStreamWindow is the hard ceiling for a single stream's receive
	// window and for a single WINDOW_UPDATE byte increment.
	MaxStreamWindow = 8 << 20
	// DefaultMaxSessionWindow bounds total buffered bytes across all streams
	// in a session.
	DefaultMaxSessionWindow = 32 << 20
)

var (
	// ErrInvalidWindowUpdate is returned when a peer sends an out-of-range
	// WINDOW_UPDATE byte grant.
	ErrInvalidWindowUpdate = errors.New("flow: invalid window update bytes")
	// ErrInvalidInitialWindow is returned when an OPEN/OPEN_OK initial window
	// falls outside [MinStreamWindow, MaxStreamWindow].
	ErrInvalidInitialWindow = errors.New("flow: invalid initial window bytes")
)

// ValidateUpdateBytes checks a peer-supplied WINDOW_UPDATE byte increment.
func ValidateUpdateBytes(n int) error {
	if n < 1 || n > MaxStreamWindow {
		return fmt.Errorf("%w: %d (want 1..%d)", ErrInvalidWindowUpdate, n, MaxStreamWindow)
	}
	return nil
}

// ValidateInitialWindow checks a peer-supplied starting stream window.
// Zero means "use the default".
func ValidateInitialWindow(n int) error {
	if n == 0 {
		return nil
	}
	if n < MinStreamWindow || n > MaxStreamWindow {
		return fmt.Errorf("%w: %d (want %d..%d)", ErrInvalidInitialWindow, n, MinStreamWindow, MaxStreamWindow)
	}
	return nil
}

// SessionBudget tracks buffered receive bytes across all streams in one
// session and computes fair per-stream window caps.
type SessionBudget struct {
	maxBytes int64
	buffered atomic.Int64
}

// NewSessionBudget creates a session budget capped at maxBytes. Values <= 0
// use DefaultMaxSessionWindow.
func NewSessionBudget(maxBytes int64) *SessionBudget {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSessionWindow
	}
	return &SessionBudget{maxBytes: maxBytes}
}

// MaxBytes returns the configured session byte cap.
func (b *SessionBudget) MaxBytes() int64 { return b.maxBytes }

// Buffered returns the bytes currently reserved across all active streams.
func (b *SessionBudget) Buffered() int64 { return b.buffered.Load() }

// Reserve attempts to reserve n bytes from the session budget.
func (b *SessionBudget) Reserve(n int) bool {
	if n <= 0 {
		return true
	}
	need := int64(n)
	for {
		cur := b.buffered.Load()
		if cur+need > b.maxBytes {
			return false
		}
		if b.buffered.CompareAndSwap(cur, cur+need) {
			return true
		}
	}
}

// Release returns n bytes to the session budget.
func (b *SessionBudget) Release(n int) {
	if n <= 0 {
		return
	}
	delta := int64(n)
	for {
		cur := b.buffered.Load()
		next := cur - delta
		if next < 0 {
			next = 0
		}
		if b.buffered.CompareAndSwap(cur, next) {
			return
		}
	}
}

// InitialWindow returns the starting window to advertise for a new stream
// given the total active stream count (including the new stream).
func (b *SessionBudget) InitialWindow(activeStreams int) int {
	share := b.FairShare(activeStreams)
	if share > DefaultInitialStreamWindow {
		share = DefaultInitialStreamWindow
	}
	return alignWindow(share)
}

// FairShare returns the auto-tuning target cap for one stream given the
// current active stream count.
func (b *SessionBudget) FairShare(activeStreams int) int {
	if activeStreams < 1 {
		activeStreams = 1
	}
	share := b.maxBytes / int64(activeStreams)
	if share < MinStreamWindow {
		return MinStreamWindow
	}
	if share > MaxStreamWindow {
		return MaxStreamWindow
	}
	return alignWindow(int(share))
}

func alignWindow(w int) int {
	if w < MinStreamWindow {
		return MinStreamWindow
	}
	aligned := (w / MinStreamWindow) * MinStreamWindow
	if aligned < MinStreamWindow {
		return MinStreamWindow
	}
	if aligned > MaxStreamWindow {
		return MaxStreamWindow
	}
	return aligned
}

// SendWindow tracks how many bytes a sender may transmit on one stream.
type SendWindow struct {
	mu    sync.Mutex
	avail int64
	wake  chan struct{}
}

// NewSendWindow creates a sender window initialized to initial bytes.
func NewSendWindow(initial int) *SendWindow {
	if initial <= 0 {
		initial = DefaultInitialStreamWindow
	}
	if initial > MaxStreamWindow {
		initial = MaxStreamWindow
	}
	return &SendWindow{
		avail: int64(initial),
		wake:  make(chan struct{}),
	}
}

// Available returns the current send credit in bytes.
func (w *SendWindow) Available() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.avail
}

// Acquire reserves up to want bytes (at least 1) from the send window,
// blocking until credit is available or done closes.
func (w *SendWindow) Acquire(want int, done <-chan struct{}) (int, bool) {
	if want <= 0 {
		return 0, true
	}
	for {
		w.mu.Lock()
		if w.avail > 0 {
			take := int64(want)
			if take > w.avail {
				take = w.avail
			}
			w.avail -= take
			w.mu.Unlock()
			return int(take), true
		}
		ch := w.wake
		w.mu.Unlock()
		select {
		case <-ch:
		case <-done:
			return 0, false
		}
	}
}

// Grant adds delta bytes of send credit from a peer WINDOW_UPDATE, validating
// bounds and clamping total credit at MaxStreamWindow.
func (w *SendWindow) Grant(delta int) error {
	if err := ValidateUpdateBytes(delta); err != nil {
		return err
	}
	w.mu.Lock()
	next := w.avail + int64(delta)
	if next > MaxStreamWindow {
		next = MaxStreamWindow
	}
	w.avail = next
	old := w.wake
	w.wake = make(chan struct{})
	w.mu.Unlock()
	close(old)
	return nil
}

// RecvWindow batches outgoing WINDOW_UPDATE grants and auto-tunes the stream
// window upward toward the session fair share while the stream stays busy.
type RecvWindow struct {
	mu          sync.Mutex
	budget      *SessionBudget
	window      int
	sinceUpdate int
	sinceGrowth int
}

// NewRecvWindow creates a receiver window tracker starting at initial bytes.
func NewRecvWindow(initial int, budget *SessionBudget) *RecvWindow {
	if budget == nil {
		budget = NewSessionBudget(0)
	}
	if initial <= 0 {
		initial = DefaultInitialStreamWindow
	}
	if initial < MinStreamWindow {
		initial = MinStreamWindow
	}
	if initial > MaxStreamWindow {
		initial = MaxStreamWindow
	}
	return &RecvWindow{
		budget: budget,
		window: initial,
	}
}

// Window returns the receiver's current advertised window in bytes.
func (r *RecvWindow) Window() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.window
}

// Consumed records n bytes written to the destination socket and returns the
// byte credit to send in a WINDOW_UPDATE frame (0 if no update is due yet).
func (r *RecvWindow) Consumed(n int, activeStreams int) int {
	if n <= 0 {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sinceUpdate += n
	r.sinceGrowth += n

	threshold := r.window / 4
	if threshold < MinStreamWindow {
		threshold = MinStreamWindow
	}
	if r.sinceUpdate < threshold {
		return 0
	}

	grant := r.sinceUpdate
	if r.sinceGrowth >= r.window {
		target := r.budget.FairShare(activeStreams)
		if r.window < target {
			next := r.window * 2
			if next > target {
				next = target
			}
			grant += next - r.window
			r.window = next
		}
		r.sinceGrowth = 0
	}
	if grant > MaxStreamWindow {
		r.sinceUpdate = grant - MaxStreamWindow
		return MaxStreamWindow
	}
	r.sinceUpdate = 0
	return grant
}

// QueueItem is one entry stored in a ByteQueue.
type QueueItem struct {
	Data       []byte
	CloseWrite bool
}

// ByteQueue is a FIFO queue bounded by both a per-stream byte limit and an
// optional SessionBudget. Closing it wakes waiting readers and releases all
// remaining reserved bytes from the budget.
type ByteQueue struct {
	mu       sync.Mutex
	items    []QueueItem
	head     int
	buffered int
	limit    int
	budget   *SessionBudget
	closed   bool
	notify   chan struct{}
}

// NewByteQueue creates a bounded queue with per-stream cap limit (default
// MaxStreamWindow) backed by budget.
func NewByteQueue(limit int, budget *SessionBudget) *ByteQueue {
	if limit <= 0 {
		limit = MaxStreamWindow
	}
	return &ByteQueue{
		limit:  limit,
		budget: budget,
		notify: make(chan struct{}),
	}
}

// Push enqueues item without blocking. Data items fail if they exceed the
// stream limit or the shared session budget.
func (q *ByteQueue) Push(item QueueItem) bool {
	n := len(item.Data)
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return false
	}
	if !item.CloseWrite && n > 0 {
		if q.buffered+n > q.limit {
			q.mu.Unlock()
			return false
		}
		if q.budget != nil && !q.budget.Reserve(n) {
			q.mu.Unlock()
			return false
		}
		q.buffered += n
	}
	q.items = append(q.items, item)
	old := q.notify
	q.notify = make(chan struct{})
	q.mu.Unlock()
	close(old)
	return true
}

// Pop removes and returns the next item, waiting until one arrives, the queue
// closes, or done closes.
func (q *ByteQueue) Pop(done <-chan struct{}) (QueueItem, bool) {
	for {
		q.mu.Lock()
		if q.head < len(q.items) {
			item := q.items[q.head]
			q.items[q.head] = QueueItem{}
			q.head++
			if q.head == len(q.items) {
				q.items = nil
				q.head = 0
			} else if q.head > 64 && q.head*2 >= len(q.items) {
				compacted := make([]QueueItem, len(q.items)-q.head)
				copy(compacted, q.items[q.head:])
				q.items = compacted
				q.head = 0
			}
			if !item.CloseWrite && len(item.Data) > 0 {
				q.buffered -= len(item.Data)
				if q.budget != nil {
					q.budget.Release(len(item.Data))
				}
			}
			q.mu.Unlock()
			return item, true
		}
		if q.closed {
			q.mu.Unlock()
			return QueueItem{}, false
		}
		ch := q.notify
		q.mu.Unlock()
		select {
		case <-ch:
		case <-done:
			return QueueItem{}, false
		}
	}
}

// Buffered returns the bytes currently queued in this stream.
func (q *ByteQueue) Buffered() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.buffered
}

// Close stops accepting items, drops queued bytes, releases them from the
// session budget, and wakes any blocked Pop call.
func (q *ByteQueue) Close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	rem := q.buffered
	q.buffered = 0
	q.items = nil
	q.head = 0
	if rem > 0 && q.budget != nil {
		q.budget.Release(rem)
	}
	old := q.notify
	q.notify = make(chan struct{})
	q.mu.Unlock()
	close(old)
}
