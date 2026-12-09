// Package logbuf keeps a small in-memory ring of recent events for the local
// dashboard. It is intentionally not a general logging pipeline.
package logbuf

import (
	"fmt"
	"sync"
	"time"
)

// Entry is one recorded event.
type Entry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// Buffer is a fixed-size ring of recent events. It is safe for concurrent use.
type Buffer struct {
	mu    sync.Mutex
	max   int
	items []Entry
}

// New returns a buffer holding at most max entries.
func New(max int) *Buffer {
	if max < 1 {
		max = 1
	}
	return &Buffer{max: max, items: make([]Entry, 0, max)}
}

// Add records a formatted event.
func (b *Buffer) Add(level, format string, args ...any) {
	if b == nil {
		return
	}
	e := Entry{Time: time.Now().UTC(), Level: level, Message: fmt.Sprintf(format, args...)}
	b.mu.Lock()
	if len(b.items) == b.max {
		copy(b.items, b.items[1:])
		b.items[len(b.items)-1] = e
	} else {
		b.items = append(b.items, e)
	}
	b.mu.Unlock()
}

// Snapshot returns a copy of the most recent entries, oldest first.
func (b *Buffer) Snapshot() []Entry {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Entry, len(b.items))
	copy(out, b.items)
	return out
}
