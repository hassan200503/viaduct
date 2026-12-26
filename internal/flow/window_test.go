package flow

import (
	"sync"
	"testing"
	"time"
)

func TestSessionBudgetFairnessAndBounds(t *testing.T) {
	b := NewSessionBudget(DefaultMaxSessionWindow)
	if got := b.InitialWindow(1); got != DefaultInitialStreamWindow {
		t.Fatalf("1 stream initial = %d, want %d", got, DefaultInitialStreamWindow)
	}
	if got := b.FairShare(1); got != MaxStreamWindow {
		t.Fatalf("1 stream fair share = %d, want %d", got, MaxStreamWindow)
	}
	if got := b.InitialWindow(1000); got != MinStreamWindow {
		t.Fatalf("1000 streams initial = %d, want %d", got, MinStreamWindow)
	}
	if total := int64(1000) * int64(b.InitialWindow(1000)); total > b.MaxBytes() {
		t.Fatalf("1000 streams initial total %d exceeds session cap %d", total, b.MaxBytes())
	}
	if !b.Reserve(DefaultMaxSessionWindow) {
		t.Fatal("failed to reserve exact budget")
	}
	if b.Reserve(1) {
		t.Fatal("budget allowed overflow")
	}
	b.Release(DefaultMaxSessionWindow + 999)
	if got := b.Buffered(); got != 0 {
		t.Fatalf("buffered after over-release = %d, want 0", got)
	}
}

func TestSendWindowBlocksAndUnblocks(t *testing.T) {
	w := NewSendWindow(1024)
	done := make(chan struct{})
	defer close(done)

	got, ok := w.Acquire(600, done)
	if !ok || got != 600 {
		t.Fatalf("Acquire(600) = (%d, %v)", got, ok)
	}
	got, ok = w.Acquire(600, done)
	if !ok || got != 424 {
		t.Fatalf("Acquire(600) partial = (%d, %v), want (424, true)", got, ok)
	}

	unblocked := make(chan int, 1)
	go func() {
		n, ok := w.Acquire(512, done)
		if ok {
			unblocked <- n
		}
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case n := <-unblocked:
		t.Fatalf("Acquire returned early with %d", n)
	default:
	}

	if err := w.Grant(512); err != nil {
		t.Fatalf("Grant: %v", err)
	}
	select {
	case n := <-unblocked:
		if n != 512 {
			t.Fatalf("unblocked got %d, want 512", n)
		}
	case <-time.After(time.Second):
		t.Fatal("Acquire did not unblock after Grant")
	}
}

func TestSendWindowRejectsInvalidGrants(t *testing.T) {
	w := NewSendWindow(MinStreamWindow)
	for _, bad := range []int{0, -1, -100, MaxStreamWindow + 1, 1 << 30} {
		if err := w.Grant(bad); err == nil {
			t.Fatalf("Grant(%d) succeeded, want error", bad)
		}
	}
	// Valid grants clamp total credit to MaxStreamWindow.
	for i := 0; i < 4; i++ {
		if err := w.Grant(MaxStreamWindow); err != nil {
			t.Fatalf("Grant(max) %d: %v", i, err)
		}
	}
	if got := w.Available(); got != MaxStreamWindow {
		t.Fatalf("Available = %d, want clamped %d", got, MaxStreamWindow)
	}
}

func TestRecvWindowBatchesAndAutoTunes(t *testing.T) {
	budget := NewSessionBudget(DefaultMaxSessionWindow)
	rw := NewRecvWindow(512<<10, budget)

	// Under threshold (128 KiB): no update yet.
	if g := rw.Consumed(64<<10, 1); g != 0 {
		t.Fatalf("early grant = %d, want 0", g)
	}
	// Crossing 128 KiB emits batched update.
	if g := rw.Consumed(64<<10, 1); g != 128<<10 {
		t.Fatalf("threshold grant = %d, want %d", g, 128<<10)
	}
	// Consume remaining 384 KiB -> triggers auto-tune doubling 512 KiB -> 1 MiB.
	g := rw.Consumed(384<<10, 1)
	if g != (384<<10)+(512<<10) {
		t.Fatalf("growth grant = %d, want %d", g, (384<<10)+(512<<10))
	}
	if rw.Window() != 1<<20 {
		t.Fatalf("window = %d, want %d", rw.Window(), 1<<20)
	}
	// With 1,000 active streams, fair share is 32 KiB so window must not grow.
	rwMany := NewRecvWindow(MinStreamWindow, budget)
	if g := rwMany.Consumed(MinStreamWindow, 1000); g != MinStreamWindow {
		t.Fatalf("1000-stream grant = %d, want %d", g, MinStreamWindow)
	}
	if rwMany.Window() != MinStreamWindow {
		t.Fatalf("1000-stream window grew to %d", rwMany.Window())
	}
}

func TestByteQueueSlowReaderCannotExceedCap(t *testing.T) {
	budget := NewSessionBudget(64 << 10)
	q1 := NewByteQueue(MaxStreamWindow, budget)
	q2 := NewByteQueue(MaxStreamWindow, budget)
	if !q1.Push(QueueItem{Data: make([]byte, 40<<10)}) {
		t.Fatal("first push failed")
	}
	if q2.Push(QueueItem{Data: make([]byte, 32<<10)}) {
		t.Fatal("second push exceeded shared session budget")
	}
	// Closing q1 must return all 40 KiB to the shared budget.
	q1.Close()
	if budget.Buffered() != 0 {
		t.Fatalf("budget leaked %d bytes after Close", budget.Buffered())
	}
	if !q2.Push(QueueItem{Data: make([]byte, 32<<10)}) {
		t.Fatal("second push still blocked after q1 closed")
	}
	q2.Close()
}

func TestByteQueueConcurrentProducerConsumer(t *testing.T) {
	budget := NewSessionBudget(DefaultMaxSessionWindow)
	q := NewByteQueue(MaxStreamWindow, budget)
	done := make(chan struct{})
	defer close(done)

	const total = 500
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < total; i++ {
			item, ok := q.Pop(done)
			if !ok || len(item.Data) != 1024 {
				t.Errorf("pop %d: ok=%v len=%d", i, ok, len(item.Data))
				return
			}
		}
	}()
	for i := 0; i < total; i++ {
		if !q.Push(QueueItem{Data: make([]byte, 1024)}) {
			t.Fatalf("push %d failed", i)
		}
	}
	wg.Wait()
	if budget.Buffered() != 0 {
		t.Fatalf("budget buffered = %d, want 0", budget.Buffered())
	}
}

func FuzzWindowUpdates(f *testing.F) {
	f.Add(int32(32768), int32(1024), int32(1))
	f.Add(int32(-5), int32(0), int32(1000))
	f.Add(int32(MaxStreamWindow+1), int32(MaxStreamWindow), int32(4))
	f.Add(int32(MaxStreamWindow), int32(65536), int32(0))
	f.Fuzz(func(t *testing.T, delta, consumed, active int32) {
		sw := NewSendWindow(MinStreamWindow)
		err := sw.Grant(int(delta))
		if int(delta) < 1 || int(delta) > MaxStreamWindow {
			if err == nil {
				t.Fatalf("Grant(%d) accepted out-of-range delta", delta)
			}
		} else if err != nil {
			t.Fatalf("Grant(%d) rejected valid delta: %v", delta, err)
		}
		if avail := sw.Available(); avail < 0 || avail > MaxStreamWindow {
			t.Fatalf("SendWindow available out of bounds: %d", avail)
		}

		budget := NewSessionBudget(DefaultMaxSessionWindow)
		rw := NewRecvWindow(MinStreamWindow, budget)
		g := rw.Consumed(int(consumed), int(active))
		if g < 0 || g > MaxStreamWindow {
			t.Fatalf("RecvWindow grant out of bounds: %d", g)
		}
		if w := rw.Window(); w < MinStreamWindow || w > MaxStreamWindow {
			t.Fatalf("RecvWindow size out of bounds: %d", w)
		}
	})
}
