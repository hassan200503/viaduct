// Package wan emulates an impaired wide-area link for hardware-free
// validation. It models a pipelined TCP byte stream: every forwarded chunk
// incurs propagation delay (with optional jitter, kept in order), the
// bandwidth cap uses a per-direction token bucket, and loss adds a
// retransmission-shaped delay instead of corrupting bytes. Flows therefore
// stay byte-exact, like TLS over a lossy TCP link.
package wan

import (
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Config describes the emulated link. Zero values mean "no impairment".
type Config struct {
	Latency   time.Duration
	Jitter    time.Duration
	Loss      float64
	Bandwidth int64
}

// Proxy accepts TCP connections and forwards them to Target through the
// emulated link.
type Proxy struct {
	ln     net.Listener
	target string
	cfg    Config
	log    *slog.Logger
	start  time.Time

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed atomic.Bool
	wg     sync.WaitGroup
}

// New starts a proxy listening on listen and forwarding to target.
func New(listen, target string, cfg Config, logger *slog.Logger) (*Proxy, error) {
	if target == "" {
		return nil, errors.New("wan: target is required")
	}
	if cfg.Loss < 0 || cfg.Loss > 1 {
		return nil, errors.New("wan: loss must be between 0 and 1")
	}
	if cfg.Latency < 0 || cfg.Jitter < 0 || cfg.Bandwidth < 0 {
		return nil, errors.New("wan: latency, jitter and bandwidth must not be negative")
	}
	if logger == nil {
		logger = slog.Default()
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	p := &Proxy{
		ln:     ln,
		target: target,
		cfg:    cfg,
		log:    logger.With("service", "wan"),
		start:  time.Now(),
		conns:  make(map[net.Conn]struct{}),
	}
	logger.Info("wan link listening",
		"listen", ln.Addr().String(), "target", target,
		"latency", cfg.Latency.String(), "jitter", cfg.Jitter.String(),
		"loss", cfg.Loss, "bandwidth", cfg.Bandwidth)
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

// Addr returns the listener address.
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// Uptime returns how long the proxy has been running.
func (p *Proxy) Uptime() time.Duration { return time.Since(p.start) }

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		in, err := p.ln.Accept()
		if err != nil {
			if p.closed.Load() {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			p.log.Error("accept failed", "err", err)
			return
		}
		if tcp, ok := in.(*net.TCPConn); ok {
			_ = tcp.SetKeepAlive(true)
			_ = tcp.SetKeepAlivePeriod(15 * time.Second)
		}
		p.wg.Add(1)
		go p.handle(in)
	}
}

func (p *Proxy) handle(in net.Conn) {
	defer p.wg.Done()
	out, err := net.DialTimeout("tcp", p.target, 10*time.Second)
	if err != nil {
		p.log.Warn("target dial failed", "target", p.target, "err", err)
		_ = in.Close()
		return
	}
	p.mu.Lock()
	if p.closed.Load() {
		p.mu.Unlock()
		_ = in.Close()
		_ = out.Close()
		return
	}
	p.conns[in] = struct{}{}
	p.conns[out] = struct{}{}
	p.mu.Unlock()
	p.log.Debug("connection opened", "remote", in.RemoteAddr().String(), "target", p.target)

	done := make(chan struct{}, 2)
	go p.pump(in, out, done)
	go p.pump(out, in, done)
	<-done
	<-done
}

type delayedChunk struct {
	at   time.Time
	data []byte
}

func (p *Proxy) pump(src, dst net.Conn, done chan<- struct{}) {
	defer func() { done <- struct{}{} }()
	defer func() {
		_ = src.Close()
		_ = dst.Close()
		p.mu.Lock()
		delete(p.conns, src)
		delete(p.conns, dst)
		p.mu.Unlock()
	}()
	p.mu.Lock()
	cfg := p.cfg
	p.mu.Unlock()

	// Fast path when no propagation delay is configured.
	if cfg.Latency == 0 && cfg.Jitter == 0 {
		var bucket tokens
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				if cfg.Loss > 0 && rand.Float64() < cfg.Loss {
					time.Sleep(180*time.Millisecond + time.Duration(rand.Float64()*250*float64(time.Millisecond)))
				}
				if cfg.Bandwidth > 0 {
					bucket.take(cfg.Bandwidth, n)
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
	}

	// Pipelined FIFO delay pipe: each chunk is delivered no earlier than
	// now+oneWayDelay while keeping order (monotonic release times) and
	// bounding buffered memory to 1024 × 32 KiB = 32 MiB per direction.
	q := make(chan delayedChunk, 1024)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		var bucket tokens
		timer := time.NewTimer(0)
		if !timer.Stop() {
			<-timer.C
		}
		defer timer.Stop()
		for ch := range q {
			if wait := time.Until(ch.at); wait > 0 {
				timer.Reset(wait)
				<-timer.C
			}
			if cfg.Loss > 0 && rand.Float64() < cfg.Loss {
				time.Sleep(180*time.Millisecond + time.Duration(rand.Float64()*250*float64(time.Millisecond)))
			}
			if cfg.Bandwidth > 0 {
				bucket.take(cfg.Bandwidth, len(ch.data))
			}
			if _, werr := dst.Write(ch.data); werr != nil {
				for range q {
				}
				return
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	var lastAt time.Time
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			at := time.Now().Add(p.oneWayDelay(cfg))
			if at.Before(lastAt) {
				at = lastAt
			}
			lastAt = at
			cp := make([]byte, n)
			copy(cp, buf[:n])
			q <- delayedChunk{at: at, data: cp}
		}
		if err != nil {
			close(q)
			<-writerDone
			return
		}
	}
}

func (p *Proxy) oneWayDelay(cfg Config) time.Duration {
	d := cfg.Latency
	if cfg.Jitter > 0 {
		d += time.Duration((rand.Float64()*2 - 1) * float64(cfg.Jitter))
	}
	if d < 0 {
		return 0
	}
	return d
}

// Close stops accepting, closes every forwarded connection and waits for the
// forwarding goroutines to finish.
func (p *Proxy) Close() {
	if p.closed.Swap(true) {
		return
	}
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	p.log.Info("wan link stopped", "uptime", p.Uptime().Round(time.Second).String())
}

// tokens is a minimal token bucket for the bandwidth cap.
type tokens struct {
	allowance int64
	last      time.Time
}

func (t *tokens) take(rate int64, n int) {
	now := time.Now()
	if t.last.IsZero() {
		t.last = now
		t.allowance = rate / 4
	}
	t.allowance += int64(now.Sub(t.last).Seconds() * float64(rate))
	t.last = now
	if t.allowance > rate {
		t.allowance = rate
	}
	t.allowance -= int64(n)
	if t.allowance < 0 {
		need := -t.allowance
		time.Sleep(time.Duration(float64(need) / float64(rate) * float64(time.Second)))
		t.allowance = 0
	}
}
