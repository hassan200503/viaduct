package integration

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// tcpProxy forwards TCP through a controllable underlay that models a WAN hop:
//
//   - latency: propagation delay applied to every chunk through a pipelined
//     FIFO queue (a bandwidth-delay product pipe);
//   - bandwidth: an optional per-direction token bucket so large transfers
//     take realistically longer than loopback;
//   - loss: a per-chunk probability that adds TCP retransmission delay while
//     the byte stream still arrives intact, exactly like real packet loss
//     under TLS-over-TCP;
//   - Kill: hard link failure for fault injection.
type tcpProxy struct {
	ln     net.Listener
	target string

	mu        sync.Mutex
	latency   time.Duration
	jitter    time.Duration
	loss      float64
	bandwidth int64 // bytes/sec per direction; 0 = unlimited
	conns     map[net.Conn]struct{}
	closed    atomic.Bool
	wg        sync.WaitGroup
}

func newTCPProxy(target string, latency, jitter time.Duration, loss float64) (*tcpProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &tcpProxy{
		ln: ln, target: target, latency: latency, jitter: jitter, loss: loss,
		conns: make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *tcpProxy) Addr() string { return p.ln.Addr().String() }

func (p *tcpProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		in, err := p.ln.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", p.target)
		if err != nil {
			_ = in.Close()
			continue
		}
		p.mu.Lock()
		p.conns[in] = struct{}{}
		p.conns[out] = struct{}{}
		p.mu.Unlock()
		p.wg.Add(2)
		go p.pump(in, out)
		go p.pump(out, in)
	}
}

type proxyChunk struct {
	at   time.Time
	data []byte
}

func (p *tcpProxy) pump(src, dst net.Conn) {
	defer p.wg.Done()
	defer func() {
		_ = src.Close()
		_ = dst.Close()
		p.mu.Lock()
		delete(p.conns, src)
		delete(p.conns, dst)
		p.mu.Unlock()
	}()
	// Always use a pipelined FIFO queue so SetParams changes to latency take
	// effect on already-open connections (as TestImpairedLinkStaysCorrect does).
	q := make(chan proxyChunk, 1024)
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
			p.mu.Lock()
			bandwidth, loss := p.bandwidth, p.loss
			p.mu.Unlock()
			if loss > 0 && rand.Float64() < loss {
				// TCP retransmission: data arrives, but late.
				time.Sleep(180*time.Millisecond + time.Duration(rand.Float64()*250*float64(time.Millisecond)))
			}
			if bandwidth > 0 {
				bucket.take(bandwidth, len(ch.data))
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
			d := p.oneWayDelay()
			at := time.Now().Add(d)
			if at.Before(lastAt) {
				at = lastAt
			}
			lastAt = at
			cp := make([]byte, n)
			copy(cp, buf[:n])
			q <- proxyChunk{at: at, data: cp}
		}
		if err != nil {
			close(q)
			<-writerDone
			return
		}
	}
}

func (p *tcpProxy) oneWayDelay() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.latency
	if p.jitter > 0 {
		d += time.Duration((rand.Float64()*2 - 1) * float64(p.jitter))
	}
	if d < 0 {
		d = 0
	}
	return d
}

// tokens is a minimal token bucket used only by tests.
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

// Kill closes the listener and every live forwarded connection. New dials fail
// until a new proxy is started. This is the "Wi-Fi vanished" fault.
func (p *tcpProxy) Kill() {
	if p.closed.Swap(true) {
		return
	}
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
}

// Close kills the proxy and waits for forwarding goroutines to exit.
func (p *tcpProxy) Close() {
	p.Kill()
	p.wg.Wait()
}

// SetParams changes latency/jitter/loss/bandwidth for a running proxy.
func (p *tcpProxy) SetParams(latency, jitter time.Duration, loss float64, bandwidth int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.latency, p.jitter, p.loss, p.bandwidth = latency, jitter, loss, bandwidth
}

// proxyPair routes the client and agent dials through independent proxies so a
// test can impair both directions separately, or kill them together.
type proxyPair struct {
	client *tcpProxy
	agent  *tcpProxy
}

func newProxyPair(relayAddr string, latency, jitter time.Duration, loss float64) (*proxyPair, error) {
	c, err := newTCPProxy(relayAddr, latency, jitter, loss)
	if err != nil {
		return nil, err
	}
	a, err := newTCPProxy(relayAddr, latency, jitter, loss)
	if err != nil {
		c.Close()
		return nil, err
	}
	return &proxyPair{client: c, agent: a}, nil
}

func (pp *proxyPair) SetParams(latency, jitter time.Duration, loss float64, bandwidth int64) {
	pp.client.SetParams(latency, jitter, loss, bandwidth)
	pp.agent.SetParams(latency, jitter, loss, bandwidth)
}

func (pp *proxyPair) Close() {
	if pp == nil {
		return
	}
	pp.client.Close()
	pp.agent.Close()
}

func (pp *proxyPair) String() string {
	pp.client.mu.Lock()
	lat, jit, loss, bw := pp.client.latency, pp.client.jitter, pp.client.loss, pp.client.bandwidth
	pp.client.mu.Unlock()
	return fmt.Sprintf("%.0fms ±%.0fms loss=%.2f%% cap=%d KiB/s per direction",
		float64(lat)/float64(time.Millisecond), float64(jit)/float64(time.Millisecond), loss*100, bw/1024)
}

var _ = io.Discard
