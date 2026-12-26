package integration

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/wan"
)

type delayedChunk struct {
	at   time.Time
	data []byte
}

// delayProxy models a real propagation-delay pipe: every chunk read on one
// side is delivered to the other side no earlier than now+oneWay, while
// preserving ordering and allowing full-duplex pipelining.
type delayProxy struct {
	ln     net.Listener
	target string
	oneWay time.Duration

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

func newDelayProxy(target string, oneWay time.Duration) (*delayProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &delayProxy{
		ln:     ln,
		target: target,
		oneWay: oneWay,
		conns:  make(map[net.Conn]struct{}),
	}
	p.wg.Add(1)
	go p.acceptLoop()
	return p, nil
}

func (p *delayProxy) Addr() string { return p.ln.Addr().String() }

func (p *delayProxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	_ = p.ln.Close()
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *delayProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *delayProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *delayProxy) acceptLoop() {
	defer p.wg.Done()
	for {
		in, err := p.ln.Accept()
		if err != nil {
			return
		}
		out, err := net.DialTimeout("tcp", p.target, 5*time.Second)
		if err != nil {
			_ = in.Close()
			continue
		}
		if !p.track(in) || !p.track(out) {
			_ = in.Close()
			_ = out.Close()
			return
		}
		p.wg.Add(2)
		go p.pipe(in, out)
		go p.pipe(out, in)
	}
}

func (p *delayProxy) pipe(src, dst net.Conn) {
	defer p.wg.Done()
	defer func() {
		_ = src.Close()
		_ = dst.Close()
		p.untrack(src)
		p.untrack(dst)
	}()
	if p.oneWay <= 0 {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		return
	}
	// Bounded queue: 2048 × 32 KiB = 64 MiB max buffered per direction.
	q := make(chan delayedChunk, 2048)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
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
			if _, err := dst.Write(ch.data); err != nil {
				// Drain remaining chunks so the reader never deadlocks.
				for range q {
				}
				return
			}
		}
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			q <- delayedChunk{at: time.Now().Add(p.oneWay), data: cp}
		}
		if err != nil {
			close(q)
			<-writerDone
			return
		}
	}
}

type memSnapshot struct {
	heapMiB    float64
	goroutines int
}

func readMem() memSnapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return memSnapshot{
		heapMiB:    float64(ms.HeapAlloc) / (1 << 20),
		goroutines: runtime.NumGoroutine(),
	}
}

// TestBaselineBenchmark is opt-in (set VIADUCT_BENCH=1) so regular go test
// runs stay fast. Run:
//
//	VIADUCT_BENCH=1 go test -v -run '^TestBaselineBenchmark$' ./integration
func TestBaselineBenchmark(t *testing.T) {
	if os.Getenv("VIADUCT_BENCH") != "1" {
		t.Skip("set VIADUCT_BENCH=1 to run baseline throughput and latency measurements")
	}
	origin := startOrigin(t)

	// 1. Fresh-stream latency (open + request) and memory on loopback.
	{
		env := newBenchEnv(t, origin.URL, 0)
		defer env.Stop()

		directClient := &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		tunnelClient := env.HTTPClient(15 * time.Second)
		if tr, ok := tunnelClient.Transport.(*http.Transport); ok {
			tr.DisableKeepAlives = true
		}
		defer tunnelClient.CloseIdleConnections()

		directSamples := measureRequestLatency(t, directClient, origin.URL+"/healthz", 50)
		tunnelSamples := measureRequestLatency(t, tunnelClient, origin.URL+"/healthz", 50)

		t.Logf("LATENCY_FRESH direct p50=%.2fms p95=%.2fms | tunnel p50=%.2fms p95=%.2fms | added_p50=%.2fms added_p95=%.2fms",
			pctMS(directSamples, 50), pctMS(directSamples, 95),
			pctMS(tunnelSamples, 50), pctMS(tunnelSamples, 95),
			pctMS(tunnelSamples, 50)-pctMS(directSamples, 50),
			pctMS(tunnelSamples, 95)-pctMS(directSamples, 95),
		)

		runtime.GC()
		idleMS := readMem()
		_ = downloadN(t, env, 8<<20)
		activeMS := readMem()
		t.Logf("MEMORY idle_heap_mib=%.2f after_8mib_heap_mib=%.2f goroutines_idle=%d goroutines_after=%d",
			idleMS.heapMiB, activeMS.heapMiB, idleMS.goroutines, activeMS.goroutines)
	}

	// 2. Throughput matrix across end-to-end RTTs (client -> relay -> agent -> relay -> client).
	// Each direction of each leg gets RTT/4 one-way delay.
	rtts := []time.Duration{
		0,
		40 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
		300 * time.Millisecond,
		400 * time.Millisecond,
	}
	const payloadBytes = 8 << 20
	for _, rtt := range rtts {
		env := newBenchEnv(t, origin.URL, rtt/4)
		for _, streams := range []int{1, 4} {
			before := env.GetStatus(t).BytesDown
			elapsed := downloadParallel(t, env, streams, payloadBytes)
			after := env.GetStatus(t).BytesDown
			wantBytes := uint64(streams * payloadBytes)
			if after-before < wantBytes {
				t.Fatalf("rtt=%s streams=%d bypassed tunnel: bytes_down delta=%d < want=%d",
					rtt, streams, after-before, wantBytes)
			}
			totalBits := float64(wantBytes) * 8
			mbps := totalBits / elapsed.Seconds() / 1e6
			mibps := float64(wantBytes) / elapsed.Seconds() / (1 << 20)
			t.Logf("THROUGHPUT rtt=%s streams=%d bytes=%d elapsed=%.3fs mbps=%.2f mib_per_s=%.2f",
				rtt, streams, wantBytes, elapsed.Seconds(), mbps, mibps)
		}
		if rtt == 300*time.Millisecond {
			// Measure sustained single-stream throughput (16 MiB, the origin cap)
			// plus a reused keep-alive request so both cold-open and steady-state
			// transfer rate are visible.
			const sustained = 16 << 20
			before := env.GetStatus(t).BytesDown
			elapsed := downloadParallel(t, env, 1, sustained)
			after := env.GetStatus(t).BytesDown
			if after-before < sustained {
				t.Fatalf("sustained 300ms bypassed tunnel: delta=%d < want=%d", after-before, sustained)
			}
			mbps := float64(sustained*8) / elapsed.Seconds() / 1e6
			t.Logf("THROUGHPUT_SUSTAINED rtt=300ms streams=1 bytes=%d elapsed=%.3fs mbps=%.2f mib_per_s=%.2f",
				sustained, elapsed.Seconds(), mbps, float64(sustained)/elapsed.Seconds()/(1<<20))

			// Pure data-plane transfer over a warm stream (two back-to-back 16 MiB
			// GETs on one keep-alive connection; time the second GET).
			warmClient := env.HTTPClient(180 * time.Second)
			defer warmClient.CloseIdleConnections()
			warmRead := func() time.Duration {
				start := time.Now()
				resp, err := warmClient.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, sustained))
				if err != nil {
					t.Fatalf("warm get: %v", err)
				}
				n, err := io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if err != nil || n != sustained {
					t.Fatalf("warm read: n=%d err=%v", n, err)
				}
				return time.Since(start)
			}
			_ = warmRead() // ramps auto-tuned window to MaxStreamWindow
			beforeW := env.GetStatus(t).BytesDown
			elapsedW := warmRead()
			afterW := env.GetStatus(t).BytesDown
			if afterW-beforeW < sustained {
				t.Fatalf("warm 300ms bypassed tunnel: delta=%d < want=%d", afterW-beforeW, sustained)
			}
			mbpsW := float64(sustained*8) / elapsedW.Seconds() / 1e6
			t.Logf("THROUGHPUT_WARM rtt=300ms streams=1 bytes=%d elapsed=%.3fs mbps=%.2f mib_per_s=%.2f",
				sustained, elapsedW.Seconds(), mbpsW, float64(sustained)/elapsedW.Seconds()/(1<<20))
			if mbpsW < 100.0 {
				t.Fatalf("warm 300ms 1-stream throughput %.2f Mbps is below 100 Mbps target", mbpsW)
			}
		}
		env.Stop()
	}
}

func newBenchEnv(t *testing.T, originURL string, oneWay time.Duration) *Env {
	t.Helper()
	p := newPKI(t)
	relayPort := freePort(t)
	healthPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)

	clientTarget := relayAddr
	agentTarget := relayAddr
	var cProxy, aProxy *delayProxy
	var err error
	if oneWay > 0 {
		cProxy, err = newDelayProxy(relayAddr, oneWay)
		if err != nil {
			t.Fatalf("client delay proxy: %v", err)
		}
		aProxy, err = newDelayProxy(relayAddr, oneWay)
		if err != nil {
			cProxy.Close()
			t.Fatalf("agent delay proxy: %v", err)
		}
		clientTarget = cProxy.Addr()
		agentTarget = aProxy.Addr()
		t.Cleanup(func() {
			cProxy.Close()
			aProxy.Close()
		})
	}

	statsPort := freePort(t)
	socksPort := freePort(t)
	dashPort := freePort(t)
	clientCfg := p.clientConfig(t, clientTarget, socksPort, dashPort)
	clientCfg.ConnectPolicy = "tunnel"
	env := &Env{
		t: t, PK: p,
		OriginURL: originURL, OriginHost: "127.0.0.1",
		RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
		Dashboard: fmt.Sprintf("http://127.0.0.1:%d", dashPort),
		relayCfg:  p.relayConfig(t, relayPort, healthPort),
		agentCfg:  p.agentConfig(t, agentTarget, statsPort),
		clientCfg: clientCfg,
		relayDone: make(chan struct{}), agentDone: make(chan struct{}), clientDone: make(chan struct{}),
	}
	env.startRelay(t)
	env.startAgent(t)
	env.startClient(t)
	env.WaitTunnel(t)
	return env
}

func downloadN(t *testing.T, env *Env, n int) int64 {
	t.Helper()
	c := env.HTTPClient(120 * time.Second)
	defer c.CloseIdleConnections()
	resp, err := c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, n))
	if err != nil {
		t.Fatalf("download %d: %v", n, err)
	}
	defer resp.Body.Close()
	got, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		t.Fatalf("read %d: %v", n, err)
	}
	if got != int64(n) {
		t.Fatalf("short download: got %d, want %d", got, n)
	}
	return got
}

func downloadParallel(t *testing.T, env *Env, streams, perStream int) time.Duration {
	t.Helper()
	// Warm up one tiny request so DNS/tunnel setup is not charged to throughput.
	_ = downloadN(t, env, 1024)
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := env.HTTPClient(180 * time.Second)
			defer c.CloseIdleConnections()
			resp, err := c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, perStream))
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			got, err := io.Copy(io.Discard, resp.Body)
			if err != nil {
				errs <- err
				return
			}
			if got != int64(perStream) {
				errs <- fmt.Errorf("short body: %d != %d", got, perStream)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("stream failed: %v", err)
	}
	return time.Since(start)
}

func measureRequestLatency(t *testing.T, c *http.Client, u string, n int) []time.Duration {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("warmup %s: %v", u, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	out := make([]time.Duration, 0, n)
	for i := 0; i < n; i++ {
		start := time.Now()
		resp, err := c.Get(u)
		if err != nil {
			t.Fatalf("sample %d %s: %v", i, u, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		out = append(out, time.Since(start))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// TestLossBenchmark measures TCP-transport tunnel throughput under 0, 1, 5
// and 10% simulated per-chunk loss using internal/wan at 40 ms end-to-end RTT
// (10 ms one-way per direction on each leg).
//
//	VIADUCT_LOSS_BENCH=1 go test -v -count=1 -timeout 5m -run '^TestLossBenchmark$' ./integration
func TestLossBenchmark(t *testing.T) {
	if os.Getenv("VIADUCT_LOSS_BENCH") != "1" {
		t.Skip("set VIADUCT_LOSS_BENCH=1 to run loss matrix measurements")
	}
	origin := startOrigin(t)
	const payloadBytes = 2 << 20
	for _, loss := range []float64{0.0, 0.01, 0.05, 0.10} {
		p := newPKI(t)
		relayPort := freePort(t)
		healthPort := freePort(t)
		relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)

		wc, err := wan.New("127.0.0.1:0", relayAddr, wan.Config{Latency: 10 * time.Millisecond, Loss: loss}, nil)
		if err != nil {
			t.Fatal(err)
		}
		wa, err := wan.New("127.0.0.1:0", relayAddr, wan.Config{Latency: 10 * time.Millisecond, Loss: loss}, nil)
		if err != nil {
			wc.Close()
			t.Fatal(err)
		}
		statsPort := freePort(t)
		socksPort := freePort(t)
		dashPort := freePort(t)
		clientCfg := p.clientConfig(t, wc.Addr(), socksPort, dashPort)
		clientCfg.ConnectPolicy = "tunnel"
		env := &Env{
			t: t, PK: p,
			OriginURL: origin.URL, OriginHost: "127.0.0.1",
			RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
			StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
			SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
			Dashboard: fmt.Sprintf("http://127.0.0.1:%d", dashPort),
			relayCfg:  p.relayConfig(t, relayPort, healthPort),
			agentCfg:  p.agentConfig(t, wa.Addr(), statsPort),
			clientCfg: clientCfg,
			relayDone: make(chan struct{}), agentDone: make(chan struct{}), clientDone: make(chan struct{}),
		}
		env.startRelay(t)
		env.startAgent(t)
		env.startClient(t)
		env.WaitTunnel(t)
		before := env.GetStatus(t).BytesDown
		elapsed := downloadParallel(t, env, 1, payloadBytes)
		after := env.GetStatus(t).BytesDown
		if after-before < payloadBytes {
			t.Fatalf("loss=%.0f%% bypassed tunnel: delta=%d < want=%d", loss*100, after-before, payloadBytes)
		}
		mbps := float64(payloadBytes*8) / elapsed.Seconds() / 1e6
		t.Logf("LOSS rtt=40ms loss=%.0f%% bytes=%d elapsed=%.3fs mbps=%.2f",
			loss*100, payloadBytes, elapsed.Seconds(), mbps)
		env.Stop()
		wc.Close()
		wa.Close()
	}
}

func pctMS(sorted []time.Duration, pct int) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := (len(sorted)*pct+99)/100 - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return float64(sorted[idx]) / float64(time.Microsecond) / 1000.0
}
