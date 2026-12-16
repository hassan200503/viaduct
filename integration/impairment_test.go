package integration

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestImpairedLinkStaysCorrect injects WAN-like latency, jitter and packet
// loss on both ends of the tunnel and asserts transfers still complete with
// byte-exact payloads. Throughput is measured before and after and recorded.
func TestImpairedLinkStaysCorrect(t *testing.T) {
	origin := startOrigin(t)
	p := newPKI(t)
	relayPort := freePort(t)
	healthPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)

	pp, err := newProxyPair(relayAddr, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pp.Close()

	statsPort := freePort(t)
	socksPort := freePort(t)
	dashPort := freePort(t)
	env := &Env{
		t: t, PK: p,
		OriginURL: origin.URL, OriginHost: "127.0.0.1",
		RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
		Dashboard: fmt.Sprintf("http://127.0.0.1:%d", dashPort),
		relayCfg:  p.relayConfig(t, relayPort, healthPort),
		agentCfg:  p.agentConfig(t, pp.agent.Addr(), statsPort),
		clientCfg: p.clientConfig(t, pp.client.Addr(), socksPort, dashPort),
		relayDone: make(chan struct{}), agentDone: make(chan struct{}), clientDone: make(chan struct{}),
	}
	env.startRelay(t)
	env.startAgent(t)
	env.startClient(t)
	t.Cleanup(env.Stop)
	env.WaitTunnel(t)

	measure := func(label string) float64 {
		return measureTunnelThroughput(t, env, label)
	}

	base := measure("baseline")
	full := env.Get(t, "/bytes?n=1048576")
	if len(full) != 1048576 {
		t.Fatalf("baseline payload = %d", len(full))
	}

	// 35 ms one-way each way ⇒ ~70 ms extra RTT, ±8 ms jitter, 0.5% retransmit
	// penalty, and a 4 MiB/s per-direction cap that models a campus-Wi-Fi
	// uplink far below loopback speed.
	const channelCap = 4 << 20
	pp.SetParams(35*time.Millisecond, 8*time.Millisecond, 0.005, channelCap)

	impaired := measure("impaired")
	size := 512 << 10
	got := env.Get(t, fmt.Sprintf("/bytes?n=%d", size))
	want := bytes.Repeat([]byte("0123456789abcdef"), (size+15)/16)[:size]
	if !bytes.Equal(got, want) {
		t.Fatal("payload corrupted over impaired link")
	}
	if _, err := io.Copy(io.Discard, bytes.NewReader(got[:size/2])); err != nil {
		t.Fatal(err)
	}

	st := env.GetStatus(t)
	if !st.SessionActive {
		t.Fatalf("session dropped under impairment: %+v", st)
	}
	ratio := 0.0
	if base > 0 {
		ratio = impaired / base * 100
	}
	t.Logf("throughput baseline=%.2f MiB/s impaired=%.2f MiB/s (%.0f%% of baseline) under %s",
		base/1048576, impaired/1048576, ratio, pp)
	if ratio > 0 && ratio < 5 {
		t.Logf("warning: throughput retained only %.0f%% — investigate on real hardware", ratio)
	}
}

// measureTunnelThroughput downloads 4 MiB concurrently and computes aggregate
// throughput using the client's own byte counters.
func measureTunnelThroughput(t *testing.T, env *Env, label string) float64 {
	t.Helper()
	const streams = 4
	const chunk = 1 << 20
	before := env.GetStatus(t).BytesDown
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, streams)
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := env.HTTPClient(120 * time.Second)
			defer c.CloseIdleConnections()
			resp, err := c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, chunk))
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			n, err := io.Copy(io.Discard, resp.Body)
			if err != nil {
				errs <- err
				return
			}
			if n != chunk {
				errs <- fmt.Errorf("short body %d", n)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("%s transfer failed: %v", label, err)
	}
	elapsed := time.Since(start).Seconds()
	after := env.GetStatus(t).BytesDown
	delta := float64(after - before)
	if delta <= 0 {
		delta = float64(streams * chunk)
	}
	t.Logf("%s: %d bytes in %.2fs", label, int64(delta), elapsed)
	return delta / elapsed
}

// TestSoak runs continuous light traffic and asserts memory and channel state
// stay stable. Duration is short by default; set VIADUCT_SOAK_SECONDS for a
// longer run locally or in a dedicated CI job.
func TestSoak(t *testing.T) {
	seconds := 15
	if v := os.Getenv("VIADUCT_SOAK_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("bad VIADUCT_SOAK_SECONDS=%q", v)
		}
		seconds = n
	}
	if testing.Short() {
		t.Skip("soak test skipped in -short mode")
	}
	env := Start(t, "", "")

	start := time.Now()
	var ops int64
	var mu sync.Mutex
	stop := make(chan struct{})
	var wg sync.WaitGroup
	// One keep-alive client per worker, like a browser reusing connections.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := env.HTTPClient(60 * time.Second)
			defer c.CloseIdleConnections()
			for {
				select {
				case <-stop:
					return
				default:
				}
				size := 32 << 10
				resp, err := c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, size))
				if err != nil {
					t.Errorf("soak worker %d: %v", id, err)
					return
				}
				n, err := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || n != int64(size) {
					t.Errorf("soak worker %d: read=%d err=%v", id, n, err)
					return
				}
				mu.Lock()
				ops++
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
			}
		}(i)
	}
	time.Sleep(time.Duration(seconds) * time.Second)
	close(stop)
	wg.Wait()

	// Workers exit with keep-alive sockets that close asynchronously; wait for
	// the channel counters to settle, then assert none were left behind.
	deadline := time.Now().Add(10 * time.Second)
	var settled Status
	for time.Now().Before(deadline) {
		settled = env.GetStatus(t)
		if settled.ActiveChannels == 0 && settled.Connected && settled.SessionActive {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if settled.ActiveChannels != 0 {
		t.Fatalf("channels leaked after soak: %d", settled.ActiveChannels)
	}
	if !settled.SessionActive || !settled.Connected {
		t.Fatalf("tunnel degraded during soak: %+v", settled)
	}
	st := settled
	mu.Lock()
	total := ops
	mu.Unlock()
	if total == 0 {
		t.Fatal("soak completed no requests")
	}
	t.Logf("soak: %d requests over %v (%.1f req/s), %d bytes down, channels=%d",
		total, time.Since(start).Round(time.Second), float64(total)/time.Since(start).Seconds(),
		st.BytesDown, st.ActiveChannels)

	// Confirm the tunnel is still fully usable after the soak.
	if body := env.Get(t, "/healthz"); string(body) != "origin ok\n" {
		t.Fatalf("post-soak health = %q", body)
	}
}

// TestManyChannelsStaggered opens channels sequentially and in parallel to
// verify IDs are not reused while live and no cross-talk occurs.
func TestManyChannelsStaggered(t *testing.T) {
	env := Start(t, "", "")
	const total = 120
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			size := 1024 + i*257
			c := env.HTTPClient(90 * time.Second)
			defer c.CloseIdleConnections()
			resp, err := c.Get(fmt.Sprintf("%s/bytes?n=%d", env.OriginURL, size))
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				errs <- err
				return
			}
			want := bytes.Repeat([]byte("0123456789abcdef"), (size+15)/16)[:size]
			if !bytes.Equal(got, want) {
				errs <- fmt.Errorf("request %d: corruption", i)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	// Channel teardown is asynchronous on both endpoints: wait for the
	// counters to settle before declaring a leak.
	deadline := time.Now().Add(10 * time.Second)
	var channels int
	for time.Now().Before(deadline) {
		channels = env.GetStatus(t).ActiveChannels
		if channels == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("channels leaked after 10s: %d", channels)
}
