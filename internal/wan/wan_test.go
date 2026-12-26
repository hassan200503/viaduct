package wan

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln
}

func TestProxyForwardsByteExactWithLatency(t *testing.T) {
	echo := echoServer(t)
	p, err := New("127.0.0.1:0", echo.Addr().String(), Config{
		Latency: 25 * time.Millisecond, Jitter: 5 * time.Millisecond,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	start := time.Now()
	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	payload := bytes.Repeat([]byte("viaduct-wan-"), 4096)
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload corrupted through the emulated link")
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("latency not applied: %v", elapsed)
	}
}

func TestProxyBandwidthCapSlowsTransfer(t *testing.T) {
	echo := echoServer(t)
	const rate = 1 << 20
	p, err := New("127.0.0.1:0", echo.Addr().String(), Config{Bandwidth: rate},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	payload := make([]byte, 4*rate)
	start := time.Now()
	go func() { _, _ = conn.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	t.Logf("%d bytes at a %d B/s cap took %v", len(payload), rate, elapsed)
	if elapsed < 1500*time.Millisecond {
		t.Fatalf("bandwidth cap not applied: %d bytes at %d B/s took %v", len(payload), rate, elapsed)
	}
}

func TestProxyCloseDropsLiveConnections(t *testing.T) {
	echo := echoServer(t)
	p, err := New("127.0.0.1:0", echo.Addr().String(), Config{},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}

	p.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("connection survived proxy close")
	}
}

func TestProxyAppliesDelayToEveryChunk(t *testing.T) {
	echo := echoServer(t)
	const oneWay = 45 * time.Millisecond
	p, err := New("127.0.0.1:0", echo.Addr().String(), Config{
		Latency: oneWay,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Wait past setup time so a setup-only delay would have already elapsed.
	time.Sleep(120 * time.Millisecond)

	// Send 3 chunks spaced apart and confirm every single round trip incurs
	// at least ~2 * oneWay (with margin for OS timer granularity).
	minRTT := 2*oneWay - 15*time.Millisecond
	for i := 0; i < 3; i++ {
		msg := []byte("chunk-ping-payload")
		start := time.Now()
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("chunk %d write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("chunk %d read: %v", i, err)
		}
		elapsed := time.Since(start)
		if !bytes.Equal(got, msg) {
			t.Fatalf("chunk %d corrupted", i)
		}
		if elapsed < minRTT {
			t.Fatalf("chunk %d arrived too early: %v < %v (expected ~%v)", i, elapsed, minRTT, 2*oneWay)
		}
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	if _, err := New("127.0.0.1:0", "127.0.0.1:1", Config{Loss: 1.5}, nil); err == nil {
		t.Fatal("accepted loss > 1")
	}
	if _, err := New("127.0.0.1:0", "", Config{}, nil); err == nil {
		t.Fatal("accepted empty target")
	}
}
