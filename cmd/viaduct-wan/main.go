// Command viaduct-wan is a userland WAN emulator used by the hardware-free
// validation harness. It forwards one TCP listener to a target through
// configurable latency, jitter, loss and bandwidth limits.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hassan200503/viaduct/internal/wan"
)

func main() {
	os.Exit(run())
}

func run() int {
	listen := flag.String("listen", "127.0.0.1:7444", "listen address")
	target := flag.String("target", "127.0.0.1:7443", "forward target address")
	latency := flag.Duration("latency", 45*time.Millisecond, "one-way propagation delay per connection")
	jitter := flag.Duration("jitter", 10*time.Millisecond, "uniform jitter added to the one-way delay")
	loss := flag.Float64("loss", 0.01, "fraction of chunks delayed by a retransmission-shaped penalty (0..1)")
	bandwidth := flag.Int64("bandwidth", 4<<20, "per-direction bandwidth cap in bytes/second (0 = unlimited)")
	level := flag.String("log-level", "info", "debug, info, warn or error")
	flag.Parse()

	var lvl slog.Level
	switch *level {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		fmt.Fprintf(os.Stderr, "viaduct-wan: unknown log level %q\n", *level)
		return 2
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	p, err := wan.New(*listen, *target, wan.Config{
		Latency: *latency, Jitter: *jitter, Loss: *loss, Bandwidth: *bandwidth,
	}, logger)
	if err != nil {
		logger.Error("startup failed", "err", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	p.Close()
	return 0
}
