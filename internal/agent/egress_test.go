package agent

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
)

// closedAddr returns a loopback address nothing is listening on: bind, learn
// the port, close.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func acceptAndClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		c.Close()
	}
}

func TestProbeEgressAnySuccessWins(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go acceptAndClose(ln)

	a := &Agent{cfg: &config.AgentConfig{
		EgressProbe: []string{closedAddr(t), ln.Addr().String()},
	}}
	a.egressState.Store(-1)

	a.probeEgress(context.Background())

	st := a.snapshot()
	if st.EgressOK == nil || !*st.EgressOK {
		t.Fatalf("egress_ok = %v, want true", st.EgressOK)
	}
	if st.EgressCheckedAt == nil || time.Since(*st.EgressCheckedAt) > time.Minute {
		t.Fatalf("egress checked at = %v", st.EgressCheckedAt)
	}
	if st.EgressError != "" {
		t.Fatalf("egress_error = %q, want empty", st.EgressError)
	}
}

func TestProbeEgressAllFailMarksDown(t *testing.T) {
	a := &Agent{cfg: &config.AgentConfig{
		EgressProbe: []string{closedAddr(t)},
	}}
	a.egressState.Store(-1)

	a.probeEgress(context.Background())

	st := a.snapshot()
	if st.EgressOK == nil || *st.EgressOK {
		t.Fatalf("egress_ok = %v, want false", st.EgressOK)
	}
	if st.EgressError == "" {
		t.Fatal("egress_error must describe the failure")
	}
}

func TestProbeEgressCancelledKeepsUnknown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	a := &Agent{cfg: &config.AgentConfig{
		EgressProbe: []string{closedAddr(t)},
	}}
	a.egressState.Store(-1)

	a.probeEgress(ctx)

	if got := a.egressState.Load(); got != -1 {
		t.Fatalf("egress state = %d after cancelled probe, want -1 (unknown)", got)
	}
	if st := a.snapshot(); st.EgressOK != nil {
		t.Fatal("egress_ok is set after a cancelled probe, want unknown")
	}
}

func TestRelayAddrsOrderAndDedup(t *testing.T) {
	a := &Agent{cfg: &config.AgentConfig{
		Relay:           "primary:7443",
		RelayCandidates: []string{"lan:7443", "primary:7443", ""},
	}}
	if got := a.relayAddrs(); len(got) != 2 || got[0] != "primary:7443" || got[1] != "lan:7443" {
		t.Fatalf("relayAddrs = %v", got)
	}

	good := "lan:7443"
	a.lastGood.Store(&good)
	if got := a.relayAddrs(); len(got) != 2 || got[0] != "lan:7443" || got[1] != "primary:7443" {
		t.Fatalf("relayAddrs with last-good = %v", got)
	}
}
