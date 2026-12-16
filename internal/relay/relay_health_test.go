package relay

import (
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/status"
)

// fastHealth runs the supervisor like a production loop but with timings a
// test can wait for. Tests in this package are sequential, and the fixture
// cleanup stops the relay before these are restored.
func fastHealth(t *testing.T) {
	t.Helper()
	oldInterval, oldConfirm := healthInterval, failoverConfirm
	healthInterval, failoverConfirm = 10*time.Millisecond, 15*time.Millisecond
	t.Cleanup(func() {
		healthInterval, failoverConfirm = oldInterval, oldConfirm
	})
}

func sendAgentStats(t *testing.T, lnk *link.Conn, ok bool) {
	t.Helper()
	now := time.Now().UTC()
	st := status.AgentStats{
		Connected:       true,
		Version:         "test",
		EgressOK:        &ok,
		EgressCheckedAt: &now,
		At:              now,
	}
	if !ok {
		st.EgressError = "all egress probes failed"
	}
	if err := lnk.SendJSON(proto.TAgentStats, 0, st); err != nil {
		t.Fatalf("send stats: %v", err)
	}
}

// sendAgentStatsEvery keeps a standby's stats fresh (used when the test
// shortens the stats timeout below the supervisor interval).
func sendAgentStatsEvery(lnk *link.Conn, ok bool, every time.Duration) (stop func()) {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				now := time.Now().UTC()
				st := status.AgentStats{
					Connected:       true,
					Version:         "test",
					EgressOK:        &ok,
					EgressCheckedAt: &now,
					At:              now,
				}
				if err := lnk.SendJSON(proto.TAgentStats, 0, st); err != nil {
					return
				}
			}
		}
	}()
	return func() { close(done) }
}

// TestAutoFailoverOnEgressLoss pins the core guarantee: when the active
// node's own internet goes away (its relay session is still up), the relay
// moves the client to a standby that still reports egress.
func TestAutoFailoverOnEgressLoss(t *testing.T) {
	fastHealth(t)
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	cfg2, files2 := f.enrollNode(t, tokens[1])

	agent1 := dialAgent(t, f, cfg1, files1)
	defer agent1.Close()
	sendAgentStats(t, agent1, true)

	agent2 := dialAgent(t, f, cfg2, files2)
	defer agent2.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return isActive(s, "node-1") && hasStandby(s, "node-2", 1)
	})

	sendAgentStats(t, agent2, true)
	// The active node still has internet: nothing may move.
	time.Sleep(50 * time.Millisecond)
	if st := f.status(t); !isActive(st, "node-1") {
		t.Fatalf("unexpected early failover: %+v", st.Nodes)
	}

	sendAgentStats(t, agent1, false)
	st := f.pollStatus(t, func(s status.RelayStatus) bool { return isActive(s, "node-2") })
	if len(st.Nodes) == 0 || st.Nodes[0].EgressOK == nil || !*st.Nodes[0].EgressOK {
		t.Fatalf("new active node egress state: %+v", st.Nodes)
	}
}

// TestAutoFailoverSkipsEgressDownStandby makes sure the supervisor never
// gambles on a node that already reports no internet: with both nodes down
// the active slot must stay put (there is nothing better to move to).
func TestAutoFailoverSkipsEgressDownStandby(t *testing.T) {
	fastHealth(t)
	f := startRelay(t, true)

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	cfg2, files2 := f.enrollNode(t, tokens[1])

	agent1 := dialAgent(t, f, cfg1, files1)
	defer agent1.Close()
	sendAgentStats(t, agent1, true)

	agent2 := dialAgent(t, f, cfg2, files2)
	defer agent2.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return isActive(s, "node-1") && hasStandby(s, "node-2", 1)
	})
	sendAgentStats(t, agent2, false)
	sendAgentStats(t, agent1, false)

	time.Sleep(200 * time.Millisecond)
	if st := f.status(t); !isActive(st, "node-1") || !hasStandby(st, "node-2", 1) {
		t.Fatalf("failover picked an egress-down standby: %+v", st.Nodes)
	}
}

// TestAutoFailoverOnStaleStats covers a hung/dead active agent whose socket
// has not been torn down yet: its stats stop arriving, so the relay treats
// the slot as unhealthy and moves to a reporting standby.
func TestAutoFailoverOnStaleStats(t *testing.T) {
	fastHealth(t)
	f := startRelayWith(t, true, func(cfg *config.RelayConfig) {
		cfg.NodeHealth = &config.NodeHealthConfig{StatsTimeoutSeconds: 1}
	})

	tokens, err := f.svc.Mint(2)
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	cfg1, files1 := f.enrollNode(t, tokens[0])
	cfg2, files2 := f.enrollNode(t, tokens[1])

	agent1 := dialAgent(t, f, cfg1, files1)
	defer agent1.Close()
	sendAgentStats(t, agent1, true)

	agent2 := dialAgent(t, f, cfg2, files2)
	defer agent2.Close()
	f.pollStatus(t, func(s status.RelayStatus) bool {
		return isActive(s, "node-1") && hasStandby(s, "node-2", 1)
	})
	stop := sendAgentStatsEvery(agent2, true, 100*time.Millisecond)
	defer stop()

	// node-1 never sends again; node-2 keeps reporting, so once node-1's
	// stats go stale the standby is the only usable node.
	f.pollStatus(t, func(s status.RelayStatus) bool { return isActive(s, "node-2") })
}
