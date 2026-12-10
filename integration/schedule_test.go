package integration

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"testing"
	"time"
)

func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return def
	}
	return n
}

func envInt64(name string, def int64) int64 {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

// TestSeededFaultSchedules is a deterministic search over fault sequences
// against the real topology. Each seed is an event trace of agent crashes,
// relay crashes, double failures and healthy periods; after every step the
// tunnel must recover, satisfy all pairing invariants and carry byte-exact
// traffic. Increase VIADUCT_FAULT_SCHEDULES / VIADUCT_FAULT_STEPS for a deeper
// search (the defaults keep `go test ./...` quick).
func TestSeededFaultSchedules(t *testing.T) {
	if testing.Short() {
		t.Skip("fault schedules skipped in -short mode")
	}
	schedules := envInt("VIADUCT_FAULT_SCHEDULES", 3)
	steps := envInt("VIADUCT_FAULT_STEPS", 4)
	base := envInt64("VIADUCT_FAULT_SEED", 20261210)

	for i := 0; i < schedules; i++ {
		seed := base + int64(i)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			env := Start(t, "", "")
			t.Cleanup(env.Stop)

			for step := 0; step < steps; step++ {
				op := rng.Intn(4)
				t.Logf("step %d/%d: op %d", step+1, steps, op)
				switch op {
				case 0:
					agentBounce(t, env)
				case 1:
					relayBounce(t, env)
				case 2:
					doubleBounce(t, env, rng)
				default:
					env.Get(t, "/healthz")
				}
				waitHealthyAndVerify(t, env)
			}
			env.Stop()
		})
	}
}

func agentBounce(t *testing.T, env *Env) {
	t.Helper()
	env.KillAgent(t)
	env.WaitCond(t, "agent loss observed", 10*time.Second, func(st Status) bool {
		return st.Relay != nil && !st.Relay.AgentConnected
	})
	env.startAgent(t)
}

func relayBounce(t *testing.T, env *Env) {
	t.Helper()
	env.KillRelay(t)
	env.WaitCond(t, "relay loss observed", 10*time.Second, func(st Status) bool {
		return !st.Connected
	})
	env.startRelay(t)
}

func doubleBounce(t *testing.T, env *Env, rng *rand.Rand) {
	t.Helper()
	if rng.Intn(2) == 0 {
		env.KillAgent(t)
		env.KillRelay(t)
	} else {
		env.KillRelay(t)
		env.KillAgent(t)
	}
	env.WaitCond(t, "double failure observed", 10*time.Second, func(st Status) bool {
		return !st.Connected
	})
	if rng.Intn(2) == 0 {
		env.startRelay(t)
		env.startAgent(t)
	} else {
		env.startAgent(t)
		env.startRelay(t)
	}
}

func waitHealthyAndVerify(t *testing.T, env *Env) {
	t.Helper()
	st := env.WaitCond(t, "healthy tunnel", readyTimeout, func(st Status) bool {
		return st.Connected && st.SessionActive && st.Relay != nil &&
			st.Relay.AgentConnected && st.Relay.ClientConnected && st.Relay.Paired
	})
	if st.Relay == nil || !st.Relay.Paired {
		t.Fatalf("contradictory state: %+v", st)
	}
	const size = 64 << 10
	body := env.Get(t, fmt.Sprintf("/bytes?n=%d", size))
	if len(body) != size {
		t.Fatalf("post-fault payload = %d bytes, want %d", len(body), size)
	}
	const pattern = "0123456789abcdef"
	for i, b := range body {
		if want := pattern[i%len(pattern)]; b != want {
			t.Fatalf("post-fault payload corrupted at byte %d: %q != %q", i, b, want)
		}
	}
	if st := env.GetStatus(t); !st.SessionActive {
		t.Fatalf("session not active after verification: %+v", st)
	}
}
