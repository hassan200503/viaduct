package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/audit"
	"github.com/hassan200503/viaduct/internal/auth"
	"github.com/hassan200503/viaduct/internal/certgen"
	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/link"
	"github.com/hassan200503/viaduct/internal/logbuf"
	"github.com/hassan200503/viaduct/internal/policy"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/secure"
	"github.com/hassan200503/viaduct/internal/status"
)

type policyEnvOpts struct {
	policyFor     func(host string, port int) *policy.Set
	identities    []config.ClientIdentity
	clientToken   []byte
	clientSubject string
	noClient      bool
}

// startPolicyEnv builds a relay, agent and (optionally) client with an
// enforced egress policy stored on disk next to the relay config.
func startPolicyEnv(t *testing.T, opts policyEnvOpts) *Env {
	t.Helper()
	p := newPKI(t)
	origin := startOrigin(t)
	host, portStr, err := net.SplitHostPort(origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var originPort int
	fmt.Sscanf(portStr, "%d", &originPort)

	set := opts.policyFor(host, originPort)
	// Integration origin runs on loopback; opt in explicitly so the policy
	// tests exercise rule evaluation (a separate test checks the default block).
	set.AllowSensitiveDestinations = true
	if err := policy.SaveFile(filepath.Join(p.dir, "policy.json"), set); err != nil {
		t.Fatalf("save policy: %v", err)
	}

	relayPort := freePort(t)
	healthPort := freePort(t)
	statsPort := freePort(t)
	socksPort := freePort(t)
	httpProxyPort := freePort(t)
	dashPort := freePort(t)
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	relayCfg := &config.RelayConfig{
		Role:             "relay",
		Listen:           relayAddr,
		HealthListen:     fmt.Sprintf("127.0.0.1:%d", healthPort),
		TLS:              config.TLSFiles{CA: "ca.pem", Cert: "relay.pem", Key: "relay-key.pem"},
		AgentToken:       auth.Encode(p.agentToken),
		ClientToken:      auth.Encode(p.clientToken),
		ClientSubject:    opts.clientSubject,
		ClientIdentities: opts.identities,
		Policy:           &config.PolicyConfig{File: "policy.json"},
		AuditLog:         "audit.jsonl",
		LogLevel:         "info",
	}
	cfgPath := p.writeConfig(t, "policy-relay.json", relayCfg)
	loadedRelay, err := config.LoadRelay(cfgPath)
	if err != nil {
		t.Fatalf("relay config: %v", err)
	}
	clientCfg := p.clientConfig(t, relayAddr, socksPort, dashPort, httpProxyPort)
	if len(opts.clientToken) > 0 {
		clientCfg.Token = auth.Encode(opts.clientToken)
	}

	env := &Env{
		t: t, PK: p,
		OriginURL: origin.URL, OriginHost: host, OriginPort: originPort,
		RelayAddr: relayAddr, HealthAddr: fmt.Sprintf("127.0.0.1:%d", healthPort),
		StatsAddr: fmt.Sprintf("127.0.0.1:%d", statsPort),
		SOCKSHost: "127.0.0.1", SOCKSPort: socksPort,
		HTTPProxyHost: "127.0.0.1", HTTPProxyPort: httpProxyPort,
		Dashboard:  fmt.Sprintf("http://127.0.0.1:%d", dashPort),
		relayCfg:   loadedRelay,
		agentCfg:   p.agentConfig(t, relayAddr, statsPort),
		clientCfg:  clientCfg,
		relayDone:  make(chan struct{}),
		agentDone:  make(chan struct{}),
		clientDone: make(chan struct{}),
	}
	env.startRelay(t)
	env.startAgent(t)
	if !opts.noClient {
		env.startClient(t)
		t.Cleanup(env.Stop)
		env.waitReady(t)
		return env
	}
	t.Cleanup(env.Stop)
	deadline := time.Now().Add(readyTimeout)
	for {
		var st status.RelayStatus
		if err := getJSONStatus("http://"+env.HealthAddr+"/status", &st); err == nil && st.AgentConnected {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent did not connect to the policy relay")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return env
}

func getJSONStatus(url string, v any) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

func readPolicyAudit(t *testing.T, path string) []audit.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func waitPolicyRelayStatus(t *testing.T, e *Env, what string, cond func(status.RelayStatus) bool) status.RelayStatus {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last status.RelayStatus
	for time.Now().Before(deadline) {
		last = status.RelayStatus{}
		if err := getJSONStatus("http://"+e.HealthAddr+"/status", &last); err == nil && cond(last) {
			return last
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("relay condition %q not met: %+v policy=%+v", what, last, last.Policy)
	return last
}

func waitPolicyAudit(t *testing.T, path string, n int) []audit.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var decisions []audit.Event
		if _, err := os.Stat(path); err == nil {
			for _, ev := range readPolicyAudit(t, path) {
				if ev.Event == "policy.decision" {
					decisions = append(decisions, ev)
				}
			}
		}
		if len(decisions) >= n {
			return decisions
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy decisions in audit = %d, want at least %d: %+v", len(decisions), n, decisions)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

type policyDashView struct {
	DirectFallbacks int64               `json:"direct_fallbacks"`
	Relay           *status.RelayStatus `json:"relay"`
	Events          []logbuf.Entry      `json:"events"`
}

func getPolicyDash(t *testing.T, e *Env) policyDashView {
	t.Helper()
	var v policyDashView
	e.GetJSON(t, e.Dashboard+"/api/status", &v)
	return v
}

func TestEgressPolicyAllowWithAuthenticatedSubjects(t *testing.T) {
	identityToken := bytes.Repeat([]byte{'i'}, auth.TokenLen)
	env := startPolicyEnv(t, policyEnvOpts{
		identities: []config.ClientIdentity{{
			Subjects: []string{"user:alice@example.com", "group:eng"},
			Token:    auth.Encode(identityToken),
		}},
		clientToken: identityToken,
		policyFor: func(host string, port int) *policy.Set {
			return &policy.Set{Version: policy.Version, Rules: []policy.Rule{{
				ID:       "allow-eng-web",
				Effect:   policy.Allow,
				Subjects: []string{"group:eng"},
				Destinations: []policy.Destination{{
					Hosts:     []string{"localhost"},
					Ports:     []string{fmt.Sprintf("%d", port)},
					Protocols: []string{"tcp"},
				}},
			}}}
		},
	})

	client := env.HTTPClient(30 * time.Second)
	defer client.CloseIdleConnections()
	url := fmt.Sprintf("http://localhost:%d/healthz", env.OriginPort)
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET via tunnel: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "origin ok\n" {
		t.Fatalf("GET %s: status %d body %q", url, resp.StatusCode, body)
	}

	st := waitPolicyRelayStatus(t, env, "policy synced and allow counted", func(st status.RelayStatus) bool {
		return st.Policy != nil && st.Policy.Synced && st.Policy.Allows >= 1 &&
			st.Policy.Enforced && st.Policy.Rules == 1 && st.Policy.Digest != "" &&
			st.Policy.AgentDigest == st.Policy.Digest && st.Policy.Denies == 0
	})
	if st.Agent == nil || !st.Agent.PolicyEnforced || st.Agent.PolicyRules != 1 {
		t.Fatalf("agent stats do not report policy: %+v", st.Agent)
	}

	decisions := waitPolicyAudit(t, filepath.Join(env.PK.dir, "audit.jsonl"), 1)
	if len(decisions) != 1 {
		t.Fatalf("policy decisions = %d, want 1: %+v", len(decisions), decisions)
	}
	ev := decisions[0]
	if ev.Outcome != "allow" || !strings.Contains(ev.Detail, "rule=allow-eng-web") {
		t.Fatalf("allow audit = %+v", ev)
	}
	if !strings.Contains(ev.Actor, "user:alice@example.com") || !strings.Contains(ev.Detail, "localhost:") {
		t.Fatalf("allow audit actor/detail = %+v", ev)
	}

	dash := getPolicyDash(t, env)
	if dash.Relay == nil || dash.Relay.Policy == nil || !dash.Relay.Policy.Enforced {
		t.Fatalf("client relay snapshot lacks enforced policy: %+v", dash.Relay)
	}
}

func TestEgressPolicyDefaultDenyBlocksWithoutFallback(t *testing.T) {
	env := startPolicyEnv(t, policyEnvOpts{
		policyFor: func(host string, port int) *policy.Set {
			return &policy.Set{Version: policy.Version, Rules: []policy.Rule{}}
		},
	})

	direct, err := http.Get(env.OriginURL + "/healthz")
	if err != nil {
		t.Fatalf("direct baseline: %v", err)
	}
	direct.Body.Close()
	if direct.StatusCode != http.StatusOK {
		t.Fatalf("direct baseline status = %d", direct.StatusCode)
	}

	client := env.HTTPClient(20 * time.Second)
	defer client.CloseIdleConnections()
	resp, err := client.Get(env.OriginURL + "/healthz")
	if err == nil {
		resp.Body.Close()
		t.Fatalf("request was allowed despite default-deny policy (status %d)", resp.StatusCode)
	}
	if !strings.Contains(err.Error(), "reply code 2") {
		t.Fatalf("want SOCKS not-allowed reply for policy denial, got %v", err)
	}

	st := waitPolicyRelayStatus(t, env, "policy synced and deny counted", func(st status.RelayStatus) bool {
		return st.Policy != nil && st.Policy.Synced && st.Policy.Denies >= 1 && st.Policy.Allows == 0
	})
	if st.Policy == nil || !st.Policy.Enforced {
		t.Fatalf("policy status = %+v", st.Policy)
	}

	decisions := waitPolicyAudit(t, filepath.Join(env.PK.dir, "audit.jsonl"), 1)
	if len(decisions) != 1 {
		t.Fatalf("policy decisions = %d, want 1: %+v", len(decisions), decisions)
	}
	ev := decisions[0]
	if ev.Outcome != "deny" || ev.Actor != config.DefaultClientSubject ||
		!strings.Contains(ev.Detail, "default-deny") || !strings.Contains(ev.Detail, env.OriginHost+":") {
		t.Fatalf("deny audit = %+v", ev)
	}

	dash := getPolicyDash(t, env)
	if dash.DirectFallbacks != 0 {
		t.Fatalf("direct fallbacks = %d, want 0", dash.DirectFallbacks)
	}
	foundWarn := false
	for _, entry := range dash.Events {
		if entry.Level == "warn" && strings.Contains(entry.Message, "Egress policy denied") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("client events lack policy denial warning: %+v", dash.Events)
	}
}

func TestEgressPolicyIgnoresForgedSessionSubjects(t *testing.T) {
	env := startPolicyEnv(t, policyEnvOpts{
		noClient: true,
		policyFor: func(host string, port int) *policy.Set {
			return &policy.Set{Version: policy.Version, Rules: []policy.Rule{{
				ID:       "allow-alice-only",
				Effect:   policy.Allow,
				Subjects: []string{"user:alice@example.com"},
				Destinations: []policy.Destination{{
					Hosts:     []string{"*"},
					Protocols: []string{"tcp"},
				}},
			}}}
		},
	})

	tlsCfg, err := certgen.ClientTLSConfig(
		filepath.Join(env.PK.dir, "client.pem"),
		filepath.Join(env.PK.dir, "client-key.pem"),
		filepath.Join(env.PK.dir, "ca.pem"),
		"relay.test",
	)
	if err != nil {
		t.Fatal(err)
	}
	lnk, info, err := link.Dial(context.Background(), tlsCfg, env.RelayAddr, "client", env.PK.clientToken)
	if err != nil {
		t.Fatalf("raw client dial: %v", err)
	}
	t.Cleanup(func() { _ = lnk.Close() })
	if !info.OK.PolicyEnforced {
		t.Fatal("AUTH_OK did not advertise enforced policy")
	}

	type frameResult struct {
		f   proto.Frame
		err error
	}
	frames := make(chan frameResult, 128)
	go func() {
		for {
			f, err := lnk.Read()
			frames <- frameResult{f: f, err: err}
			if err != nil {
				return
			}
		}
	}()
	next := func(want proto.Type) proto.Frame {
		t.Helper()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case r := <-frames:
				if r.err != nil {
					t.Fatalf("raw client read (want %s): %v", want, r.err)
				}
				if r.f.Type == want {
					return r.f
				}
			case <-timer.C:
				t.Fatalf("timed out waiting for %s", want)
			}
		}
	}

	var ready proto.PeerReady
	readyFrame := next(proto.TPeerReady)
	if err := proto.Unmarshal(readyFrame.Payload, &ready); err != nil {
		t.Fatalf("PEER_READY: %v", err)
	}
	if ready.Role != "agent" {
		t.Fatalf("PEER_READY role = %q, want agent", ready.Role)
	}

	id, err := secure.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := secure.NewSession(env.PK.e2eKey, id, "client")
	if err != nil {
		t.Fatal(err)
	}
	sid := auth.Encode(id)
	if err := lnk.SendJSON(proto.TSessionInit, proto.ChannelControl, proto.SessionInit{
		Version: int(proto.Version), SessionID: sid, FlowControl: true,
		KeyID: ready.NodeID, Subjects: []string{"user:alice@example.com"},
	}); err != nil {
		t.Fatalf("send SESSION_INIT: %v", err)
	}
	var ack proto.SessionAck
	ackFrame := next(proto.TSessionAck)
	if err := proto.Unmarshal(ackFrame.Payload, &ack); err != nil {
		t.Fatalf("SESSION_ACK: %v", err)
	}
	if ack.SessionID != sid {
		t.Fatalf("SESSION_ACK id = %q, want %q", ack.SessionID, sid)
	}

	open, err := sess.SealFrame(proto.TOpen, 1, proto.Marshal(proto.OpenRequest{
		Network: "tcp", Host: env.OriginHost, Port: env.OriginPort,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if err := lnk.Send(open); err != nil {
		t.Fatalf("send OPEN: %v", err)
	}
	var openErrFrame proto.Frame
	for {
		f := next(proto.TOpenErr)
		if f.Channel == 1 {
			openErrFrame = f
			break
		}
	}
	pt, err := sess.OpenFrame(openErrFrame)
	if err != nil {
		t.Fatalf("decrypt OPEN_ERR: %v", err)
	}
	var reply proto.OpenReply
	if err := proto.Unmarshal(pt, &reply); err != nil {
		t.Fatalf("OPEN_ERR payload: %v", err)
	}
	if reply.Code != "policy_denied" || !strings.Contains(reply.Message, "default deny") {
		t.Fatalf("OPEN_ERR = %+v, want policy_denied default deny", reply)
	}

	st := waitPolicyRelayStatus(t, env, "forged subject denied", func(st status.RelayStatus) bool {
		return st.Policy != nil && st.Policy.Denies >= 1 && st.Policy.Allows == 0
	})
	if st.Policy == nil {
		t.Fatal("missing policy status")
	}
	decisions := waitPolicyAudit(t, filepath.Join(env.PK.dir, "audit.jsonl"), 1)
	if len(decisions) != 1 {
		t.Fatalf("policy decisions = %d, want 1: %+v", len(decisions), decisions)
	}
	ev := decisions[0]
	if ev.Outcome != "deny" {
		t.Fatalf("audit outcome = %q, want deny", ev.Outcome)
	}
	if ev.Actor != config.DefaultClientSubject {
		t.Fatalf("audit actor = %q, want %q (forged subject leaked through)", ev.Actor, config.DefaultClientSubject)
	}
	if strings.Contains(ev.Actor, "alice") {
		t.Fatalf("forged subject appeared in audit: %+v", ev)
	}
}

func TestEgressPolicyDisablesDirectFallbackWhenTunnelLost(t *testing.T) {
	env := startPolicyEnv(t, policyEnvOpts{
		policyFor: func(host string, port int) *policy.Set {
			return &policy.Set{Version: policy.Version, Rules: []policy.Rule{{
				ID:       "allow-default",
				Effect:   policy.Allow,
				Subjects: []string{"user:*"},
				Destinations: []policy.Destination{{
					Hosts:     []string{"*"},
					Protocols: []string{"tcp"},
				}},
			}}}
		},
	})

	if body := env.Get(t, "/healthz"); string(body) != "origin ok\n" {
		t.Fatalf("initial tunnel GET body = %q", body)
	}
	env.KillAgent(t)
	dash := getPolicyDash(t, env)
	if dash.Relay == nil || dash.Relay.Policy == nil || !dash.Relay.Policy.Enforced {
		t.Fatalf("client relay snapshot lacks enforced policy: %+v", dash.Relay)
	}
	env.WaitCond(t, "session closed and unpaired", 10*time.Second, func(st Status) bool {
		return !st.SessionActive && st.Relay != nil && !st.Relay.Paired
	})

	direct, err := http.Get(env.OriginURL + "/healthz")
	if err != nil {
		t.Fatalf("direct baseline: %v", err)
	}
	direct.Body.Close()
	if direct.StatusCode != http.StatusOK {
		t.Fatalf("direct baseline status = %d", direct.StatusCode)
	}

	client := env.HTTPClient(25 * time.Second)
	defer client.CloseIdleConnections()
	resp, err := client.Get(env.OriginURL + "/healthz")
	if err == nil {
		resp.Body.Close()
		t.Fatal("request fell back to direct path while egress policy was enforced")
	}
	after := getPolicyDash(t, env)
	if after.DirectFallbacks != 0 {
		t.Fatalf("direct fallbacks = %d, want 0", after.DirectFallbacks)
	}
}
