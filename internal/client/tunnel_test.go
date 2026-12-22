package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hassan200503/viaduct/internal/config"
	"github.com/hassan200503/viaduct/internal/proto"
	"github.com/hassan200503/viaduct/internal/secure"
)

type fakeLink struct {
	mu     sync.Mutex
	frames []proto.Frame
	closed bool
}

func (f *fakeLink) Read() (proto.Frame, error) { return proto.Frame{}, io.EOF }

func (f *fakeLink) Send(fr proto.Frame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return net.ErrClosed
	}
	f.frames = append(f.frames, fr)
	return nil
}

func (f *fakeLink) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeLink) snapshot() []proto.Frame {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]proto.Frame, len(f.frames))
	copy(out, f.frames)
	return out
}

func TestTunnelSlowAppWriteDoesNotStallReader(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, secure.KeyLen)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnel})
	fl := &fakeLink{}
	tt := newTunnel(context.Background(), c, fl, 20*time.Second)
	t.Cleanup(tt.stop)

	id, err := secure.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sess, err := secure.NewSession(key, id, "client")
	if err != nil {
		t.Fatal(err)
	}
	tt.session.Store(sess)
	agentSess, err := secure.NewSession(key, id, "agent")
	if err != nil {
		t.Fatal(err)
	}

	app, local := net.Pipe()
	defer app.Close()
	ch := &channel{
		id: 5, t: tt, session: sess, conn: local, result: make(chan error, 1),
		out:  make(chan writeReq, chanQueueDepth),
		done: make(chan struct{}),
	}
	tt.chMu.Lock()
	tt.channels[ch.id] = ch
	tt.chMu.Unlock()
	c.activeChans.Add(1)
	go tt.writeLocalLoop(ch)
	t.Cleanup(ch.close)

	frames := make([]proto.Frame, 3)
	for i := range frames {
		frames[i], err = agentSess.SealFrame(proto.TData, ch.id, []byte("blocked"))
		if err != nil {
			t.Fatal(err)
		}
	}

	done := make(chan error, 1)
	go func() {
		for _, f := range frames {
			if err := tt.handle(f); err != nil {
				done <- err
				return
			}
		}
		done <- tt.handle(proto.Frame{Version: proto.Version, Type: proto.TPing})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("handle: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tunnel reader stalled behind a slow app write")
	}
	pong := false
	for _, f := range fl.snapshot() {
		if f.Type == proto.TPong {
			pong = true
		}
	}
	if !pong {
		t.Fatal("no PONG after slow app write")
	}
}

func TestTunnelSessionUsesPerNodeKey(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, secure.KeyLen)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnel})
	c.e2eKey = master
	fl := &fakeLink{}
	tt := newTunnel(context.Background(), c, fl, 20*time.Second)
	t.Cleanup(tt.stop)

	ready := proto.Frame{Version: proto.Version, Type: proto.TPeerReady, Payload: proto.Marshal(proto.PeerReady{Role: "agent", NodeID: "node-2"})}
	if err := tt.handle(ready); err != nil {
		t.Fatalf("PEER_READY: %v", err)
	}
	frames := fl.snapshot()
	if len(frames) != 1 || frames[0].Type != proto.TSessionInit {
		t.Fatalf("expected one SESSION_INIT, got %d frames", len(frames))
	}
	var init proto.SessionInit
	if err := proto.Unmarshal(frames[0].Payload, &init); err != nil {
		t.Fatal(err)
	}
	if init.KeyID != "node-2" {
		t.Fatalf("SESSION_INIT key id = %q, want node-2", init.KeyID)
	}
	ack := proto.Frame{Version: proto.Version, Type: proto.TSessionAck, Payload: proto.Marshal(proto.SessionAck{Version: int(proto.Version), SessionID: init.SessionID, KeyID: "node-2"})}
	if err := tt.handle(ack); err != nil {
		t.Fatalf("SESSION_ACK: %v", err)
	}
	if !c.sessionActive.Load() {
		t.Fatal("session not active after ack")
	}
	nodeKey, err := secure.DeriveNodeKey(master, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	id, err := base64.RawURLEncoding.DecodeString(init.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	agentSess, err := secure.NewSession(nodeKey, id, "agent")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := agentSess.SealFrame(proto.TData, 5, []byte("per-node"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tt.session.Load().OpenFrame(frame); err != nil {
		t.Fatalf("session does not use the derived node key: %v", err)
	}
}

func TestTunnelFallsBackToSharedKeyForLegacyAgent(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, secure.KeyLen)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnel})
	c.e2eKey = master
	fl := &fakeLink{}
	tt := newTunnel(context.Background(), c, fl, 20*time.Second)
	t.Cleanup(tt.stop)

	ready := proto.Frame{Version: proto.Version, Type: proto.TPeerReady, Payload: proto.Marshal(proto.PeerReady{Role: "agent", NodeID: "node-2"})}
	if err := tt.handle(ready); err != nil {
		t.Fatalf("PEER_READY: %v", err)
	}
	frames := fl.snapshot()
	var first proto.SessionInit
	if err := proto.Unmarshal(frames[0].Payload, &first); err != nil {
		t.Fatal(err)
	}
	legacyAck := proto.Frame{Version: proto.Version, Type: proto.TSessionAck, Payload: proto.Marshal(proto.SessionAck{Version: int(proto.Version), SessionID: first.SessionID})}
	if err := tt.handle(legacyAck); err != nil {
		t.Fatalf("legacy SESSION_ACK: %v", err)
	}
	frames = fl.snapshot()
	if len(frames) != 2 {
		t.Fatalf("sent %d frames after legacy ack, want 2 (retry)", len(frames))
	}
	var retry proto.SessionInit
	if err := proto.Unmarshal(frames[1].Payload, &retry); err != nil {
		t.Fatal(err)
	}
	if retry.KeyID != "" || retry.SessionID == first.SessionID {
		t.Fatalf("retry init = %+v, want empty key id and fresh session id", retry)
	}
	ack := proto.Frame{Version: proto.Version, Type: proto.TSessionAck, Payload: proto.Marshal(proto.SessionAck{Version: int(proto.Version), SessionID: retry.SessionID})}
	if err := tt.handle(ack); err != nil {
		t.Fatalf("retry SESSION_ACK: %v", err)
	}
	if !c.sessionActive.Load() {
		t.Fatal("session not active after fallback ack")
	}
	id, err := base64.RawURLEncoding.DecodeString(retry.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	agentSess, err := secure.NewSession(master, id, "agent")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := agentSess.SealFrame(proto.TData, 5, []byte("legacy"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tt.session.Load().OpenFrame(frame); err != nil {
		t.Fatalf("fallback session does not use the shared key: %v", err)
	}
}

func TestTunnelSessionUsesRotatedNodeKey(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, secure.KeyLen)
	c := streamTestClient(&config.ClientConfig{ConnectPolicy: config.ConnectPolicyTunnel})
	c.e2eKey = master
	fl := &fakeLink{}
	tt := newTunnel(context.Background(), c, fl, 20*time.Second)
	t.Cleanup(tt.stop)

	ready := proto.Frame{Version: proto.Version, Type: proto.TPeerReady, Payload: proto.Marshal(proto.PeerReady{Role: "agent", NodeID: "node-2@3"})}
	if err := tt.handle(ready); err != nil {
		t.Fatalf("PEER_READY: %v", err)
	}
	frames := fl.snapshot()
	if len(frames) != 1 || frames[0].Type != proto.TSessionInit {
		t.Fatalf("expected one SESSION_INIT, got %d frames", len(frames))
	}
	var init proto.SessionInit
	if err := proto.Unmarshal(frames[0].Payload, &init); err != nil {
		t.Fatal(err)
	}
	if init.KeyID != "node-2@3" {
		t.Fatalf("SESSION_INIT key id = %q, want node-2@3", init.KeyID)
	}
	ack := proto.Frame{Version: proto.Version, Type: proto.TSessionAck, Payload: proto.Marshal(proto.SessionAck{Version: int(proto.Version), SessionID: init.SessionID, KeyID: "node-2@3"})}
	if err := tt.handle(ack); err != nil {
		t.Fatalf("SESSION_ACK: %v", err)
	}
	if !c.sessionActive.Load() {
		t.Fatal("session not active after ack")
	}
	nodeKey, err := secure.DeriveNodeKeyEpoch(master, "node-2", 3)
	if err != nil {
		t.Fatal(err)
	}
	id, err := base64.RawURLEncoding.DecodeString(init.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	agentSess, err := secure.NewSession(nodeKey, id, "agent")
	if err != nil {
		t.Fatal(err)
	}
	frame, err := agentSess.SealFrame(proto.TData, 5, []byte("rotated"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tt.session.Load().OpenFrame(frame); err != nil {
		t.Fatalf("session does not use the rotated node key: %v", err)
	}
}
