package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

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

func testTunnel(t *testing.T) (*tunnel, *Agent, *fakeLink) {
	t.Helper()
	a := &Agent{
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		e2eKey: bytes.Repeat([]byte{0x42}, secure.KeyLen),
	}
	fl := &fakeLink{}
	tt := newTunnel(context.Background(), a, fl, 20*time.Second)
	t.Cleanup(tt.stop)
	return tt, a, fl
}

func sessionInitFrame(t *testing.T) (proto.Frame, string) {
	t.Helper()
	id, err := secure.NewSessionID()
	if err != nil {
		t.Fatal(err)
	}
	sid := base64.RawURLEncoding.EncodeToString(id)
	return proto.Frame{
		Version: proto.Version,
		Type:    proto.TSessionInit,
		Payload: proto.Marshal(proto.SessionInit{Version: int(proto.Version), SessionID: sid}),
	}, sid
}

func TestTunnelSessionInitAck(t *testing.T) {
	tt, a, fl := testTunnel(t)
	init, sid := sessionInitFrame(t)

	if err := tt.handle(init); err != nil {
		t.Fatalf("SESSION_INIT: %v", err)
	}
	if !a.sessionActive.Load() {
		t.Fatal("session not marked active")
	}
	if tt.session.Load() == nil {
		t.Fatal("session not installed")
	}
	frames := fl.snapshot()
	if len(frames) != 1 {
		t.Fatalf("sent %d frames, want 1", len(frames))
	}
	ackFrame := frames[0]
	if ackFrame.Type != proto.TSessionAck || ackFrame.IsEncrypted() || ackFrame.Channel != proto.ChannelControl {
		t.Fatalf("bad ACK frame: type=%s encrypted=%v channel=%d",
			ackFrame.Type, ackFrame.IsEncrypted(), ackFrame.Channel)
	}
	var ack proto.SessionAck
	if err := proto.Unmarshal(ackFrame.Payload, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Version != int(proto.Version) || ack.SessionID != sid {
		t.Fatalf("ACK = %+v, want version %d id %q", ack, proto.Version, sid)
	}

	if err := tt.handle(proto.Frame{
		Version: proto.Version,
		Type:    proto.TPeerLost,
		Payload: proto.Marshal(proto.PeerLost{Role: "client"}),
	}); err != nil {
		t.Fatalf("PEER_LOST: %v", err)
	}
	if a.sessionActive.Load() || tt.session.Load() != nil {
		t.Fatal("session survived PEER_LOST")
	}
}

func TestTunnelRejectsMalformedSessionInit(t *testing.T) {
	valid, sid := sessionInitFrame(t)
	tests := []struct {
		name  string
		frame proto.Frame
	}{
		{
			name: "encrypted",
			frame: proto.Frame{
				Version: proto.Version, Type: proto.TSessionInit, Flags: proto.FlagEncrypted,
				Payload: valid.Payload,
			},
		},
		{
			name: "data channel",
			frame: proto.Frame{
				Version: proto.Version, Type: proto.TSessionInit, Channel: 1,
				Payload: valid.Payload,
			},
		},
		{
			name: "wrong version",
			frame: proto.Frame{
				Version: proto.Version, Type: proto.TSessionInit,
				Payload: proto.Marshal(proto.SessionInit{Version: 99, SessionID: sid}),
			},
		},
		{
			name: "bad session id",
			frame: proto.Frame{
				Version: proto.Version, Type: proto.TSessionInit,
				Payload: proto.Marshal(proto.SessionInit{Version: int(proto.Version), SessionID: "!!!"}),
			},
		},
		{
			name: "short session id",
			frame: proto.Frame{
				Version: proto.Version, Type: proto.TSessionInit,
				Payload: proto.Marshal(proto.SessionInit{
					Version: int(proto.Version), SessionID: base64.RawURLEncoding.EncodeToString([]byte("short")),
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr, a, _ := testTunnel(t)
			if err := tr.handle(tt.frame); err == nil {
				t.Fatal("malformed SESSION_INIT accepted")
			}
			if a.sessionActive.Load() || tr.session.Load() != nil {
				t.Fatal("malformed SESSION_INIT activated a session")
			}
		})
	}
}

func TestTunnelRejectsUnencryptedStreamFrames(t *testing.T) {
	for _, typ := range []proto.Type{proto.TOpen, proto.TData, proto.TClose} {
		t.Run(typ.String(), func(t *testing.T) {
			tt, _, _ := testTunnel(t)
			err := tt.handle(proto.Frame{Version: proto.Version, Type: typ, Channel: 1})
			if err == nil {
				t.Fatal("unencrypted stream frame accepted")
			}
		})
	}
}

func TestTunnelRejectsWrongDirection(t *testing.T) {
	tt, _, _ := testTunnel(t)
	err := tt.handle(proto.Frame{Version: proto.Version, Type: proto.TOpenOK, Channel: 1})
	if err == nil {
		t.Fatal("agent-to-client frame accepted from client")
	}
}

func TestTunnelFailAllClosesChannels(t *testing.T) {
	tt, a, _ := testTunnel(t)
	target, app := net.Pipe()
	defer app.Close()

	c := &channel{id: 7, t: tt}
	c.setConn(target)
	tt.chMu.Lock()
	tt.channels[c.id] = c
	tt.chMu.Unlock()
	a.activeChans.Add(1)

	tt.failAll("test")

	if tt.channel(c.id) != nil {
		t.Fatal("channel still registered")
	}
	if a.activeChans.Load() != 0 {
		t.Fatalf("active channels = %d, want 0", a.activeChans.Load())
	}
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if !closed {
		t.Fatal("channel not closed")
	}
	_ = app.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := app.Read(make([]byte, 1)); err == nil {
		t.Fatal("target connection still open")
	}
}

func TestTunnelSlowTargetDoesNotStallReader(t *testing.T) {
	tt, a, fl := testTunnel(t)
	init, sid := sessionInitFrame(t)
	if err := tt.handle(init); err != nil {
		t.Fatalf("SESSION_INIT: %v", err)
	}
	id, err := base64.RawURLEncoding.DecodeString(sid)
	if err != nil {
		t.Fatal(err)
	}
	clientSess, err := secure.NewSession(a.e2eKey, id, "client")
	if err != nil {
		t.Fatal(err)
	}

	target, app := net.Pipe()
	defer app.Close()
	c := newChannel(9, tt, tt.session.Load(), false)
	if !c.setConn(target) {
		t.Fatal("setConn failed")
	}
	tt.chMu.Lock()
	tt.channels[c.id] = c
	tt.chMu.Unlock()
	a.activeChans.Add(1)
	go tt.writeTarget(c)
	t.Cleanup(c.close)

	frames := make([]proto.Frame, 3)
	for i := range frames {
		frames[i], err = clientSess.SealFrame(proto.TData, c.id, []byte("blocked"))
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
		t.Fatal("tunnel reader stalled behind a slow target write")
	}
	pong := false
	for _, f := range fl.snapshot() {
		if f.Type == proto.TPong {
			pong = true
		}
	}
	if !pong {
		t.Fatal("no PONG after slow target write")
	}
}

func TestTunnelSessionInitRequiresNodeKeyID(t *testing.T) {
	tt, a, fl := testTunnel(t)
	a.e2eKey = bytes.Repeat([]byte{0x77}, secure.KeyLen)
	a.keyID = "node-2"
	init, sid := sessionInitFrame(t)
	if err := tt.handle(init); err == nil {
		t.Fatal("SESSION_INIT without a key id was accepted")
	}
	if a.sessionActive.Load() {
		t.Fatal("session activated after a key id mismatch")
	}
	f := proto.Frame{
		Version: proto.Version,
		Type:    proto.TSessionInit,
		Payload: proto.Marshal(proto.SessionInit{Version: int(proto.Version), SessionID: sid, KeyID: "node-2"}),
	}
	if err := tt.handle(f); err != nil {
		t.Fatalf("SESSION_INIT with key id: %v", err)
	}
	if !a.sessionActive.Load() {
		t.Fatal("session not active after matching key id")
	}
	frames := fl.snapshot()
	if len(frames) != 1 || frames[0].Type != proto.TSessionAck {
		t.Fatalf("ack frames = %d", len(frames))
	}
	var ack proto.SessionAck
	if err := proto.Unmarshal(frames[0].Payload, &ack); err != nil {
		t.Fatal(err)
	}
	if ack.KeyID != "node-2" {
		t.Fatalf("ack key id = %q, want node-2", ack.KeyID)
	}
}
