package client

import (
	"bytes"
	"context"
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
