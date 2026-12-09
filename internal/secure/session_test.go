package secure

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/hassan200503/viaduct/internal/proto"
)

func newPair(t *testing.T) (client, agent *Session, key, id []byte) {
	t.Helper()
	key = make([]byte, KeyLen)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	id = make([]byte, SessionIDLen)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	var err error
	client, err = NewSession(key, id, "client")
	if err != nil {
		t.Fatal(err)
	}
	agent, err = NewSession(key, id, "agent")
	if err != nil {
		t.Fatal(err)
	}
	return client, agent, key, id
}

func TestSessionRoundTrip(t *testing.T) {
	client, agent, _, _ := newPair(t)
	for i := 0; i < 100; i++ {
		pt := bytes.Repeat([]byte{byte(i)}, 1+i*97)
		f, err := client.SealFrame(proto.TData, 7, pt)
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		if !f.IsEncrypted() {
			t.Fatal("sealed frame is not marked encrypted")
		}
		got, err := agent.OpenFrame(f)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("case %d: plaintext mismatch", i)
		}
	}
}

func TestSessionBothDirections(t *testing.T) {
	client, agent, _, _ := newPair(t)
	f, err := agent.SealFrame(proto.TData, 3, []byte("from-agent"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.OpenFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "from-agent" {
		t.Fatalf("got %q", got)
	}
}

func TestSessionRejectsTampering(t *testing.T) {
	client, agent, _, _ := newPair(t)
	base, err := client.SealFrame(proto.TData, 9, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(f *proto.Frame)
	}{
		{"payload bit", func(f *proto.Frame) { f.Payload[len(f.Payload)-1] ^= 1 }},
		{"nonce", func(f *proto.Frame) { f.Payload[0] = 1 }},
		{"type", func(f *proto.Frame) { f.Type = proto.TOpen }},
		{"channel", func(f *proto.Frame) { f.Channel = 10 }},
		{"flag cleared", func(f *proto.Frame) { f.Flags = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			f.Payload = append([]byte(nil), base.Payload...)
			tc.mutate(&f)
			if _, err := agent.OpenFrame(f); err == nil {
				t.Fatal("tampered frame accepted")
			}
		})
	}
}

func TestSessionRejectsReplay(t *testing.T) {
	client, agent, _, _ := newPair(t)
	f, err := client.SealFrame(proto.TData, 1, []byte("once"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.OpenFrame(f); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.OpenFrame(f); err == nil {
		t.Fatal("replayed frame accepted")
	}
}

func TestSessionRejectsWrongKeyAndID(t *testing.T) {
	_, agent, key, id := newPair(t)
	otherKey := make([]byte, KeyLen)
	copy(otherKey, key)
	otherKey[0] ^= 1
	wrongKey, err := NewSession(otherKey, id, "client")
	if err != nil {
		t.Fatal(err)
	}
	f, err := wrongKey.SealFrame(proto.TData, 1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.OpenFrame(f); err == nil {
		t.Fatal("frame with wrong key accepted")
	}

	otherID := make([]byte, SessionIDLen)
	copy(otherID, id)
	otherID[0] ^= 1
	wrongID, err := NewSession(key, otherID, "client")
	if err != nil {
		t.Fatal(err)
	}
	f2, err := wrongID.SealFrame(proto.TData, 1, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agent.OpenFrame(f2); err == nil {
		t.Fatal("frame with wrong session id accepted")
	}
}

func TestNewSessionValidation(t *testing.T) {
	if _, err := NewSession(make([]byte, 16), make([]byte, 16), "client"); err == nil {
		t.Fatal("expected bad key length error")
	}
	if _, err := NewSession(make([]byte, KeyLen), make([]byte, 8), "client"); err == nil {
		t.Fatal("expected bad session id error")
	}
	if _, err := NewSession(make([]byte, KeyLen), make([]byte, SessionIDLen), "relay"); err == nil {
		t.Fatal("expected unknown role error")
	}
}

func TestSealRejectsOversize(t *testing.T) {
	client, _, _, _ := newPair(t)
	if _, err := client.SealFrame(proto.TData, 1, make([]byte, proto.MaxFrameLen)); err == nil {
		t.Fatal("expected oversize plaintext error")
	}
}
