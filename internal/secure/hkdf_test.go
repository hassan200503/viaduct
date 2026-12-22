package secure

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// RFC 5869, Test Case 1.
func TestHKDFRFC5869Case1(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt := mustHex(t, "000102030405060708090a0b0c")
	info := mustHex(t, "f0f1f2f3f4f5f6f7f8f9")
	want := mustHex(t, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
	got, err := HKDF(ikm, salt, info, 42)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("HKDF mismatch\n got %x\nwant %x", got, want)
	}
}

func TestHKDFRejectsBadLength(t *testing.T) {
	if _, err := HKDF([]byte("x"), nil, nil, 0); err == nil {
		t.Fatal("expected error for zero length")
	}
	if _, err := HKDF([]byte("x"), nil, nil, 255*32+1); err == nil {
		t.Fatal("expected error for oversize length")
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDeriveNodeKeyIsolatesNodes(t *testing.T) {
	master := bytes.Repeat([]byte{0x11}, KeyLen)
	k1, err := DeriveNodeKey(master, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	k1Again, err := DeriveNodeKey(master, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := DeriveNodeKey(master, "node-2")
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != KeyLen || !bytes.Equal(k1, k1Again) {
		t.Fatal("per-node derivation is not stable")
	}
	if bytes.Equal(k1, master) || bytes.Equal(k2, master) {
		t.Fatal("node key equals the master key")
	}
	if bytes.Equal(k1, k2) {
		t.Fatal("two nodes derived the same key")
	}
	if _, err := DeriveNodeKey(master, ""); err == nil {
		t.Fatal("empty node id accepted")
	}
	if _, err := DeriveNodeKey([]byte{1}, "node-1"); err == nil {
		t.Fatal("short master key accepted")
	}
}

func TestNodeKeyEpochsAreDistinct(t *testing.T) {
	master := bytes.Repeat([]byte{7}, KeyLen)
	k1, err := DeriveNodeKeyEpoch(master, "node-1", 1)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := DeriveNodeKey(master, "node-1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, legacy) {
		t.Fatal("epoch 1 must match the original derivation")
	}
	k2, err := DeriveNodeKeyEpoch(master, "node-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	k3, err := DeriveNodeKeyEpoch(master, "node-1", 3)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k1, k2) || bytes.Equal(k2, k3) || bytes.Equal(k1, k3) {
		t.Fatal("different epochs derived the same key")
	}
	other, err := DeriveNodeKeyEpoch(master, "node-2", 2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(k2, other) {
		t.Fatal("different nodes derived the same epoch key")
	}
	if _, err := DeriveNodeKeyEpoch(master, "node-1", 0); err == nil {
		t.Fatal("epoch 0 was accepted")
	}
}

func TestNodeKeyIDRoundTrip(t *testing.T) {
	master := bytes.Repeat([]byte{9}, KeyLen)
	if got := NodeKeyID("node-1", 1); got != "node-1" {
		t.Fatalf("epoch 1 key id = %q", got)
	}
	if got := NodeKeyID("node-1", 4); got != "node-1@4" {
		t.Fatalf("epoch 4 key id = %q", got)
	}
	for _, tc := range []struct {
		id    string
		node  string
		epoch int
	}{
		{"node-7", "node-7", 1},
		{"node-7@2", "node-7", 2},
		{"node-7@15", "node-7", 15},
	} {
		node, epoch, err := ParseNodeKeyID(tc.id)
		if err != nil || node != tc.node || epoch != tc.epoch {
			t.Fatalf("ParseNodeKeyID(%q) = %q,%d,%v", tc.id, node, epoch, err)
		}
	}
	for _, bad := range []string{"", " node-1", "node-1@", "node-1@x", "node-1@0", "@2", "a@b@2"} {
		if _, _, err := ParseNodeKeyID(bad); err == nil {
			t.Fatalf("ParseNodeKeyID(%q) was accepted", bad)
		}
	}
	byID, err := DeriveNodeKeyByID(master, "node-1@3")
	if err != nil {
		t.Fatal(err)
	}
	direct, err := DeriveNodeKeyEpoch(master, "node-1", 3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(byID, direct) {
		t.Fatal("DeriveNodeKeyByID does not match DeriveNodeKeyEpoch")
	}
}
