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
