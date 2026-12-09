package auth

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func token(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, TokenLen)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProofVerify(t *testing.T) {
	tok := token(t)
	ch := bytes.Repeat([]byte{1}, ChallengeLen)
	nonce := bytes.Repeat([]byte{2}, NonceLen)
	proof := Proof(tok, "agent", ch, nonce)
	if !Verify(tok, "agent", ch, nonce, proof) {
		t.Fatal("valid proof rejected")
	}
}

func TestProofRejectsWrongInputs(t *testing.T) {
	tok := token(t)
	ch := bytes.Repeat([]byte{1}, ChallengeLen)
	nonce := bytes.Repeat([]byte{2}, NonceLen)
	proof := Proof(tok, "agent", ch, nonce)

	otherTok := token(t)
	cases := []struct {
		name      string
		token     []byte
		role      string
		challenge []byte
		nonce     []byte
		proof     []byte
	}{
		{"wrong token", otherTok, "agent", ch, nonce, proof},
		{"wrong role", tok, "client", ch, nonce, proof},
		{"wrong challenge", tok, "agent", bytes.Repeat([]byte{9}, ChallengeLen), nonce, proof},
		{"wrong nonce", tok, "agent", ch, bytes.Repeat([]byte{9}, NonceLen), proof},
		{"truncated proof", tok, "agent", ch, nonce, proof[:len(proof)-1]},
		{"empty proof", tok, "agent", ch, nonce, nil},
		{"empty token", nil, "agent", ch, nonce, proof},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if Verify(tc.token, tc.role, tc.challenge, tc.nonce, tc.proof) {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}

func TestChallengeReplayFails(t *testing.T) {
	tok := token(t)
	challenge1 := bytes.Repeat([]byte{1}, ChallengeLen)
	challenge2 := bytes.Repeat([]byte{2}, ChallengeLen)
	nonce := bytes.Repeat([]byte{3}, NonceLen)
	oldProof := Proof(tok, "client", challenge1, nonce)
	if Verify(tok, "client", challenge2, nonce, oldProof) {
		t.Fatal("replayed proof accepted on a new challenge")
	}
}

func TestFreshRandomness(t *testing.T) {
	a, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two challenges are identical")
	}
	n, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	if len(n) != NonceLen {
		t.Fatalf("nonce length = %d", len(n))
	}
}

func TestEnvelope(t *testing.T) {
	tok := token(t)
	enc := Encode(tok)
	got, err := DecodeEnvelope(enc, TokenLen)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, tok) {
		t.Fatal("envelope round trip mismatch")
	}
	if _, err := DecodeEnvelope(enc, TokenLen+1); err == nil {
		t.Fatal("expected length error")
	}
	if _, err := DecodeEnvelope("!!!", TokenLen); err == nil {
		t.Fatal("expected encoding error")
	}
	// Padded standard base64 is not the wire encoding.
	if _, err := DecodeEnvelope(base64.StdEncoding.EncodeToString(tok), TokenLen); err == nil {
		t.Fatal("expected padded base64 to be rejected")
	}
}
