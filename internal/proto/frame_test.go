package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	cases := []Frame{
		{Version: Version, Type: TPing, Channel: ChannelControl},
		{Version: Version, Type: TData, Flags: FlagEncrypted, Channel: 1, Payload: []byte("hello")},
		{Version: Version, Type: TOpen, Channel: 42, Payload: []byte(`{"network":"tcp"}`)},
		{Version: Version, Type: TClose, Channel: 0xffffffff},
		{Version: Version, Type: TData, Channel: 7, Payload: bytes.Repeat([]byte{0xab}, MaxFrameLen)},
	}
	for i, want := range cases {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, want); err != nil {
			t.Fatalf("case %d: WriteFrame: %v", i, err)
		}
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("case %d: ReadFrame: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: round trip mismatch\n got: %+v\nwant: %+v", i, got, want)
		}
		if buf.Len() != 0 {
			t.Fatalf("case %d: %d bytes left over", i, buf.Len())
		}
	}
}

func TestWriteFrameRejectsOversize(t *testing.T) {
	var buf bytes.Buffer
	err := WriteFrame(&buf, Frame{Version: Version, Type: TData, Payload: make([]byte, MaxFrameLen+1)})
	if err == nil {
		t.Fatal("expected error for oversize frame")
	}
}

func TestReadFrameRejectsBadLength(t *testing.T) {
	var h [HeaderLen]byte
	binary.BigEndian.PutUint32(h[0:4], MaxFrameLen+1)
	h[4] = Version
	var buf bytes.Buffer
	buf.Write(h[:])
	if _, err := ReadFrame(&buf); err == nil {
		t.Fatal("expected error for oversize declared length")
	}
}

func TestReadFrameRejectsUnknownVersion(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, Frame{Version: Version, Type: TPing}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	raw[4] = Version + 1
	if _, err := ReadFrame(bytes.NewReader(raw)); err == nil {
		t.Fatal("expected error for unknown version")
	}
}

func TestReadFrameTruncated(t *testing.T) {
	full := Frame{Version: Version, Type: TData, Channel: 3, Payload: bytes.Repeat([]byte("x"), 64)}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, full); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	for _, n := range []int{0, 5, HeaderLen - 1, HeaderLen, HeaderLen + 10, len(raw) - 1} {
		if _, err := ReadFrame(bytes.NewReader(raw[:n])); err == nil {
			t.Fatalf("expected error for truncated input of %d bytes", n)
		} else if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Fatalf("unexpected error type for %d bytes: %v", n, err)
		}
	}
}

func TestTypeString(t *testing.T) {
	if got := TData.String(); got != "DATA" {
		t.Fatalf("TData.String() = %q", got)
	}
	if got := Type(200).String(); got != "TYPE(200)" {
		t.Fatalf("unknown type string = %q", got)
	}
}

func FuzzReadFrame(f *testing.F) {
	seeds := [][]byte{
		{},
		{0, 0, 0, 0, 1, 9, 0, 0, 0, 0, 0, 0},
		{0, 0, 0, 1, 1, 15, 0, 1, 0, 0, 0, 1, 0},
		{0, 0, 0, 4, 1, 15, 1, 0, 0, 0, 0, 7, 1, 2, 3, 4},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fr, err := ReadFrame(bytes.NewReader(data))
		if err != nil {
			return
		}
		if fr.Version != Version {
			t.Fatalf("accepted version %d", fr.Version)
		}
		if len(fr.Payload) > MaxFrameLen {
			t.Fatalf("accepted payload of %d bytes", len(fr.Payload))
		}
		var buf bytes.Buffer
		if err := WriteFrame(&buf, fr); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if got, want := buf.Len(), HeaderLen+len(fr.Payload); got != want {
			t.Fatalf("encoded %d bytes, want %d", got, want)
		}
		rt, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("decode re-encoded frame: %v", err)
		}
		if rt.Type != fr.Type || rt.Flags != fr.Flags || rt.Channel != fr.Channel ||
			!bytes.Equal(rt.Payload, fr.Payload) {
			t.Fatalf("round trip changed frame: %+v -> %+v", fr, rt)
		}
	})
}

func TestPolicyMessagesRoundTrip(t *testing.T) {
	chunk := PolicyChunk{Digest: "abc", Seq: 2, Last: true, Data: []byte(`{"version":1}`)}
	f := Frame{Version: Version, Type: TPolicy, Payload: Marshal(chunk)}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, f); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if got.Type != TPolicy || got.Type.String() != "POLICY" {
		t.Fatalf("type = %v", got.Type)
	}
	var back PolicyChunk
	if err := Unmarshal(got.Payload, &back); err != nil {
		t.Fatal(err)
	}
	if back.Digest != chunk.Digest || back.Seq != chunk.Seq || !back.Last || string(back.Data) != string(chunk.Data) {
		t.Fatalf("chunk = %+v", back)
	}
	rep := PolicyDecision{Subjects: []string{"user:a", "group:g"}, Host: "example.com", IP: "203.0.113.10", Port: 443, Protocol: "tcp", Allow: false, RuleID: "deny-x", Reason: "matched deny rule deny-x"}
	if TPolicyDecision.String() != "POLICY_DECISION" {
		t.Fatalf("decision type string = %q", TPolicyDecision.String())
	}
	var backRep PolicyDecision
	if err := Unmarshal(Marshal(rep), &backRep); err != nil {
		t.Fatal(err)
	}
	if len(backRep.Subjects) != 2 || backRep.RuleID != rep.RuleID || backRep.Allow || backRep.Port != 443 {
		t.Fatalf("decision = %+v", backRep)
	}
}

func TestHasFeature(t *testing.T) {
	if !HasFeature([]string{"other", FeaturePolicyV1}, FeaturePolicyV1) || HasFeature(nil, FeaturePolicyV1) || HasFeature([]string{"POLICY-V1"}, FeaturePolicyV1) {
		t.Fatal("HasFeature mismatch")
	}
}
