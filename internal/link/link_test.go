package link

import (
	"strings"
	"testing"

	"github.com/hassan200503/viaduct/internal/proto"
)

func TestAuthErrorFromFrame(t *testing.T) {
	tests := []struct {
		name string
		f    proto.Frame
		want string
	}{
		{
			name: "role busy",
			f: proto.Frame{Type: proto.TAuthErr, Payload: proto.Marshal(proto.AuthErr{
				Code: "role_busy", Message: "role already connected",
			})},
			want: "link: relay rejected authentication (role_busy)",
		},
		{
			name: "empty code",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: proto.Marshal(proto.AuthErr{})},
			want: "link: relay rejected authentication (unknown)",
		},
		{
			name: "malformed payload",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: []byte("{")},
			want: "link: relay rejected authentication",
		},
		{
			name: "oversized payload",
			f:    proto.Frame{Type: proto.TAuthErr, Payload: make([]byte, proto.MaxControlLen+1)},
			want: "link: relay rejected authentication",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := authErrorFromFrame(tt.f)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %q, want %q", err, tt.want)
			}
		})
	}
}
