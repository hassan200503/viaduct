package link

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

func TestPublicIPLookupIsOptIn(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer srv.Close()
	t.Cleanup(func() {
		SetPublicIPLookup(false, "")
		pubIPCache.mu.Lock()
		pubIPCache.ip, pubIPCache.at = "", time.Time{}
		pubIPCache.mu.Unlock()
	})

	SetPublicIPLookup(false, srv.URL)
	if got := publicIP(); got != "" || hits.Load() != 0 {
		t.Fatalf("disabled lookup: ip=%q hits=%d, want empty and no request", got, hits.Load())
	}

	SetPublicIPLookup(true, srv.URL)
	if got := publicIP(); got != "203.0.113.7" || hits.Load() != 1 {
		t.Fatalf("enabled lookup: ip=%q hits=%d, want parsed IP and one request", got, hits.Load())
	}
	if got := publicIP(); got != "203.0.113.7" || hits.Load() != 1 {
		t.Fatalf("cached lookup: ip=%q hits=%d, want one request total", got, hits.Load())
	}

	var hits2 atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits2.Add(1)
		_, _ = w.Write([]byte("198.51.100.9\n"))
	}))
	defer srv2.Close()

	SetPublicIPLookup(true, srv2.URL)
	if got := publicIP(); got != "198.51.100.9" || hits2.Load() != 1 {
		t.Fatalf("reconfigured lookup: ip=%q hits2=%d, want new IP and cache reset", got, hits2.Load())
	}

	SetPublicIPLookup(false, "")
	if publicIPOptions.url != "" {
		t.Fatalf("clearing lookup URL left %q", publicIPOptions.url)
	}
}
