package logging

import (
	"bytes"
	"strings"
	"testing"
)

func TestLevels(t *testing.T) {
	tests := []struct {
		level     string
		wantDebug bool
		wantInfo  bool
	}{
		{"debug", true, true},
		{"DEBUG", true, true},
		{"info", false, true},
		{"", false, true},
		{"bogus", false, true},
		{"warn", false, false},
		{"error", false, false},
	}
	for _, tt := range tests {
		var buf bytes.Buffer
		l := New(tt.level, &buf)
		l.Debug("d")
		l.Info("i")
		out := buf.String()
		if got := strings.Contains(out, "msg=d"); got != tt.wantDebug {
			t.Errorf("level %q debug=%v, want %v (%q)", tt.level, got, tt.wantDebug, out)
		}
		if got := strings.Contains(out, "msg=i"); got != tt.wantInfo {
			t.Errorf("level %q info=%v, want %v (%q)", tt.level, got, tt.wantInfo, out)
		}
	}
}

func TestLogsAreStructured(t *testing.T) {
	var buf bytes.Buffer
	l := New("info", &buf)
	l.Info("relay connected", "role", "agent", "remote", "1.2.3.4:5")
	out := buf.String()
	for _, want := range []string{"msg=\"relay connected\"", "role=agent", "remote=1.2.3.4:5", "level=INFO"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q missing %q", out, want)
		}
	}
}
