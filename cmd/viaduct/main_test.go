package main

import (
	"reflect"
	"testing"
)

func TestNormalizeArgs(t *testing.T) {
	self := "/data/data/com.termux/files/home/.viaduct-node/viaduct"
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "healthy invocation untouched",
			in:   []string{"version"},
			want: []string{"version"},
		},
		{
			name: "healthy subcommand with flags untouched",
			in:   []string{"agent", "-config", "agent.json"},
			want: []string{"agent", "-config", "agent.json"},
		},
		{
			name: "android argv insertion dropped",
			in:   []string{self, "version"},
			want: []string{"version"},
		},
		{
			name: "android argv insertion with flags dropped",
			in:   []string{self, "agent", "-config", "agent.json"},
			want: []string{"agent", "-config", "agent.json"},
		},
		{
			name: "relative path insertion dropped",
			in:   []string{"./viaduct", "version"},
			want: []string{"version"},
		},
		{
			name: "typo is never silently corrected",
			in:   []string{"agnet", "-config", "agent.json"},
			want: []string{"agnet", "-config", "agent.json"},
		},
		{
			name: "typo without a path separator stays rejected",
			in:   []string{"viaduct", "version"},
			want: []string{"viaduct", "version"},
		},
		{
			name: "path token with no following command is kept",
			in:   []string{self},
			want: []string{self},
		},
		{
			name: "empty args stay empty",
			in:   []string{},
			want: []string{},
		},
		{
			name: "known command equal to argv0 is not dropped",
			in:   []string{"version", "version"},
			want: []string{"version", "version"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeArgs(tc.in, self)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeArgs(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRunArgvEmitsJSON(t *testing.T) {
	// runArgv must always succeed and print one JSON line; smoke-test via the
	// run dispatcher so the "argv" case is covered end to end.
	if code := run([]string{"argv"}); code != 0 {
		t.Fatalf("run(argv) exit = %d, want 0", code)
	}
}
