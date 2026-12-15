package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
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
			name: "android argv insertion before dns dropped",
			in:   []string{self, "dns", "api-v2.zrok.io"},
			want: []string{"dns", "api-v2.zrok.io"},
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

func TestRunDNSExitCodes(t *testing.T) {
	orig := lookupHost
	t.Cleanup(func() { lookupHost = orig })
	lookupHost = func(_ context.Context, host string) ([]string, error) {
		if host == "ok.example" {
			return []string{"::6", "1.2.3.4"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}

	if code := run([]string{"dns", "ok.example"}); code != 0 {
		t.Errorf("run(dns ok.example) = %d; want 0", code)
	}
	if code := run([]string{"dns", "ok.example", "bad.example"}); code != 1 {
		t.Errorf("run(dns bad.example) = %d; want 1", code)
	}
	if code := run([]string{"dns"}); code != 2 {
		t.Errorf("run(dns) = %d; want 2", code)
	}
}

func TestRunDNSJSON(t *testing.T) {
	orig := lookupHost
	t.Cleanup(func() { lookupHost = orig })
	lookupHost = func(_ context.Context, host string) ([]string, error) {
		return []string{"::6", "1.2.3.4"}, nil
	}

	out := captureStdout(t, func() {
		if code := run([]string{"dns", "-json", "example.com"}); code != 0 {
			t.Errorf("run(dns -json) = %d; want 0", code)
		}
	})
	var got dnsReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decoding %q: %v", out, err)
	}
	if got.Resolver != "system" {
		t.Errorf("resolver = %q; want %q", got.Resolver, "system")
	}
	if len(got.Results) != 1 || got.Results[0].Host != "example.com" {
		t.Fatalf("results = %+v", got.Results)
	}
	want := []string{"1.2.3.4", "::6"}
	if !reflect.DeepEqual(got.Results[0].Addrs, want) {
		t.Errorf("addrs = %v; want %v", got.Results[0].Addrs, want)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var b strings.Builder
		io.Copy(&b, r)
		done <- b.String()
	}()
	fn()
	os.Stdout = old
	w.Close()
	return <-done
}
