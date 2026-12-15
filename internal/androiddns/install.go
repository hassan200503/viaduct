// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Adapted for Viaduct from tailscale.com/feature/androiddns (v1.106.6).

//go:build linux

package androiddns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// resolvConfPath is the path of the system resolv.conf. It's a
// variable so tests can substitute a temporary file.
var resolvConfPath = "/etc/resolv.conf"

// propertiesPath is the bionic property service's backing store. It's
// a variable so tests can substitute a path.
var propertiesPath = "/dev/__properties__"

var (
	installMu sync.Mutex
	// source records which resolver strategy Install activated:
	// "netd", "resolv.conf", or "" for none. It's guarded by
	// installMu and read by Source.
	source string
)

// Install switches net.DefaultResolver to a resolver that works on
// Android, if one is needed. It returns "" when the default resolver
// is usable as is or no Android strategy is available, otherwise
// "netd" or "resolv.conf" naming the activated strategy.
//
// It is safe to call more than once; only the first call does
// anything, and later calls return the same result.
//
// On a normal Linux system /etc/resolv.conf exists and Install does
// nothing. On Android without cgo, Go's resolver has no nameservers
// (there is no /etc/resolv.conf) and every lookup is sent to localhost
// port 53, where nothing is listening. Install first tries the system
// resolver daemon (dnsproxyd), the same one bionic's getaddrinfo uses.
// If the daemon isn't reachable but Termux's $PREFIX/etc/resolv.conf
// lists nameservers, it falls back to querying those directly.
func Install() string {
	installMu.Lock()
	defer installMu.Unlock()

	if source != "" {
		return source
	}
	if resolvConfUsable(resolvConfPath) {
		return ""
	}
	if !onAndroid() {
		return ""
	}
	if available() {
		net.DefaultResolver.PreferGo = true
		net.DefaultResolver.Dial = resolverDial
		source = "netd"
		return source
	}
	if servers := termuxResolvers(); len(servers) > 0 {
		installDirectResolver(servers)
		source = "resolv.conf"
		return source
	}
	return ""
}

// Source reports the resolver strategy Install activated, or "" if it
// didn't activate one. It is intended for diagnostics.
func Source() string {
	installMu.Lock()
	defer installMu.Unlock()
	return source
}

// onAndroid reports whether the process is running on Android, even
// if it's a GOOS=linux binary running under an Android kernel. For
// that case it checks for /dev/__properties__, the bionic property
// service's backing store, which has existed on every Android version
// since 5.0, is stat-able by all processes because every app's libc
// reads properties, and is never present on regular Linux systems.
func onAndroid() bool {
	if runtime.GOOS == "android" {
		return true
	}
	_, err := os.Stat(propertiesPath)
	return err == nil
}

// resolvConfServers returns the nameservers in the resolv.conf at
// path as IP:port dial addresses, or nil if there are none.
func resolvConfServers(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		servers = append(servers, net.JoinHostPort(addr.String(), "53"))
		if len(servers) == 3 {
			break
		}
	}
	return servers
}

// resolvConfUsable reports whether the resolver config at path names
// at least one usable server, in which case Go's own resolver can
// reach it without help.
func resolvConfUsable(path string) bool {
	return len(resolvConfServers(path)) > 0
}

// termuxResolvers returns the nameservers configured in Termux's
// $PREFIX/etc/resolv.conf, if any. This is the file the Termux
// "resolv-conf" package (or a user) writes when Android's own resolver
// can't be used, for example inside a proot distribution.
func termuxResolvers() []string {
	prefix := strings.TrimSpace(os.Getenv("PREFIX"))
	if prefix == "" {
		return nil
	}
	return resolvConfServers(filepath.Join(prefix, "etc", "resolv.conf"))
}

// installDirectResolver points net.DefaultResolver at servers instead
// of localhost:53. It's a last resort for Android environments where
// dnsproxyd isn't reachable but a resolv.conf exists.
func installDirectResolver(servers []string) {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		var firstErr error
		for _, server := range servers {
			c, err := d.DialContext(ctx, network, server)
			if err == nil {
				return c, nil
			}
			if firstErr == nil {
				firstErr = err
			}
		}
		return nil, firstErr
	}
}
