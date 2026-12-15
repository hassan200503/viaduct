// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause
//
// Adapted for Viaduct from tailscale.com/feature/androiddns (v1.106.6).

//go:build !linux

// Package androiddns resolves DNS names on Android by speaking the
// dnsproxyd protocol to the system DNS resolver daemon. On other
// platforms the standard library resolver is already correct, so
// Install does nothing and Source is always empty.
package androiddns

// Install is a no-op on platforms whose resolver works without help.
// It always returns "".
func Install() string { return "" }

// Source reports which Android resolver strategy is active. It is
// always "" on platforms other than Linux and Android.
func Source() string { return "" }
