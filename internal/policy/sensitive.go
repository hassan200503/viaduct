package policy

import (
	"net/netip"
	"strings"
)

// BuiltinDenySensitiveRuleID is returned in Decision.RuleID when the built-in
// sensitive-destination guard blocks a request.
const BuiltinDenySensitiveRuleID = "builtin-deny-sensitive"

type sensitivePrefix struct {
	prefix netip.Prefix
	label  string
}

var sensitivePrefixes = []sensitivePrefix{
	{netip.MustParsePrefix("0.0.0.0/8"), "unspecified"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared-cgnat"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.169.254/32"), "cloud-metadata"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("fd00:ec2::254/128"), "cloud-metadata"},
	{netip.MustParsePrefix("fc00::/7"), "private"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// SensitiveDestination reports whether req targets a sensitive address or
// reserved hostname (loopback, link-local, cloud metadata, private,
// unspecified, CGNAT, multicast, or IPv4-mapped IPv6 equivalents). It returns
// the reason label and true when blocked.
func SensitiveDestination(req Request) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Host), "."))
	switch {
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		return "loopback", true
	case host == "metadata.google.internal" || host == "metadata.goog":
		return "cloud-metadata", true
	}
	if reason, bad := checkSensitiveIP(req.IP); bad {
		return reason, true
	}
	if reason, bad := checkSensitiveIP(host); bad {
		return reason, true
	}
	return "", false
}

func checkSensitiveIP(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "", false
	}
	addr = addr.Unmap()
	for _, sp := range sensitivePrefixes {
		if sp.prefix.Contains(addr) {
			return sp.label, true
		}
	}
	return "", false
}
