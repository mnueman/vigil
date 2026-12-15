// Package webhook signs and delivers event notifications to tenant endpoints.
package webhook

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// Events that tenants can subscribe to.
var Events = map[string]bool{
	"invoice.finalized": true,
	"invoice.paid":      true,
	"invoice.overdue":   true,
	"invoice.voided":    true,
	"invoice.refunded":  true,
}

// ErrPrivateAddress is returned when a destination resolves to a non-public address.
var ErrPrivateAddress = errors.New("webhook: destination is not a public address")

// extraBlocked lists special-purpose ranges not covered by the netip predicates.
var extraBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
}

// PublicAddr reports whether ip is a globally routable unicast address.
func PublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, p := range extraBlocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// ValidateURL checks that raw is an acceptable webhook destination. Host names
// are not resolved here; the delivery client checks every address it connects to.
func ValidateURL(raw string, allowPrivate bool) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, errors.New("webhook URL is too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook URL: %w", err)
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowPrivate:
	default:
		return nil, errors.New("webhook URL must use https")
	}
	if u.User != nil {
		return nil, errors.New("webhook URL must not contain credentials")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("webhook URL must have a host")
	}
	if allowPrivate {
		return u, nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !PublicAddr(ip) {
			return nil, ErrPrivateAddress
		}
		return u, nil
	}
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	if !strings.Contains(name, ".") || name == "localhost" ||
		strings.HasSuffix(name, ".localhost") || strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".internal") {
		return nil, errors.New("webhook URL must use a public host name")
	}
	return u, nil
}
