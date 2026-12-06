package netguard

import (
	"errors"
	"net/netip"
	"strings"
)

var (
	// ErrInvalidHost indicates the target string is neither a valid IPv4 literal nor an ASCII hostname.
	ErrInvalidHost = errors.New("invalid target host")
	// ErrIPv6Unsupported indicates an IPv6 target literal, which is unsupported in v1.
	ErrIPv6Unsupported = errors.New("ipv6 target unsupported")
	// ErrNotFound indicates the hostname did not resolve to any IPv4 address.
	ErrNotFound = errors.New("target host not found")
	// ErrLookupFailed indicates a transient DNS failure or timeout.
	ErrLookupFailed = errors.New("target lookup failed")
	// ErrForbidden indicates the resolved or literal target address is in a blocked range.
	ErrForbidden = errors.New("target address forbidden")
)

// Host represents a validated target input, classified as either an IPv4 literal
// or an ASCII DNS hostname.
type Host struct {
	Addr      netip.Addr
	Domain    string
	IsLiteral bool
}

// ParseHost classifies s as an IPv4 literal, an unsupported IPv6 literal, an ASCII
// domain name, or an invalid host string.
func ParseHost(s string) (Host, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Host{}, ErrInvalidHost
	}

	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() && !addr.Is4In6() {
			return Host{}, ErrIPv6Unsupported
		}
		return Host{}, ErrInvalidHost
	}

	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" {
			if addr.Is6() {
				return Host{}, ErrIPv6Unsupported
			}
			return Host{}, ErrInvalidHost
		}
		u := addr.Unmap()
		if u.Is4() {
			return Host{Addr: u, IsLiteral: true}, nil
		}
		return Host{}, ErrIPv6Unsupported
	}

	domain := strings.TrimSuffix(s, ".")
	if !isValidDomain(domain) {
		return Host{}, ErrInvalidHost
	}
	return Host{Domain: domain}, nil
}

func isValidDomain(domain string) bool {
	if len(domain) < 1 || len(domain) > 253 {
		return false
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			if !isHostLabelChar(label[i]) {
				return false
			}
		}
	}
	// Reject all-numeric last labels so non-standard IP forms (e.g. 127.1, 2130706433, 010.0.0.1)
	// cannot fall through to DNS resolvers.
	last := labels[len(labels)-1]
	if isAllDigits(last) {
		return false
	}
	return true
}

func isHostLabelChar(c byte) bool {
	return (c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9') ||
		c == '-'
}

func isAllDigits(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
