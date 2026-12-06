package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

// Resolver abstracts DNS lookup for target hostnames.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Policy enforces target IPv4 address restrictions against ForbiddenRanges,
// permitting explicit CIDR exceptions configured in Allow.
type Policy struct {
	Allow []netip.Prefix
}

// Check verifies that a is a valid, permitted IPv4 address.
func (p Policy) Check(a netip.Addr) error {
	a = a.Unmap()
	if !a.IsValid() {
		return ErrInvalidHost
	}
	if !a.Is4() {
		return ErrIPv6Unsupported
	}
	for _, allow := range p.Allow {
		if allow.Contains(a) {
			return nil
		}
	}
	for _, blocked := range ForbiddenRanges {
		if blocked.Contains(a) {
			return ErrForbidden
		}
	}
	return nil
}

// ResolveTarget parses host, resolves any hostname to IPv4 addresses within ctx,
// verifies ALL returned addresses against Policy, and returns the exact IPv4
// address to transmit to (eliminating DNS rebinding TOCTOU).
func (p Policy) ResolveTarget(ctx context.Context, r Resolver, host string) (netip.Addr, error) {
	h, err := ParseHost(host)
	if err != nil {
		return netip.Addr{}, err
	}
	if h.IsLiteral {
		if err := p.Check(h.Addr); err != nil {
			return netip.Addr{}, err
		}
		return h.Addr, nil
	}

	if r == nil {
		return netip.Addr{}, ErrLookupFailed
	}

	addrs, err := r.LookupNetIP(ctx, "ip4", h.Domain)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return netip.Addr{}, ErrNotFound
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound && !dnsErr.IsTimeout && !dnsErr.IsTemporary {
			return netip.Addr{}, ErrNotFound
		}
		return netip.Addr{}, ErrLookupFailed
	}
	if len(addrs) == 0 {
		return netip.Addr{}, ErrNotFound
	}

	for _, raw := range addrs {
		if err := p.Check(raw); err != nil {
			return netip.Addr{}, err
		}
	}
	return addrs[0].Unmap(), nil
}
