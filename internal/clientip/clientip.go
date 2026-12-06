package clientip

import (
	"net/http"
	"net/netip"
	"strings"
)

// DefaultTrustedPrefixes returns the default loopback and RFC 1918/4193 proxy
// networks (e.g. local nginx and Docker bridge networks).
func DefaultTrustedPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
	}
}

// Resolver determines the client IP address from an incoming HTTP request while
// ensuring forwarding headers are only trusted when the direct peer is in Trusted.
type Resolver struct {
	Header  string
	Hops    int
	Trusted []netip.Prefix
}

// ClientIP returns the resolved client IP address for req.
func (r Resolver) ClientIP(req *http.Request) netip.Addr {
	peer := parseRemoteAddr(req.RemoteAddr)
	if !peer.IsValid() {
		return netip.Addr{}
	}
	if !r.isTrusted(peer) {
		return peer
	}

	if r.Header != "" {
		raw := strings.TrimSpace(req.Header.Get(r.Header))
		if raw == "" {
			return peer
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || !addr.IsValid() {
			return peer
		}
		return addr.Unmap().WithZone("")
	}

	if r.Hops <= 0 {
		return peer
	}

	xffVals := req.Header.Values("X-Forwarded-For")
	if len(xffVals) == 0 {
		return peer
	}

	var chain []netip.Addr
	for _, hdr := range xffVals {
		parts := strings.Split(hdr, ",")
		for _, p := range parts {
			s := strings.TrimSpace(p)
			if s == "" {
				return peer
			}
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.IsValid() {
				return peer
			}
			chain = append(chain, addr.Unmap().WithZone(""))
		}
	}
	if len(chain) == 0 {
		return peer
	}

	chain = append(chain, peer)
	idx := max(len(chain)-1-r.Hops, 0)
	return chain[idx]
}

// Key returns the rate-limit key for a: full address for IPv4, or /64 prefix
// for IPv6 to prevent trivial IPv6 rotation bypasses.
func Key(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return "unknown"
	}
	if a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

func (r Resolver) isTrusted(addr netip.Addr) bool {
	for _, p := range r.Trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func parseRemoteAddr(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return a.Unmap().WithZone("")
	}
	return netip.Addr{}
}
