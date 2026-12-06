package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

type fakeResolver struct {
	fn func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (f fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return f.fn(ctx, network, host)
}

func TestForbiddenRangeBoundaries(t *testing.T) {
	p := Policy{}

	// Every forbidden range's start, end, and adjacent outside address.
	cases := []struct {
		prefix  string
		inside  []string
		outside []string
	}{
		{"0.0.0.0/8", []string{"0.0.0.0", "0.255.255.255"}, []string{"1.0.0.0"}},
		{"10.0.0.0/8", []string{"10.0.0.0", "10.255.255.255"}, []string{"9.255.255.255", "11.0.0.0"}},
		{"100.64.0.0/10", []string{"100.64.0.0", "100.127.255.255"}, []string{"100.63.255.255", "100.128.0.0"}},
		{"127.0.0.0/8", []string{"127.0.0.0", "127.255.255.255"}, []string{"126.255.255.255", "128.0.0.0"}},
		{"169.254.0.0/16", []string{"169.254.0.0", "169.254.169.254", "169.254.255.255"}, []string{"169.253.255.255", "169.255.0.0"}},
		{"172.16.0.0/12", []string{"172.16.0.0", "172.31.255.255"}, []string{"172.15.255.255", "172.32.0.0"}},
		{"192.0.0.0/24", []string{"192.0.0.0", "192.0.0.255"}, []string{"191.255.255.255", "192.0.1.0"}},
		{"192.0.2.0/24", []string{"192.0.2.0", "192.0.2.255"}, []string{"192.0.1.255", "192.0.3.0"}},
		{"192.88.99.0/24", []string{"192.88.99.0", "192.88.99.255"}, []string{"192.88.98.255", "192.88.100.0"}},
		{"192.168.0.0/16", []string{"192.168.0.0", "192.168.255.255"}, []string{"192.167.255.255", "192.169.0.0"}},
		{"198.18.0.0/15", []string{"198.18.0.0", "198.19.255.255"}, []string{"198.17.255.255", "198.20.0.0"}},
		{"198.51.100.0/24", []string{"198.51.100.0", "198.51.100.255"}, []string{"198.51.99.255", "198.51.101.0"}},
		{"203.0.113.0/24", []string{"203.0.113.0", "203.0.113.255"}, []string{"203.0.112.255", "203.0.114.0"}},
		{"224.0.0.0/4", []string{"224.0.0.0", "239.255.255.255"}, []string{"223.255.255.255"}},
		{"240.0.0.0/4", []string{"240.0.0.0", "255.255.255.255"}, []string{"223.255.255.255"}},
	}

	for _, tc := range cases {
		t.Run(tc.prefix, func(t *testing.T) {
			for _, ip := range tc.inside {
				addr := netip.MustParseAddr(ip)
				if err := p.Check(addr); !errors.Is(err, ErrForbidden) {
					t.Fatalf("Check(%s) = %v, want ErrForbidden", ip, err)
				}
			}
			for _, ip := range tc.outside {
				addr := netip.MustParseAddr(ip)
				if err := p.Check(addr); err != nil {
					t.Fatalf("Check(%s) = %v, want nil", ip, err)
				}
			}
		})
	}

	// Public IPv4 passes, including host addresses ending in .255 (e.g. /23 networks).
	for _, pub := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.255"} {
		if err := p.Check(netip.MustParseAddr(pub)); err != nil {
			t.Fatalf("Check(%s) unexpected err: %v", pub, err)
		}
	}

	// IPv4-mapped IPv6 private address is unmapped and rejected.
	if err := p.Check(netip.MustParseAddr("::ffff:10.0.0.1")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Check(::ffff:10.0.0.1) = %v, want ErrForbidden", err)
	}
	// Pure IPv6 address is rejected as unsupported.
	if err := p.Check(netip.MustParseAddr("2001:4860:4860::8888")); !errors.Is(err, ErrIPv6Unsupported) {
		t.Fatalf("Check(IPv6) = %v, want ErrIPv6Unsupported", err)
	}
}

func TestParseHost(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	// Build an exact 253-char domain: 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253
	domain253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 57) + ".com"
	if len(domain253) != 253 {
		t.Fatalf("test setup domain253 length = %d, want 253", len(domain253))
	}
	domain254 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 58) + ".com"

	tests := []struct {
		name    string
		input   string
		wantLit bool
		wantDom string
		wantErr error
	}{
		{name: "ipv4", input: "8.8.8.8", wantLit: true},
		{name: "ipv4 whitespace", input: "  8.8.8.8  ", wantLit: true},
		{name: "ipv4 mapped", input: "::ffff:8.8.8.8", wantLit: true},
		{name: "ipv6 loopback", input: "::1", wantErr: ErrIPv6Unsupported},
		{name: "ipv6 global", input: "2001:4860:4860::8888", wantErr: ErrIPv6Unsupported},
		{name: "ipv6 zone", input: "fe80::1%eth0", wantErr: ErrIPv6Unsupported},
		{name: "ipv6 bracketed", input: "[::1]", wantErr: ErrIPv6Unsupported},
		{name: "domain simple", input: "myhome.example.net", wantDom: "myhome.example.net"},
		{name: "domain trailing dot", input: "myhome.example.net.", wantDom: "myhome.example.net"},
		{name: "domain 253 chars", input: domain253, wantDom: domain253},
		{name: "domain 254 chars", input: domain254, wantErr: ErrInvalidHost},
		{name: "label 63", input: label63 + ".com", wantDom: label63 + ".com"},
		{name: "label 64", input: label64 + ".com", wantErr: ErrInvalidHost},
		{name: "empty", input: "   ", wantErr: ErrInvalidHost},
		{name: "single dot", input: ".", wantErr: ErrInvalidHost},
		{name: "double dot", input: "example.com..", wantErr: ErrInvalidHost},
		{name: "leading hyphen", input: "-bad.example.com", wantErr: ErrInvalidHost},
		{name: "trailing hyphen", input: "bad-.example.com", wantErr: ErrInvalidHost},
		{name: "non-standard ip 127.1", input: "127.1", wantErr: ErrInvalidHost},
		{name: "non-standard ip hex", input: "0x7f.0.0.1", wantErr: ErrInvalidHost},
		{name: "non-standard ip int", input: "2130706433", wantErr: ErrInvalidHost},
		{name: "non-standard ip octal", input: "010.0.0.1", wantErr: ErrInvalidHost},
		{name: "numeric TLD", input: "host.123", wantErr: ErrInvalidHost},
		{name: "non-ASCII", input: "한글.example.com", wantErr: ErrInvalidHost},
		{name: "host with port", input: "example.com:9", wantErr: ErrInvalidHost},
		{name: "ipv4 with port", input: "8.8.8.8:9", wantErr: ErrInvalidHost},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseHost(tc.input)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ParseHost(%q) err = %v, want %v", tc.input, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseHost(%q) unexpected error: %v", tc.input, err)
			}
			if got.IsLiteral != tc.wantLit {
				t.Fatalf("ParseHost(%q).IsLiteral = %v, want %v", tc.input, got.IsLiteral, tc.wantLit)
			}
			if !tc.wantLit && got.Domain != tc.wantDom {
				t.Fatalf("ParseHost(%q).Domain = %q, want %q", tc.input, got.Domain, tc.wantDom)
			}
		})
	}
}

func TestResolveTargetAndAllowPolicy(t *testing.T) {
	ctx := context.Background()

	t.Run("literal private rejected without resolver", func(t *testing.T) {
		p := Policy{}
		_, err := p.ResolveTarget(ctx, nil, "192.168.1.10")
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("got %v, want ErrForbidden", err)
		}
	})

	t.Run("literal private allowed via Allow", func(t *testing.T) {
		p := Policy{Allow: []netip.Prefix{netip.MustParsePrefix("192.168.0.10/32")}}
		got, err := p.ResolveTarget(ctx, nil, "192.168.0.10")
		if err != nil || got != netip.MustParseAddr("192.168.0.10") {
			t.Fatalf("got (%v, %v), want (192.168.0.10, nil)", got, err)
		}
		if _, err := p.ResolveTarget(ctx, nil, "192.168.0.11"); !errors.Is(err, ErrForbidden) {
			t.Fatalf("other private IP = %v, want ErrForbidden", err)
		}
	})

	t.Run("NXDOMAIN maps to ErrNotFound", func(t *testing.T) {
		r := fakeResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "missing.example.net", IsNotFound: true}
		}}
		_, err := (Policy{}).ResolveTarget(ctx, r, "missing.example.net")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	})

	t.Run("empty DNS result maps to ErrNotFound", func(t *testing.T) {
		r := fakeResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, nil
		}}
		_, err := (Policy{}).ResolveTarget(ctx, r, "empty.example.net")
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("got %v, want ErrNotFound", err)
		}
	})

	t.Run("timeout maps to ErrLookupFailed", func(t *testing.T) {
		r := fakeResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "i/o timeout", Name: "slow.example.net", IsTimeout: true}
		}}
		_, err := (Policy{}).ResolveTarget(ctx, r, "slow.example.net")
		if !errors.Is(err, ErrLookupFailed) {
			t.Fatalf("got %v, want ErrLookupFailed", err)
		}
	})

	t.Run("mixed public and private returns ErrForbidden", func(t *testing.T) {
		r := fakeResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{
				netip.MustParseAddr("1.1.1.1"),
				netip.MustParseAddr("10.0.0.5"),
			}, nil
		}}
		_, err := (Policy{}).ResolveTarget(ctx, r, "mixed.example.net")
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("got %v, want ErrForbidden", err)
		}
	})

	t.Run("localhost resolves to loopback and is forbidden", func(t *testing.T) {
		r := fakeResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
		_, err := (Policy{}).ResolveTarget(ctx, r, "localhost")
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("got %v, want ErrForbidden", err)
		}
	})

	t.Run("public resolution returns first address", func(t *testing.T) {
		r := fakeResolver{fn: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if network != "ip4" || host != "home.example.net" {
				t.Fatalf("unexpected lookup args: %q %q", network, host)
			}
			return []netip.Addr{
				netip.MustParseAddr("1.2.3.4"),
				netip.MustParseAddr("8.8.8.8"),
			}, nil
		}}
		got, err := (Policy{}).ResolveTarget(ctx, r, "home.example.net.")
		if err != nil || got != netip.MustParseAddr("1.2.3.4") {
			t.Fatalf("got (%v, %v), want (1.2.3.4, nil)", got, err)
		}
	})
}
