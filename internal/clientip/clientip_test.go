package clientip

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestResolverClientIP(t *testing.T) {
	trusted := DefaultTrustedPrefixes()

	tests := []struct {
		name     string
		resolver Resolver
		remote   string
		headers  map[string]string
		want     string
	}{
		{
			name:     "untrusted peer ignores XFF and custom header",
			resolver: Resolver{Header: "X-Real-IP", Hops: 1, Trusted: trusted},
			remote:   "198.51.100.42:54321",
			headers: map[string]string{
				"X-Real-IP":       "203.0.113.9",
				"X-Forwarded-For": "203.0.113.9",
			},
			want: "198.51.100.42",
		},
		{
			name:     "trusted peer header mode X-Real-IP",
			resolver: Resolver{Header: "X-Real-IP", Hops: 1, Trusted: trusted},
			remote:   "172.18.0.5:1234",
			headers: map[string]string{
				"X-Real-IP":       " 198.51.100.7 ",
				"X-Forwarded-For": "203.0.113.1, 198.51.100.7",
			},
			want: "198.51.100.7",
		},
		{
			name:     "trusted peer header mode invalid falls back to peer",
			resolver: Resolver{Header: "X-Real-IP", Trusted: trusted},
			remote:   "127.0.0.1:4567",
			headers:  map[string]string{"X-Real-IP": "not-an-ip"},
			want:     "127.0.0.1",
		},
		{
			name:     "trusted peer XFF hops 0 returns peer",
			resolver: Resolver{Hops: 0, Trusted: trusted},
			remote:   "127.0.0.1:1111",
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.9"},
			want:     "127.0.0.1",
		},
		{
			name:     "trusted peer XFF hops 1",
			resolver: Resolver{Hops: 1, Trusted: trusted},
			remote:   "172.18.0.2:1111",
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.1, 198.51.100.2"},
			want:     "198.51.100.2",
		},
		{
			name:     "trusted peer XFF hops 2",
			resolver: Resolver{Hops: 2, Trusted: trusted},
			remote:   "172.18.0.2:1111",
			headers:  map[string]string{"X-Forwarded-For": "1.1.1.1, 203.0.113.1, 198.51.100.2"},
			want:     "203.0.113.1",
		},
		{
			name:     "trusted peer XFF shorter than hops picks leftmost",
			resolver: Resolver{Hops: 5, Trusted: trusted},
			remote:   "172.18.0.2:1111",
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.1, 198.51.100.2"},
			want:     "203.0.113.1",
		},
		{
			name:     "trusted peer XFF malformed item falls back to peer",
			resolver: Resolver{Hops: 1, Trusted: trusted},
			remote:   "127.0.0.1:1111",
			headers:  map[string]string{"X-Forwarded-For": "203.0.113.1, bogus"},
			want:     "127.0.0.1",
		},
		{
			name:     "IPv4-mapped IPv6 peer is unmapped",
			resolver: Resolver{Hops: 1, Trusted: trusted},
			remote:   "[::ffff:127.0.0.1]:1111",
			headers:  map[string]string{"X-Forwarded-For": "::ffff:198.51.100.8"},
			want:     "198.51.100.8",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.RemoteAddr = tc.remote
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			got := tc.resolver.ClientIP(req)
			if got != netip.MustParseAddr(tc.want) {
				t.Fatalf("ClientIP() = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestKey(t *testing.T) {
	if got := Key(netip.MustParseAddr("1.2.3.4")); got != "1.2.3.4" {
		t.Fatalf("IPv4 Key = %q, want 1.2.3.4", got)
	}
	if got := Key(netip.MustParseAddr("::ffff:1.2.3.4")); got != "1.2.3.4" {
		t.Fatalf("mapped IPv4 Key = %q, want 1.2.3.4", got)
	}
	if got := Key(netip.MustParseAddr("2001:db8:abcd:0012:ffff:1234:5678:9abc")); got != "2001:db8:abcd:12::/64" {
		t.Fatalf("IPv6 Key = %q, want 2001:db8:abcd:12::/64", got)
	}
	if got := Key(netip.Addr{}); got != "unknown" {
		t.Fatalf("invalid Key = %q, want unknown", got)
	}
}
