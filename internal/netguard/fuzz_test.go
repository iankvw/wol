package netguard

import "testing"

func FuzzNetguard(f *testing.F) {
	f.Add("8.8.8.8")
	f.Add("192.168.0.1")
	f.Add("::ffff:10.0.0.1")
	f.Add("[::1]")
	f.Add("myhome.example.net.")
	f.Add("127.1")
	f.Add("host:9")
	f.Add("<img src=x onerror=alert(1)>")

	p := Policy{}
	f.Fuzz(func(t *testing.T, s string) {
		h, err := ParseHost(s)
		if err != nil {
			return
		}
		if h.IsLiteral {
			if !h.Addr.Is4() {
				t.Fatalf("ParseHost(%q) returned non-IPv4 literal %v", s, h.Addr)
			}
			_ = p.Check(h.Addr)
		} else if h.Domain == "" {
			t.Fatalf("ParseHost(%q) returned empty domain without literal", s)
		}
	})
}
