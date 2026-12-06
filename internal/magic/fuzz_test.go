package magic

import (
	"bytes"
	"testing"
)

func FuzzMagic(f *testing.F) {
	f.Add("AA:BB:CC:DD:EE:FF", []byte(nil))
	f.Add("aa-bb-cc-dd-ee-ff", Build(MAC{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}))
	f.Add("00:00:00:00:00:00", make([]byte, 108))
	f.Add("aabbccddeeff", append(Build(MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}), 1, 2, 3, 4, 5, 6))

	f.Fuzz(func(t *testing.T, s string, pkt []byte) {
		if m, err := ParseMAC(s); err == nil {
			if validateMAC(m) != nil {
				t.Fatalf("ParseMAC(%q) returned invalid MAC %v", s, m)
			}
			built := Build(m)
			parsed, pass, err := Parse(built)
			if err != nil {
				t.Fatalf("Parse(Build(%v)) unexpected error: %v", m, err)
			}
			if parsed != m || pass != nil {
				t.Fatalf("round-trip mismatch: got (%v, %v), want (%v, nil)", parsed, pass, m)
			}
			if _, err := ParseMAC(m.String()); err != nil {
				t.Fatalf("ParseMAC(m.String()) failed for %q: %v", m.String(), err)
			}
		}

		if m, pass, err := Parse(pkt); err == nil {
			if len(pkt) != PacketLen && len(pkt) != SecureOnPacketLen {
				t.Fatalf("Parse succeeded for unexpected length %d", len(pkt))
			}
			if validateMAC(m) != nil {
				t.Fatalf("Parse returned invalid MAC %v", m)
			}
			if len(pkt) == SecureOnPacketLen {
				if len(pass) != 6 || !bytes.Equal(pass, pkt[PacketLen:SecureOnPacketLen]) {
					t.Fatalf("password mismatch")
				}
			} else if pass != nil {
				t.Fatalf("expected nil password for 102-byte packet")
			}
		}
	})
}
