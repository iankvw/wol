package magic

import (
	"bytes"
	"errors"
	"testing"
)

func TestBuildAndParse(t *testing.T) {
	mac := MAC{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	pkt := Build(mac)

	if len(pkt) != PacketLen {
		t.Fatalf("len(Build) = %d, want %d", len(pkt), PacketLen)
	}
	for i := range 6 {
		if pkt[i] != 0xFF {
			t.Fatalf("header byte %d = %#x, want 0xFF", i, pkt[i])
		}
	}
	for i := range 16 {
		off := 6 + i*6
		if !bytes.Equal(pkt[off:off+6], mac[:]) {
			t.Fatalf("MAC copy %d = %x, want %x", i, pkt[off:off+6], mac[:])
		}
	}

	gotMAC, gotPass, err := Parse(pkt)
	if err != nil {
		t.Fatalf("Parse(Build(mac)) error: %v", err)
	}
	if gotMAC != mac {
		t.Fatalf("Parse MAC = %v, want %v", gotMAC, mac)
	}
	if gotPass != nil {
		t.Fatalf("Parse password = %x, want nil", gotPass)
	}

	// SecureOn 108-byte packet
	pass := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02}
	securePkt := append(append([]byte(nil), pkt...), pass...)
	gotMAC, gotPass, err = Parse(securePkt)
	if err != nil {
		t.Fatalf("Parse(securePkt) error: %v", err)
	}
	if gotMAC != mac || !bytes.Equal(gotPass, pass) {
		t.Fatalf("Parse(securePkt) = (%v, %x), want (%v, %x)", gotMAC, gotPass, mac, pass)
	}
	// Ensure returned password is a clone, not aliasing input slice.
	securePkt[102] = 0x00
	if gotPass[0] != 0xDE {
		t.Fatalf("returned password aliased input slice")
	}
}

func TestParseRejectsInvalidPackets(t *testing.T) {
	validMAC := MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	base := Build(validMAC)

	// Helper to clone and mutate
	mutate := func(fn func([]byte)) []byte {
		b := append([]byte(nil), base...)
		fn(b)
		return b
	}

	// Build repeated-MAC packets with invalid MACs
	buildRaw := func(m MAC) []byte {
		b := make([]byte, PacketLen)
		copy(b[:6], syncHeader[:])
		for i := range 16 {
			copy(b[6+i*6:], m[:])
		}
		return b
	}

	tests := []struct {
		name string
		pkt  []byte
	}{
		{name: "empty", pkt: nil},
		{name: "length 101", pkt: base[:101]},
		{name: "length 103", pkt: append(append([]byte(nil), base...), 0x00)},
		{name: "length 109", pkt: append(append([]byte(nil), base...), 1, 2, 3, 4, 5, 6, 7)},
		{name: "bad header byte 0", pkt: mutate(func(b []byte) { b[0] = 0xFE })},
		{name: "bad header byte 5", pkt: mutate(func(b []byte) { b[5] = 0x00 })},
		{name: "block 0 mismatch", pkt: mutate(func(b []byte) { b[6] ^= 0x02 })},
		{name: "block 7 mismatch", pkt: mutate(func(b []byte) { b[6+7*6+3] ^= 0xFF })},
		{name: "block 15 mismatch", pkt: mutate(func(b []byte) { b[6+15*6+5] ^= 0x01 })},
		{name: "all-zero MAC", pkt: buildRaw(MAC{})},
		{name: "all-FF MAC", pkt: buildRaw(MAC{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})},
		{name: "multicast MAC", pkt: buildRaw(MAC{0x01, 0x00, 0x5E, 0x00, 0x00, 0x01})},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := Parse(tc.pkt); !errors.Is(err, ErrInvalidPacket) {
				t.Fatalf("Parse(%s) err = %v, want ErrInvalidPacket", tc.name, err)
			}
		})
	}
}
