package magic

import (
	"bytes"
	"errors"
	"slices"
)

const (
	// PacketLen is the standard Wake-on-LAN magic packet length (6 + 16*6).
	PacketLen = 102
	// SecureOnPacketLen is a Wake-on-LAN magic packet with a 6-byte SecureOn password.
	SecureOnPacketLen = 108
)

// ErrInvalidPacket indicates a malformed Wake-on-LAN magic packet.
var ErrInvalidPacket = errors.New("invalid magic packet")

var syncHeader = [6]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

// Build constructs a standard 102-byte Wake-on-LAN magic packet for m.
func Build(m MAC) []byte {
	pkt := make([]byte, PacketLen)
	copy(pkt[:6], syncHeader[:])
	for i := range 16 {
		off := 6 + i*6
		copy(pkt[off:off+6], m[:])
	}
	return pkt
}

// Parse strictly validates a 102- or 108-byte magic packet and extracts the
// target MAC address and optional 6-byte SecureOn password.
func Parse(b []byte) (m MAC, password []byte, err error) {
	if len(b) != PacketLen && len(b) != SecureOnPacketLen {
		return MAC{}, nil, ErrInvalidPacket
	}
	if !bytes.Equal(b[:6], syncHeader[:]) {
		return MAC{}, nil, ErrInvalidPacket
	}

	copy(m[:], b[6:12])
	if validateMAC(m) != nil {
		return MAC{}, nil, ErrInvalidPacket
	}
	for i := 1; i < 16; i++ {
		off := 6 + i*6
		if !bytes.Equal(b[off:off+6], m[:]) {
			return MAC{}, nil, ErrInvalidPacket
		}
	}

	if len(b) == SecureOnPacketLen {
		password = slices.Clone(b[PacketLen:SecureOnPacketLen])
	}
	return m, password, nil
}
