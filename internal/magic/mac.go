package magic

import (
	"errors"
	"fmt"
)

// MAC represents a 48-bit IEEE 802 MAC address.
type MAC [6]byte

// ErrInvalidMAC indicates that a MAC address string or bytes failed validation.
var ErrInvalidMAC = errors.New("invalid MAC address")

// ParseMAC parses a unicast, non-zero, non-broadcast MAC address in one of three
// strict formats (case-insensitive, without trimming whitespace):
//   - AA:BB:CC:DD:EE:FF
//   - AA-BB-CC-DD-EE-FF
//   - AABBCCDDEEFF
//
// Mixing ':' and '-' separators returns ErrInvalidMAC.
func ParseMAC(s string) (MAC, error) {
	var m MAC
	switch len(s) {
	case 12:
		for i := range 6 {
			b, ok := parseHexByte(s[i*2], s[i*2+1])
			if !ok {
				return MAC{}, ErrInvalidMAC
			}
			m[i] = b
		}
	case 17:
		sep := s[2]
		if sep != ':' && sep != '-' {
			return MAC{}, ErrInvalidMAC
		}
		for i := range 6 {
			if i > 0 && s[i*3-1] != sep {
				return MAC{}, ErrInvalidMAC
			}
			b, ok := parseHexByte(s[i*3], s[i*3+1])
			if !ok {
				return MAC{}, ErrInvalidMAC
			}
			m[i] = b
		}
	default:
		return MAC{}, ErrInvalidMAC
	}

	if err := validateMAC(m); err != nil {
		return MAC{}, err
	}
	return m, nil
}

// String formats the MAC address as uppercase colon-separated hex pairs.
func (m MAC) String() string {
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		m[0], m[1], m[2], m[3], m[4], m[5])
}

func validateMAC(m MAC) error {
	var zeroMAC MAC
	broadcastMAC := MAC{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	if m == zeroMAC || m == broadcastMAC {
		return ErrInvalidMAC
	}
	// Reject multicast/group addresses (LSB of first octet == 1).
	if m[0]&0x01 != 0 {
		return ErrInvalidMAC
	}
	return nil
}

func parseHexByte(hi, lo byte) (byte, bool) {
	h, ok1 := parseHexNibble(hi)
	l, ok2 := parseHexNibble(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << 4) | l, true
}

func parseHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
