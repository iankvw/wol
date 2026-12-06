package magic

import (
	"errors"
	"testing"
)

func TestParseMAC(t *testing.T) {
	want := MAC{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}

	tests := []struct {
		name    string
		input   string
		want    MAC
		wantStr string
		wantErr bool
	}{
		{name: "colon upper", input: "AA:BB:CC:DD:EE:FF", want: want, wantStr: "AA:BB:CC:DD:EE:FF"},
		{name: "colon lower", input: "aa:bb:cc:dd:ee:ff", want: want, wantStr: "AA:BB:CC:DD:EE:FF"},
		{name: "dash upper", input: "AA-BB-CC-DD-EE-FF", want: want, wantStr: "AA:BB:CC:DD:EE:FF"},
		{name: "dash mixed case", input: "aA-Bb-cC-Dd-eE-Ff", want: want, wantStr: "AA:BB:CC:DD:EE:FF"},
		{name: "bare hex", input: "aabbccddeeff", want: want, wantStr: "AA:BB:CC:DD:EE:FF"},
		{name: "unicast LSB 0", input: "02:11:22:33:44:55", want: MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, wantStr: "02:11:22:33:44:55"},
		{name: "mixed separators", input: "AA:BB-CC:DD-EE:FF", wantErr: true},
		{name: "mixed single dash", input: "AA:BB:CC:DD:EE-FF", wantErr: true},
		{name: "dot separator", input: "AABB.CCDD.EEFF", wantErr: true},
		{name: "space separator", input: "AA BB CC DD EE FF", wantErr: true},
		{name: "leading space", input: " AA:BB:CC:DD:EE:FF", wantErr: true},
		{name: "trailing space", input: "AA:BB:CC:DD:EE:FF ", wantErr: true},
		{name: "too short", input: "AA:BB:CC:DD:EE", wantErr: true},
		{name: "too long", input: "AA:BB:CC:DD:EE:FF:00", wantErr: true},
		{name: "bare too short", input: "aabbccddee", wantErr: true},
		{name: "bare too long", input: "aabbccddeeff00", wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "non-hex", input: "ZZ:BB:CC:DD:EE:FF", wantErr: true},
		{name: "all zero", input: "00:00:00:00:00:00", wantErr: true},
		{name: "all ff", input: "FF:FF:FF:FF:FF:FF", wantErr: true},
		{name: "multicast 01", input: "01:00:5E:00:00:01", wantErr: true},
		{name: "multicast 33", input: "33:33:00:00:00:01", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMAC(tc.input)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidMAC) {
					t.Fatalf("ParseMAC(%q) err = %v, want ErrInvalidMAC", tc.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseMAC(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseMAC(%q) = %v, want %v", tc.input, got, tc.want)
			}
			if got.String() != tc.wantStr {
				t.Fatalf("MAC.String() = %q, want %q", got.String(), tc.wantStr)
			}
		})
	}
}
