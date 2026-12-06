package version

import (
	"strings"
	"testing"
)

func TestStringAndResolve(t *testing.T) {
	v, c, bt := Resolve()
	if v == "" || c == "" || bt == "" {
		t.Fatalf("Resolve() returned empty field: v=%q c=%q bt=%q", v, c, bt)
	}
	s := String()
	if !strings.Contains(s, v) || !strings.Contains(s, "go=") {
		t.Fatalf("String() unexpected output: %q", s)
	}
}
