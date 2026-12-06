package main

import (
	"testing"
)

func TestRelayCLIFlagsAndErrors(t *testing.T) {
	if code := run([]string{"--version"}); code != 0 {
		t.Fatalf("--version exit code = %d, want 0", code)
	}
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("--help exit code = %d, want 0", code)
	}
	if code := run([]string{"--listen", ":8009", "-p", "8009"}); code != 2 {
		t.Fatalf("conflicting flags exit code = %d, want 2", code)
	}
	if code := run([]string{"--unknown-flag"}); code != 2 {
		t.Fatalf("unknown flag exit code = %d, want 2", code)
	}
}
