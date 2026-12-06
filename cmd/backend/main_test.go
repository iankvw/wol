package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBackendCLISubcommands(t *testing.T) {
	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("version exit code = %d, want 0", code)
	}
	if code := run([]string{"--version"}); code != 0 {
		t.Fatalf("--version exit code = %d, want 0", code)
	}
	if code := run([]string{"unknown-cmd"}); code != 2 {
		t.Fatalf("unknown-cmd exit code = %d, want 2", code)
	}
	if code := run([]string{"serve", "extra"}); code != 2 {
		t.Fatalf("serve extra exit code = %d, want 2", code)
	}

	t.Run("invalid config exits 2", func(t *testing.T) {
		t.Setenv("LISTEN_ADDR", "bad-addr")
		if code := run([]string{"serve"}); code != 2 {
			t.Fatalf("invalid config exit code = %d, want 2", code)
		}
	})

	t.Run("healthcheck success and failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("LISTEN_ADDR", fmt.Sprintf("127.0.0.1:%s", port))
		if code := run([]string{"healthcheck"}); code != 0 {
			t.Fatalf("healthcheck exit code = %d, want 0", code)
		}

		srv.Close()
		if code := run([]string{"healthcheck"}); code != 1 {
			t.Fatalf("closed server healthcheck exit code = %d, want 1", code)
		}
	})
}
