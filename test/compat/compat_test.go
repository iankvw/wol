package compat

import (
	"context"
	"embed"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iankvw/wol/internal/backend"
	"github.com/iankvw/wol/internal/clientip"
	"github.com/iankvw/wol/internal/netguard"
	"github.com/iankvw/wol/internal/ratelimit"
)

//go:embed testdata/golden.json
var goldenFS embed.FS

type goldenCase struct {
	Method          string `json:"method"`
	Path            string `json:"path"`
	ContentType     string `json:"contentType"`
	Body            string `json:"body"`
	Status          int    `json:"status"`
	RespContentType string `json:"respContentType"`
	Success         bool   `json:"success"`
	Message         string `json:"message"`
	ExpectSent      bool   `json:"expectSent"`
	ExpectPort      uint16 `json:"expectPort"`
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeResolver struct{}

func (fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch host {
	case "myhome.example.net":
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	case "missing.example.net":
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	case "servfail.example.net":
		return nil, &net.DNSError{Err: "server failure", Name: host, IsTemporary: true}
	default:
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
}

type spySender struct {
	mu   sync.Mutex
	sent []netip.AddrPort
}

func (s *spySender) Send(_ context.Context, dst netip.AddrPort, _ []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, dst)
	return nil
}

func (s *spySender) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sent)
}

func (s *spySender) Last() netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sent[len(s.sent)-1]
}

func setupCompatServer(t *testing.T) (*httptest.Server, *fakeClock, *spySender) {
	t.Helper()
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	shortLim := ratelimit.New(ratelimit.Policy{Limit: 1, Window: time.Second}, clk.Now, 1000)
	longLim := ratelimit.New(ratelimit.Policy{Limit: 20, Window: time.Hour}, clk.Now, 1000)
	snd := &spySender{}

	h, err := backend.NewHandler(backend.Options{
		ClientIP: clientip.Resolver{
			Header:  "X-Real-IP",
			Hops:    1,
			Trusted: clientip.DefaultTrustedPrefixes(),
		},
		Limiter:        &ratelimit.Chain{Short: shortLim, Long: longLim},
		Policy:         netguard.Policy{Allow: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}},
		Resolver:       fakeResolver{},
		Sender:         snd,
		MaxConcurrent:  16,
		DNSTimeout:     2 * time.Second,
		RequestTimeout: 5 * time.Second,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, clk, snd
}

func TestCompatGoldenCases(t *testing.T) {
	raw, err := goldenFS.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]goldenCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}

	srv, clk, snd := setupCompatServer(t)
	client := srv.Client()

	i := 0
	for id, tc := range cases {
		t.Run(id, func(t *testing.T) {
			i++
			clk.Advance(2 * time.Second)
			before := snd.Count()

			req, err := http.NewRequest(tc.Method, srv.URL+tc.Path, strings.NewReader(tc.Body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", tc.ContentType)
			// Isolate each golden case's client IP so the 20/h quota is independent.
			req.Header.Set("X-Real-IP", "198.51.100."+string(rune('1'+i%8)))

			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != tc.Status {
				t.Fatalf("%s status = %d, want %d", id, resp.StatusCode, tc.Status)
			}
			if gotCT := resp.Header.Get("Content-Type"); gotCT != tc.RespContentType {
				t.Fatalf("%s Content-Type = %q, want %q", id, gotCT, tc.RespContentType)
			}

			body, _ := io.ReadAll(resp.Body)
			var got struct {
				Success bool   `json:"success"`
				Message string `json:"message"`
			}
			if err := json.Unmarshal(body, &got); err != nil {
				t.Fatalf("%s invalid JSON %q: %v", id, string(body), err)
			}
			if got.Success != tc.Success || got.Message != tc.Message {
				t.Fatalf("%s JSON = %+v, want {Success:%v Message:%q}", id, got, tc.Success, tc.Message)
			}
			if tc.ExpectSent {
				if snd.Count() != before+1 || snd.Last().Port() != tc.ExpectPort {
					t.Fatalf("%s send mismatch: count %d->%d port=%d", id, before, snd.Count(), snd.Last().Port())
				}
			} else if snd.Count() != before {
				t.Fatalf("%s expected no send", id)
			}
		})
	}
}

func TestCompatMatrixRemainingCases(t *testing.T) {
	srv, clk, snd := setupCompatServer(t)
	client := srv.Client()

	post := func(ip, path, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", ip)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	t.Run("C-07 short 429 and RateLimit headers", func(t *testing.T) {
		ip := "198.51.100.101"
		r1, _ := post(ip, "/api/v1/wol", `{"targetIp":"203.0.113.10","macAddress":"AA:BB:CC:DD:EE:FF","port":9}`)
		if r1.StatusCode != 200 ||
			r1.Header.Get("RateLimit-Policy") != "20;w=3600" ||
			r1.Header.Get("RateLimit-Limit") != "20" ||
			r1.Header.Get("RateLimit-Remaining") != "19" ||
			r1.Header.Get("RateLimit-Reset") != "3600" {
			t.Fatalf("C-07 first response mismatch: status=%d headers=%+v", r1.StatusCode, r1.Header)
		}

		r2, b2 := post(ip, "/api/v1/wol", `{"targetIp":"203.0.113.10","macAddress":"AA:BB:CC:DD:EE:FF","port":9}`)
		if r2.StatusCode != 429 ||
			r2.Header.Get("RateLimit-Policy") != "1;w=1" ||
			r2.Header.Get("RateLimit-Limit") != "1" ||
			r2.Header.Get("RateLimit-Remaining") != "0" ||
			r2.Header.Get("RateLimit-Reset") != "1" ||
			r2.Header.Get("Retry-After") != "1" {
			t.Fatalf("C-07 second response headers mismatch: status=%d headers=%+v", r2.StatusCode, r2.Header)
		}
		if !strings.Contains(string(b2), backend.MsgShortRateLimited) {
			t.Fatalf("C-07 body = %s", string(b2))
		}
	})

	t.Run("C-08 hourly 429 on 21st request", func(t *testing.T) {
		ip := "198.51.100.102"
		for i := range 20 {
			clk.Advance(2 * time.Second)
			r, _ := post(ip, "/api/v1/wol", `{"targetIp":"203.0.113.10","macAddress":"AA:BB:CC:DD:EE:FF"}`)
			if r.StatusCode != 200 {
				t.Fatalf("request %d failed with %d", i+1, r.StatusCode)
			}
		}
		clk.Advance(2 * time.Second)
		r21, b21 := post(ip, "/api/v1/wol", `{"targetIp":"203.0.113.10","macAddress":"AA:BB:CC:DD:EE:FF"}`)
		if r21.StatusCode != 429 || r21.Header.Get("RateLimit-Policy") != "20;w=3600" || r21.Header.Get("Retry-After") == "" {
			t.Fatalf("C-08 21st response mismatch: status=%d headers=%+v", r21.StatusCode, r21.Header)
		}
		if !strings.Contains(string(b21), backend.MsgLongRateLimited) {
			t.Fatalf("C-08 body = %s", string(b21))
		}
	})

	t.Run("C-09 and C-10 GET success and failure HTML", func(t *testing.T) {
		clk.Advance(2 * time.Second)
		reqOK, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/wol?ip=203.0.113.10&mac=AA:BB:CC:DD:EE:FF", nil)
		reqOK.Header.Set("X-Real-IP", "198.51.100.103")
		respOK, err := client.Do(reqOK)
		if err != nil {
			t.Fatal(err)
		}
		bOK, _ := io.ReadAll(respOK.Body)
		respOK.Body.Close()
		if respOK.StatusCode != 200 || respOK.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
			!strings.Contains(string(bOK), "window.close();") || !strings.Contains(string(bOK), backend.MsgSuccess) {
			t.Fatalf("C-09 mismatch: status=%d body=%s", respOK.StatusCode, string(bOK))
		}

		reqErr, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/wol", nil)
		reqErr.Header.Set("X-Real-IP", "198.51.100.104")
		respErr, err := client.Do(reqErr)
		if err != nil {
			t.Fatal(err)
		}
		bErr, _ := io.ReadAll(respErr.Body)
		respErr.Body.Close()
		if respErr.StatusCode != 400 || respErr.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
			!strings.Contains(string(bErr), "#A91D3A") || !strings.Contains(string(bErr), backend.MsgMissingParams) {
			t.Fatalf("C-10 mismatch: status=%d body=%s", respErr.StatusCode, string(bErr))
		}
	})

	t.Run("C-12 wildcard paths", func(t *testing.T) {
		for idx, p := range []string{"/", "/wol", "/api/v1/wol/extra/sub"} {
			clk.Advance(2 * time.Second)
			r, b := post("198.51.100."+string(rune('1'+idx+20)), p, `{"targetIp":"203.0.113.10","macAddress":"AA:BB:CC:DD:EE:FF"}`)
			if r.StatusCode != 200 {
				t.Fatalf("path %s failed: %d %s", p, r.StatusCode, string(b))
			}
		}
	})

	t.Run("C-16 C-17 C-18 C-19 C-20", func(t *testing.T) {
		before := snd.Count()
		// C-16 HEAD
		reqHead, _ := http.NewRequest(http.MethodHead, srv.URL+"/api/v1/wol?ip=203.0.113.10&mac=AA:BB:CC:DD:EE:FF", nil)
		reqHead.Header.Set("X-Real-IP", "198.51.100.150")
		respHead, _ := client.Do(reqHead)
		respHead.Body.Close()
		if respHead.StatusCode != 405 {
			t.Fatalf("C-16 HEAD = %d, want 405", respHead.StatusCode)
		}

		// C-17 PUT
		reqPut, _ := http.NewRequest(http.MethodPut, srv.URL+"/api/v1/wol", nil)
		reqPut.Header.Set("X-Real-IP", "198.51.100.150")
		respPut, _ := client.Do(reqPut)
		bPut, _ := io.ReadAll(respPut.Body)
		respPut.Body.Close()
		if respPut.StatusCode != 405 || !strings.Contains(string(bPut), backend.MsgMethodNotAllowed) {
			t.Fatalf("C-17 PUT = %d %s", respPut.StatusCode, string(bPut))
		}

		// OPTIONS
		reqOpt, _ := http.NewRequest(http.MethodOptions, srv.URL+"/api/v1/wol", nil)
		reqOpt.Header.Set("X-Real-IP", "198.51.100.150")
		respOpt, _ := client.Do(reqOpt)
		respOpt.Body.Close()
		if respOpt.StatusCode != 204 || respOpt.Header.Get("Allow") != "GET, POST, OPTIONS" {
			t.Fatalf("OPTIONS = %d allow=%q", respOpt.StatusCode, respOpt.Header.Get("Allow"))
		}

		if snd.Count() != before {
			t.Fatalf("HEAD/PUT/OPTIONS should not send packets")
		}

		// C-19 /favicon.ico
		reqFav, _ := http.NewRequest(http.MethodGet, srv.URL+"/favicon.ico", nil)
		reqFav.Header.Set("X-Real-IP", "198.51.100.151")
		respFav, _ := client.Do(reqFav)
		respFav.Body.Close()
		if respFav.StatusCode != 404 {
			t.Fatalf("C-19 favicon = %d, want 404", respFav.StatusCode)
		}

		// C-18 GET 429
		reqGet1, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/wol?ip=203.0.113.10&mac=AA:BB:CC:DD:EE:FF", nil)
		reqGet1.Header.Set("X-Real-IP", "198.51.100.151")
		rG1, _ := client.Do(reqGet1)
		rG1.Body.Close()
		reqGet2, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/wol?ip=203.0.113.10&mac=AA:BB:CC:DD:EE:FF", nil)
		reqGet2.Header.Set("X-Real-IP", "198.51.100.151")
		rG2, _ := client.Do(reqGet2)
		rG2.Body.Close()
		if rG2.StatusCode != 429 || rG2.Header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("C-18 GET 429 = %d %q", rG2.StatusCode, rG2.Header.Get("Content-Type"))
		}

		// C-20 DNS NotFound (400) and DNS failure (502)
		rNF, bNF := post("198.51.100.152", "/api/v1/wol", `{"targetIp":"missing.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`)
		if rNF.StatusCode != 400 || !strings.Contains(string(bNF), backend.MsgHostNotFound) {
			t.Fatalf("C-20 NXDOMAIN = %d %s", rNF.StatusCode, string(bNF))
		}
		rSF, bSF := post("198.51.100.153", "/api/v1/wol", `{"targetIp":"servfail.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`)
		if rSF.StatusCode != 502 || !strings.Contains(string(bSF), backend.MsgLookupFailed) {
			t.Fatalf("C-20 servfail = %d %s", rSF.StatusCode, string(bSF))
		}
	})
}
