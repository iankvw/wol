package backend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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

	"github.com/iankvw/wol/internal/clientip"
	"github.com/iankvw/wol/internal/netguard"
	"github.com/iankvw/wol/internal/ratelimit"
)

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

type mockResolver struct {
	fn func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

func (m mockResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return m.fn(ctx, network, host)
}

type sentCall struct {
	dst     netip.AddrPort
	payload []byte
}

type mockSender struct {
	mu    sync.Mutex
	calls []sentCall
	fn    func(ctx context.Context, dst netip.AddrPort, payload []byte) error
}

func (m *mockSender) Send(ctx context.Context, dst netip.AddrPort, payload []byte) error {
	m.mu.Lock()
	m.calls = append(m.calls, sentCall{dst: dst, payload: append([]byte(nil), payload...)})
	fn := m.fn
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, dst, payload)
	}
	return nil
}

func (m *mockSender) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

func newTestHandler(t *testing.T, optsOverride func(*Options), logBuf *bytes.Buffer) (*Handler, *fakeClock, *mockSender) {
	t.Helper()
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	shortLim := ratelimit.New(ratelimit.Policy{Limit: 1, Window: time.Second}, clk.Now, 1000)
	longLim := ratelimit.New(ratelimit.Policy{Limit: 20, Window: time.Hour}, clk.Now, 1000)
	snd := &mockSender{}
	if logBuf == nil {
		logBuf = &bytes.Buffer{}
	}
	logger := slog.New(slog.NewTextHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	opts := Options{
		ClientIP: clientip.Resolver{
			Hops:    1,
			Trusted: clientip.DefaultTrustedPrefixes(),
		},
		Limiter: &ratelimit.Chain{Short: shortLim, Long: longLim},
		Policy:  netguard.Policy{},
		Resolver: mockResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
		}},
		Sender:         snd,
		MaxConcurrent:  4,
		DNSTimeout:     2 * time.Second,
		RequestTimeout: 5 * time.Second,
		Logger:         logger,
	}
	if optsOverride != nil {
		optsOverride(&opts)
	}
	h, err := NewHandler(opts)
	if err != nil {
		t.Fatalf("NewHandler() error: %v", err)
	}
	return h, clk, snd
}

func doReq(t *testing.T, h http.Handler, method, target, body string, headers map[string]string, remote string) *httptest.ResponseRecorder {
	t.Helper()
	var rbody io.Reader
	if body != "" {
		rbody = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rbody)
	if remote != "" {
		req.RemoteAddr = remote
	} else {
		req.RemoteAddr = "198.51.100.10:12345"
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRegressionP01SlowDNSAndSingleWriteInvariant(t *testing.T) {
	t.Run("slow DNS failure responds once", func(t *testing.T) {
		h, _, snd := newTestHandler(t, func(o *Options) {
			o.Resolver = mockResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
				time.Sleep(300 * time.Millisecond)
				return nil, errors.New("servfail")
			}}
		}, nil)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"slow.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "")
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502; body=%s", rec.Code, rec.Body.String())
		}
		if snd.CallCount() != 0 {
			t.Fatalf("expected 0 sends")
		}
	})

	t.Run("slow DNS success responds once", func(t *testing.T) {
		h, _, snd := newTestHandler(t, func(o *Options) {
			o.Resolver = mockResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
				time.Sleep(300 * time.Millisecond)
				return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
			}}
		}, nil)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"slow.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if snd.CallCount() != 1 {
			t.Fatalf("expected 1 send")
		}
	})

	t.Run("responseGuard suppresses duplicate write without panic", func(t *testing.T) {
		var buf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&buf, nil))
		rec := httptest.NewRecorder()
		g := newResponseGuard(rec, logger)
		g.writeJSON(http.StatusOK, true, MsgSuccess)
		g.writeJSON(http.StatusInternalServerError, false, MsgInternalError)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if !strings.Contains(buf.String(), "duplicate response write suppressed") {
			t.Fatalf("expected ERROR log for duplicate write, got %s", buf.String())
		}
		var out apiResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.Success {
			t.Fatalf("corrupted body after duplicate write: %q (%v)", rec.Body.String(), err)
		}
	})
}

func TestRegressionP02XSSAndCSP(t *testing.T) {
	h, _, snd := newTestHandler(t, func(o *Options) {
		o.Sender.(*mockSender).fn = func(context.Context, netip.AddrPort, []byte) error {
			return errors.New("<img src=x onerror=alert(1)> internal detail")
		}
	}, nil)

	// 1. Direct XSS payload in GET ip param
	rec := doReq(t, h, http.MethodGet, "/api/v1/wol?ip=%3Cimg%20src=x%20onerror=alert(1)%3E&mac=AA:BB:CC:DD:EE:FF", "", nil, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<img") || strings.Contains(body, "onerror") {
		t.Fatalf("XSS payload leaked into HTML body: %s", body)
	}
	verifyCSPMatchesScript(t, rec.Header().Get("Content-Security-Policy"), body)

	// 2. Internal error containing HTML must NEVER reach response
	rec2 := doReq(t, h, http.MethodGet, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", nil, "198.51.100.11:12345")
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec2.Code)
	}
	if strings.Contains(rec2.Body.String(), "<img") || strings.Contains(rec2.Body.String(), "internal detail") {
		t.Fatalf("internal error leaked into HTML response: %s", rec2.Body.String())
	}
	if snd.CallCount() != 1 {
		t.Fatalf("expected 1 send call")
	}
	verifyCSPMatchesScript(t, rec2.Header().Get("Content-Security-Policy"), rec2.Body.String())
}

func verifyCSPMatchesScript(t *testing.T, csp, htmlBody string) {
	t.Helper()
	if !strings.Contains(csp, "script-src 'sha256-") {
		t.Fatalf("CSP missing script-src sha256 hash: %q", csp)
	}
	scriptText, err := extractScriptBody(htmlBody)
	if err != nil {
		t.Fatalf("extractScriptBody error: %v", err)
	}
	sum := sha256.Sum256([]byte(scriptText))
	wantDirective := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if !strings.Contains(csp, wantDirective) {
		t.Fatalf("CSP %q does not contain %q", csp, wantDirective)
	}
}

func TestRegressionP04P07P08P11P13P15P18(t *testing.T) {
	t.Run("P-04 forbidden literal and resolved private domain", func(t *testing.T) {
		h, clk, snd := newTestHandler(t, func(o *Options) {
			o.Resolver = mockResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
			}}
		}, nil)

		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"192.168.0.1","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("private literal status = %d, want 403", rec.Code)
		}

		clk.Advance(time.Second)
		rec2 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"internal.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "")
		if rec2.Code != http.StatusForbidden {
			t.Fatalf("private domain status = %d, want 403", rec2.Code)
		}
		if snd.CallCount() != 0 {
			t.Fatalf("expected 0 UDP packets sent, got %d", snd.CallCount())
		}
	})

	t.Run("P-07 untrusted peer XFF spoofing cannot bypass rate limit", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		peer := "198.51.100.77:5000"
		r1 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.1"}, peer)
		if r1.Code != http.StatusOK {
			t.Fatalf("first request = %d, want 200", r1.Code)
		}
		r2 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json", "X-Forwarded-For": "203.0.113.2"}, peer)
		if r2.Code != http.StatusTooManyRequests {
			t.Fatalf("second request with spoofed XFF = %d, want 429", r2.Code)
		}
	})

	t.Run("P-08 static asset paths are 404 and do not consume rate limit", func(t *testing.T) {
		h, clk, _ := newTestHandler(t, nil, nil)
		for _, p := range []string{"/favicon.ico", "/api/v1/wol/favicon.ico", "/robots.txt", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"} {
			rec := doReq(t, h, http.MethodGet, p, "", nil, "198.51.100.88:1111")
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s status = %d, want 404", p, rec.Code)
			}
			if rec.Header().Get("Cache-Control") != "public, max-age=86400" {
				t.Fatalf("%s Cache-Control = %q", p, rec.Header().Get("Cache-Control"))
			}
		}
		clk.Advance(time.Second)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.88:1111")
		if rec.Code != http.StatusOK || rec.Header().Get("RateLimit-Remaining") != "19" {
			t.Fatalf("expected Remaining=19 after static assets, got code=%d rem=%s", rec.Code, rec.Header().Get("RateLimit-Remaining"))
		}
	})

	t.Run("P-11 invalid JSON returns clean JSON 400 and consumes rate limit", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		peer := "198.51.100.99:1111"
		r1 := doReq(t, h, http.MethodPost, "/api/v1/wol", "{bad",
			map[string]string{"Content-Type": "application/json"}, peer)
		if r1.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", r1.Code)
		}
		if ct := r1.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Fatalf("Content-Type = %q", ct)
		}
		if r1.Header().Get("RateLimit-Remaining") != "19" {
			t.Fatalf("expected rate limit consumed (Remaining=19), got %q", r1.Header().Get("RateLimit-Remaining"))
		}
		var out apiResponse
		if err := json.Unmarshal(r1.Body.Bytes(), &out); err != nil || out.Success || out.Message != MsgInvalidJSON {
			t.Fatalf("unexpected body: %s (%v)", r1.Body.String(), err)
		}
		r2 := doReq(t, h, http.MethodPost, "/api/v1/wol", "{bad",
			map[string]string{"Content-Type": "application/json"}, peer)
		if r2.Code != http.StatusTooManyRequests {
			t.Fatalf("immediate retry = %d, want 429", r2.Code)
		}
	})

	t.Run("P-13 GET 429 returns HTML", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		peer := "198.51.100.55:2222"
		_ = doReq(t, h, http.MethodGet, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", nil, peer)
		r2 := doReq(t, h, http.MethodGet, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", nil, peer)
		if r2.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, want 429", r2.Code)
		}
		if ct := r2.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Fatalf("GET 429 Content-Type = %q", ct)
		}
		if !strings.Contains(r2.Body.String(), MsgShortRateLimited) {
			t.Fatalf("GET 429 missing message: %s", r2.Body.String())
		}
	})

	t.Run("P-15 security headers and no X-Powered-By or ETag", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol", "{}",
			map[string]string{"Content-Type": "application/json"}, "")
		if rec.Header().Get("X-Powered-By") != "" || rec.Header().Get("ETag") != "" {
			t.Fatalf("unexpected X-Powered-By or ETag headers")
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" ||
			rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("missing security headers: %+v", rec.Header())
		}
	})

	t.Run("P-18 HEAD returns 405 without sending packet", func(t *testing.T) {
		h, _, snd := newTestHandler(t, nil, nil)
		rec := doReq(t, h, http.MethodHead, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", nil, "")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("HEAD status = %d, want 405", rec.Code)
		}
		if rec.Header().Get("Allow") != "GET, POST, OPTIONS" || rec.Body.Len() != 0 {
			t.Fatalf("HEAD unexpected Allow=%q body=%q", rec.Header().Get("Allow"), rec.Body.String())
		}
		if snd.CallCount() != 0 {
			t.Fatalf("HEAD triggered send")
		}
	})
}

func TestHealthzPrefetchPanicSemaphoreAndBodyLimits(t *testing.T) {
	t.Run("healthz only from loopback", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		rLoop := doReq(t, h, http.MethodGet, "/healthz", "", nil, "127.0.0.1:4321")
		if rLoop.Code != http.StatusOK || rLoop.Body.String() != "ok" {
			t.Fatalf("loopback /healthz = %d %q", rLoop.Code, rLoop.Body.String())
		}
		rExt := doReq(t, h, http.MethodGet, "/healthz", "", nil, "198.51.100.1:4321")
		if rExt.Code != http.StatusBadRequest {
			t.Fatalf("external /healthz = %d, want 400", rExt.Code)
		}
	})

	t.Run("GET prefetch rejected 503 without rate limit", func(t *testing.T) {
		h, _, snd := newTestHandler(t, nil, nil)
		peer := "198.51.100.66:1111"
		headersList := []map[string]string{
			{"Sec-Purpose": "prefetch"},
			{"Sec-Purpose": "prefetch;prerender"},
			{"Purpose": "prefetch"},
			{"X-Moz": "prefetch"},
			{"X-Purpose": "preview"},
		}
		for _, hdrs := range headersList {
			rec := doReq(t, h, http.MethodGet, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", hdrs, peer)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("prefetch %v status = %d, want 503", hdrs, rec.Code)
			}
		}
		if snd.CallCount() != 0 {
			t.Fatalf("prefetch should not send")
		}
		// Rate limit should still be untouched (Remaining=19).
		okRec := doReq(t, h, http.MethodGet, "/api/v1/wol?ip=1.2.3.4&mac=AA:BB:CC:DD:EE:FF", "", nil, peer)
		if okRec.Code != http.StatusOK || okRec.Header().Get("RateLimit-Remaining") != "19" {
			t.Fatalf("post-prefetch request failed or consumed limit: code=%d rem=%q", okRec.Code, okRec.Header().Get("RateLimit-Remaining"))
		}
	})

	t.Run("panic recovery keeps server alive", func(t *testing.T) {
		var logBuf bytes.Buffer
		h, _, _ := newTestHandler(t, func(o *Options) {
			o.Sender = &mockSender{fn: func(context.Context, netip.AddrPort, []byte) error {
				panic("boom")
			}}
		}, &logBuf)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), MsgInternalError) || strings.Contains(rec.Body.String(), "boom") {
			t.Fatalf("unexpected panic response: %s", rec.Body.String())
		}
	})

	t.Run("semaphore busy returns 503", func(t *testing.T) {
		blockCh := make(chan struct{})
		startedCh := make(chan struct{})
		h, _, _ := newTestHandler(t, func(o *Options) {
			o.MaxConcurrent = 1
			o.Sender = &mockSender{fn: func(context.Context, netip.AddrPort, []byte) error {
				close(startedCh)
				<-blockCh
				return nil
			}}
		}, nil)

		done := make(chan int, 1)
		go func() {
			rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
				`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
				map[string]string{"Content-Type": "application/json"}, "198.51.100.1:1")
			done <- rec.Code
		}()
		<-startedCh

		recBusy := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.2:2")
		close(blockCh)
		if recBusy.Code != http.StatusServiceUnavailable {
			t.Fatalf("busy status = %d, want 503", recBusy.Code)
		}
		if code := <-done; code != http.StatusOK {
			t.Fatalf("first request status = %d, want 200", code)
		}
	})

	t.Run("body limits and encodings and JSON edge cases", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)

		tooBig := `{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF","pad":"` + strings.Repeat("a", 9000) + `"}`
		r413 := doReq(t, h, http.MethodPost, "/api/v1/wol", tooBig,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.20:1")
		if r413.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("tooBig status = %d, want 413", r413.Code)
		}

		rCharset := doReq(t, h, http.MethodPost, "/api/v1/wol", `{}`,
			map[string]string{"Content-Type": "application/json; charset=latin1"}, "198.51.100.21:1")
		if rCharset.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("bad charset status = %d, want 415", rCharset.Code)
		}

		rEnc := doReq(t, h, http.MethodPost, "/api/v1/wol", `{}`,
			map[string]string{"Content-Type": "application/json", "Content-Encoding": "gzip"}, "198.51.100.22:1")
		if rEnc.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("bad encoding status = %d, want 415", rEnc.Code)
		}

		rTrail := doReq(t, h, http.MethodPost, "/api/v1/wol", `{"targetIp":"1.2.3.4","macAddress":"AA:BB:CC:DD:EE:FF"}{}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.23:1")
		if rTrail.Code != http.StatusBadRequest || !strings.Contains(rTrail.Body.String(), MsgInvalidJSON) {
			t.Fatalf("trailing JSON = %d %s", rTrail.Code, rTrail.Body.String())
		}

		rArr := doReq(t, h, http.MethodPost, "/api/v1/wol", `[1,2,3]`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.24:1")
		if rArr.Code != http.StatusBadRequest || !strings.Contains(rArr.Body.String(), MsgMissingParams) {
			t.Fatalf("array JSON = %d %s", rArr.Code, rArr.Body.String())
		}

		rCase := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetip":"1.2.3.4","macaddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.25:1")
		if rCase.Code != http.StatusBadRequest || !strings.Contains(rCase.Body.String(), MsgMissingParams) {
			t.Fatalf("case-mismatch JSON = %d %s", rCase.Code, rCase.Body.String())
		}
	})

	t.Run("slog quotes user input to prevent log injection", func(t *testing.T) {
		var logBuf bytes.Buffer
		h, _, _ := newTestHandler(t, nil, &logBuf)
		_ = doReq(t, h, http.MethodGet, "/api/v1/wol?ip=bad%0A%5BError%5D+injected&mac=AA:BB:CC:DD:EE:FF", "", nil, "198.51.100.30:1")
		lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected exactly 1 log line, got %d:\n%s", len(lines), logBuf.String())
		}
	})

	t.Run("validation precedence and port variants", func(t *testing.T) {
		h, _, _ := newTestHandler(t, nil, nil)
		// Missing takes precedence over bad MAC/port
		r := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"","macAddress":"zz","port":"abc"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.40:1")
		if !strings.Contains(r.Body.String(), MsgMissingParams) {
			t.Fatalf("expected missing params first, got %s", r.Body.String())
		}
		// MAC takes precedence over bad port/host
		r2 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"bad host","macAddress":"zz","port":"abc"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.41:1")
		if !strings.Contains(r2.Body.String(), MsgInvalidMAC) {
			t.Fatalf("expected invalid MAC second, got %s", r2.Body.String())
		}
		// Port takes precedence over bad host
		r3 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"bad host","macAddress":"AA:BB:CC:DD:EE:FF","port":9.5}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.42:1")
		if !strings.Contains(r3.Body.String(), MsgInvalidPort) {
			t.Fatalf("expected invalid port third, got %s", r3.Body.String())
		}
		// IPv6 host
		r4 := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"2001:db8::1","macAddress":"AA:BB:CC:DD:EE:FF","port":0}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.43:1")
		if !strings.Contains(r4.Body.String(), MsgIPv6Unsupported) {
			t.Fatalf("expected IPv6 error, got %s", r4.Body.String())
		}
	})

	// Check DNS NotFound error mapping via *net.DNSError
	t.Run("DNS NotFound returns 400", func(t *testing.T) {
		h, _, _ := newTestHandler(t, func(o *Options) {
			o.Resolver = mockResolver{fn: func(context.Context, string, string) ([]netip.Addr, error) {
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			}}
		}, nil)
		rec := doReq(t, h, http.MethodPost, "/api/v1/wol",
			`{"targetIp":"missing.example.net","macAddress":"AA:BB:CC:DD:EE:FF"}`,
			map[string]string{"Content-Type": "application/json"}, "198.51.100.44:1")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), MsgHostNotFound) {
			t.Fatalf("NXDOMAIN = %d %s", rec.Code, rec.Body.String())
		}
	})
}
