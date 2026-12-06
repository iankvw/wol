package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/iankvw/wol/internal/ratelimit"
)

const jsonCSP = "default-src 'none'; frame-ancestors 'none'"

type apiResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

func setCommonHeaders(w http.Header) {
	w.Set("X-Content-Type-Options", "nosniff")
	w.Set("Referrer-Policy", "no-referrer")
	w.Set("Cache-Control", "no-store")
}

func setRateLimitHeaders(w http.Header, res ratelimit.Result) {
	windowSec := max(int(res.Policy.Window/time.Second), 1)
	resetSec := ceilSeconds(res.Reset)

	w.Set("RateLimit-Policy", fmt.Sprintf("%d;w=%d", res.Policy.Limit, windowSec))
	w.Set("RateLimit-Limit", strconv.Itoa(res.Limit))
	w.Set("RateLimit-Remaining", strconv.Itoa(res.Remaining))
	w.Set("RateLimit-Reset", strconv.FormatInt(resetSec, 10))
	if !res.Allowed {
		if resetSec < 1 {
			resetSec = 1
		}
		w.Set("Retry-After", strconv.FormatInt(resetSec, 10))
	}
}

func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return (int64(d) + int64(time.Second) - 1) / int64(time.Second)
}

type responseGuard struct {
	w       http.ResponseWriter
	logger  *slog.Logger
	written bool
	status  int
}

func newResponseGuard(w http.ResponseWriter, logger *slog.Logger) *responseGuard {
	return &responseGuard{w: w, logger: logger}
}

func (g *responseGuard) Written() bool {
	return g.written
}

func (g *responseGuard) Status() int {
	return g.status
}

func (g *responseGuard) markWritten(status int) bool {
	if g.written {
		if g.logger != nil {
			g.logger.Error("duplicate response write suppressed", "attempted_status", status, "first_status", g.status)
		}
		return false
	}
	g.written = true
	g.status = status
	return true
}

func (g *responseGuard) writeJSON(status int, success bool, msg string) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(apiResponse{Success: success, Message: msg}); err != nil {
		if g.logger != nil {
			g.logger.Error("json encode failed", "error", err)
		}
		return
	}
	body := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))

	if !g.markWritten(status) {
		return
	}
	h := g.w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Security-Policy", jsonCSP)
	g.w.WriteHeader(status)
	_, _ = g.w.Write(body)
}

func (g *responseGuard) writeHTML(status int, page htmlPage, msg string) {
	var buf bytes.Buffer
	if err := page.tmpl.Execute(&buf, htmlData{Message: msg}); err != nil {
		if g.logger != nil {
			g.logger.Error("html template execute failed", "error", err)
		}
		return
	}

	if !g.markWritten(status) {
		return
	}
	h := g.w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", page.csp)
	g.w.WriteHeader(status)
	_, _ = g.w.Write(buf.Bytes())
}

func (g *responseGuard) writeEmpty(status int) {
	if !g.markWritten(status) {
		return
	}
	g.w.WriteHeader(status)
}

func (g *responseGuard) writeText(status int, body string) {
	if !g.markWritten(status) {
		return
	}
	g.w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	g.w.WriteHeader(status)
	_, _ = g.w.Write([]byte(body))
}

func (g *responseGuard) writeForMethod(method string, status int, success bool, msg string, tmpls *htmlTemplates) {
	if method == http.MethodPost {
		g.writeJSON(status, success, msg)
		return
	}
	if success {
		g.writeHTML(status, tmpls.success, msg)
		return
	}
	g.writeHTML(status, tmpls.error, msg)
}
