package backend

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strings"
	"time"

	"github.com/iankvw/wol/internal/clientip"
	"github.com/iankvw/wol/internal/magic"
	"github.com/iankvw/wol/internal/netguard"
	"github.com/iankvw/wol/internal/ratelimit"
	"github.com/iankvw/wol/internal/sender"
)

// Options configures the WOL HTTP Handler.
type Options struct {
	ClientIP       clientip.Resolver
	Limiter        *ratelimit.Chain
	Policy         netguard.Policy
	Resolver       netguard.Resolver
	Sender         sender.Sender
	MaxConcurrent  int
	DNSTimeout     time.Duration
	RequestTimeout time.Duration
	Logger         *slog.Logger
}

// Handler serves Wake-on-LAN HTTP requests on all paths while enforcing
// rate limiting, target validation, security headers, and single-response invariants.
type Handler struct {
	opts  Options
	tmpls *htmlTemplates
	sem   chan struct{}
}

// NewHandler constructs a Handler from opts.
func NewHandler(opts Options) (*Handler, error) {
	tmpls, err := loadTemplates()
	if err != nil {
		return nil, err
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = 32
	}
	if opts.DNSTimeout <= 0 {
		opts.DNSTimeout = 2 * time.Second
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 5 * time.Second
	}
	if opts.Resolver == nil {
		opts.Resolver = &net.Resolver{PreferGo: true}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	return &Handler{
		opts:  opts,
		tmpls: tmpls,
		sem:   make(chan struct{}, opts.MaxConcurrent),
	}, nil
}

// ServeHTTP executes the fixed request pipeline (§7.2).
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	guard := newResponseGuard(w, h.opts.Logger)

	defer func() {
		if rec := recover(); rec != nil {
			h.opts.Logger.Error("panic recovered in http handler",
				"panic", rec,
				"stack", string(debug.Stack()),
				"method", r.Method,
				"path", r.URL.Path,
			)
			if !guard.Written() {
				guard.writeForMethod(r.Method, http.StatusInternalServerError, false, MsgInternalError, h.tmpls)
			}
		}
	}()

	// 1. Common security headers
	setCommonHeaders(w.Header())

	// 2. Exempt routes: loopback /healthz and static asset 404s
	peer := parsePeerAddr(r.RemoteAddr)
	if r.URL.Path == "/healthz" && peer.IsLoopback() && r.Method == http.MethodGet {
		guard.writeText(http.StatusOK, "ok")
		return
	}
	if isStaticAssetPath(r.URL.Path) {
		w.Header().Set("Cache-Control", "public, max-age=86400")
		guard.writeEmpty(http.StatusNotFound)
		return
	}

	// 3. Method checks (rate-limit exempt)
	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		guard.writeEmpty(http.StatusNoContent)
		return
	case http.MethodHead:
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		guard.writeEmpty(http.StatusMethodNotAllowed)
		return
	case http.MethodGet, http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		guard.writeJSON(http.StatusMethodNotAllowed, false, MsgMethodNotAllowed)
		return
	}

	// 4. Reject GET browser prefetch / preview (rate-limit exempt)
	if r.Method == http.MethodGet && isPrefetchRequest(r) {
		w.Header().Set("Cache-Control", "no-store")
		guard.writeHTML(http.StatusServiceUnavailable, h.tmpls.error, MsgPrefetchRejected)
		return
	}

	// 5. Client IP resolution & rate limiting
	cip := h.opts.ClientIP.ClientIP(r)
	cipStr := cip.String()
	if !cip.IsValid() {
		cipStr = "unknown"
	}

	rlRes := h.opts.Limiter.Hit(clientip.Key(cip))
	setRateLimitHeaders(w.Header(), rlRes)
	if rlRes.Overflowed {
		h.opts.Logger.Warn("rate limit key capacity exceeded; fail-closed", "client_ip", cipStr)
	}
	if !rlRes.Allowed {
		msg := MsgLongRateLimited
		if rlRes.ShortRejected {
			msg = MsgShortRateLimited
		}
		guard.writeForMethod(r.Method, http.StatusTooManyRequests, false, msg, h.tmpls)
		h.logAccess(slog.LevelInfo, r, cipStr, guard.Status(), start, "rate_limited")
		return
	}

	// 6. Concurrency semaphore
	acquireCtx, cancelAcquire := context.WithTimeout(r.Context(), 100*time.Millisecond)
	acquired := false
	select {
	case h.sem <- struct{}{}:
		acquired = true
	case <-acquireCtx.Done():
	}
	cancelAcquire()
	if !acquired {
		guard.writeForMethod(r.Method, http.StatusServiceUnavailable, false, MsgServerBusy, h.tmpls)
		h.logAccess(slog.LevelWarn, r, cipStr, guard.Status(), start, "busy")
		return
	}
	defer func() { <-h.sem }()

	// 7 & 8. Extract & validate input
	reqCtx, cancelReq := context.WithTimeout(r.Context(), h.opts.RequestTimeout)
	defer cancelReq()

	wakeReq, rerr := extractWakeRequest(w, r)
	if rerr != nil {
		guard.writeForMethod(r.Method, rerr.Status, false, rerr.Message, h.tmpls)
		h.logAccess(slog.LevelInfo, r, cipStr, guard.Status(), start, "invalid")
		return
	}

	// 9. Resolve target & enforce IP policy
	dnsCtx, cancelDNS := context.WithTimeout(reqCtx, h.opts.DNSTimeout)
	targetIP, err := h.opts.Policy.ResolveTarget(dnsCtx, h.opts.Resolver, wakeReq.Host)
	cancelDNS()
	if err != nil {
		status, msg, result := mapResolveError(err)
		guard.writeForMethod(r.Method, status, false, msg, h.tmpls)
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		h.logAccess(level, r, cipStr, guard.Status(), start, result,
			slog.String("target_host", wakeReq.Host),
			slog.Int("port", int(wakeReq.Port)),
			slog.String("mac", wakeReq.MAC.String()),
			slog.String("detail", err.Error()),
		)
		return
	}

	// 10. Build and send magic packet
	payload := magic.Build(wakeReq.MAC)
	dst := netip.AddrPortFrom(targetIP, wakeReq.Port)
	if err := h.opts.Sender.Send(reqCtx, dst, payload); err != nil {
		guard.writeForMethod(r.Method, http.StatusInternalServerError, false, MsgSendFailed, h.tmpls)
		h.logAccess(slog.LevelError, r, cipStr, guard.Status(), start, "send_error",
			slog.String("target_host", wakeReq.Host),
			slog.String("target_ip", targetIP.String()),
			slog.Int("port", int(wakeReq.Port)),
			slog.String("mac", wakeReq.MAC.String()),
			slog.String("detail", err.Error()),
		)
		return
	}

	// 11. Single success response
	guard.writeForMethod(r.Method, http.StatusOK, true, MsgSuccess, h.tmpls)
	h.logAccess(slog.LevelInfo, r, cipStr, guard.Status(), start, "sent",
		slog.String("target_host", wakeReq.Host),
		slog.String("target_ip", targetIP.String()),
		slog.Int("port", int(wakeReq.Port)),
		slog.String("mac", wakeReq.MAC.String()),
	)
}

func (h *Handler) logAccess(level slog.Level, r *http.Request, clientIP string, status int, start time.Time, result string, extra ...slog.Attr) {
	attrs := make([]slog.Attr, 0, 6+len(extra))
	attrs = append(attrs,
		slog.String("client_ip", clientIP),
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
		slog.String("result", result),
	)
	attrs = append(attrs, extra...)
	h.opts.Logger.LogAttrs(r.Context(), level, "http request", attrs...)
}

func mapResolveError(err error) (status int, msg, result string) {
	switch {
	case errors.Is(err, netguard.ErrForbidden):
		return http.StatusForbidden, MsgForbiddenTarget, "forbidden"
	case errors.Is(err, netguard.ErrNotFound):
		return http.StatusBadRequest, MsgHostNotFound, "dns_error"
	case errors.Is(err, netguard.ErrLookupFailed):
		return http.StatusBadGateway, MsgLookupFailed, "dns_error"
	case errors.Is(err, netguard.ErrIPv6Unsupported):
		return http.StatusBadRequest, MsgIPv6Unsupported, "invalid"
	default:
		return http.StatusBadRequest, MsgInvalidHost, "invalid"
	}
}

func parsePeerAddr(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap().WithZone("")
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return a.Unmap().WithZone("")
	}
	return netip.Addr{}
}

func isStaticAssetPath(path string) bool {
	return strings.HasSuffix(path, "/favicon.ico") ||
		strings.HasSuffix(path, "/robots.txt") ||
		strings.HasSuffix(path, "/apple-touch-icon.png") ||
		strings.HasSuffix(path, "/apple-touch-icon-precomposed.png")
}

func isPrefetchRequest(r *http.Request) bool {
	for _, v := range r.Header.Values("Sec-Purpose") {
		if strings.Contains(strings.ToLower(v), "prefetch") {
			return true
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Purpose")), "prefetch") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Moz")), "prefetch") {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Purpose")), "preview") {
		return true
	}
	return false
}
