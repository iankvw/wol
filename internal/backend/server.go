package backend

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/iankvw/wol/internal/clientip"
	"github.com/iankvw/wol/internal/config"
	"github.com/iankvw/wol/internal/netguard"
	"github.com/iankvw/wol/internal/ratelimit"
	"github.com/iankvw/wol/internal/sender"
)

// NewHandlerFromConfig wires a Handler and its background rate-limit limiters from cfg.
func NewHandlerFromConfig(cfg config.BackendConfig, logger *slog.Logger) (*Handler, *ratelimit.Limiter, *ratelimit.Limiter, error) {
	shortLim := ratelimit.New(ratelimit.Policy{Limit: cfg.RateLimitShort.Limit, Window: cfg.RateLimitShort.Window}, time.Now, cfg.RateLimitMaxKeys)
	longLim := ratelimit.New(ratelimit.Policy{Limit: cfg.RateLimitLong.Limit, Window: cfg.RateLimitLong.Window}, time.Now, cfg.RateLimitMaxKeys)

	h, err := NewHandler(Options{
		ClientIP: clientip.Resolver{
			Header:  cfg.ClientIPHeader,
			Hops:    cfg.TrustProxyHops,
			Trusted: cfg.TrustedProxies,
		},
		Limiter: &ratelimit.Chain{Short: shortLim, Long: longLim},
		Policy:  netguard.Policy{Allow: cfg.AllowedTargets},
		Resolver: &net.Resolver{
			PreferGo: true,
		},
		Sender: sender.UDPSender{
			Count:    cfg.WOLPacketCount,
			Interval: cfg.WOLPacketInterval,
			Logger:   logger,
		},
		MaxConcurrent:  cfg.MaxConcurrent,
		DNSTimeout:     cfg.DNSTimeout,
		RequestTimeout: cfg.RequestTimeout,
		Logger:         logger,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return h, shortLim, longLim, nil
}

// Run starts the HTTP server with protective timeouts and shuts down gracefully
// when ctx is cancelled.
func Run(ctx context.Context, cfg config.BackendConfig, logger *slog.Logger) error {
	if logger == nil {
		logger = slog.Default()
	}

	h, shortLim, longLim, err := NewHandlerFromConfig(cfg, logger)
	if err != nil {
		return err
	}

	sweepCtx, stopSweep := context.WithCancel(ctx)
	defer stopSweep()
	ratelimit.StartSweeper(sweepCtx, time.Minute, shortLim, longLim)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}

	logger.Info("wol-backend started",
		"listen", ln.Addr().String(),
		"client_ip_header", cfg.ClientIPHeader,
		"trust_proxy_hops", cfg.TrustProxyHops,
		"allowed_targets", len(cfg.AllowedTargets),
	)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("wol-backend shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		serveErr := <-errCh
		if err != nil {
			return err
		}
		return serveErr
	}
}
