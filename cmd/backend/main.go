package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iankvw/wol/internal/backend"
	"github.com/iankvw/wol/internal/config"
	"github.com/iankvw/wol/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	sub := "serve"
	if len(args) > 0 {
		sub = args[0]
	}

	switch sub {
	case "version", "-version", "--version":
		fmt.Println(version.String())
		return 0
	case "healthcheck":
		return runHealthcheck()
	case "serve":
		if len(args) > 1 {
			fmt.Fprintf(os.Stderr, "unexpected arguments: %v\n", args[1:])
			return 2
		}
		cfg, err := config.LoadBackendConfig(os.LookupEnv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
			return 2
		}
		logger := config.NewLogger(cfg.LogFormat, cfg.LogLevel, os.Stderr)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		if err := backend.Run(ctx, cfg, logger); err != nil {
			logger.Error("wol-backend exited with error", "error", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q (expected serve|healthcheck|version)\n", sub)
		return 2
	}
}

func runHealthcheck() int {
	listenAddr := ":3000"
	if v, ok := os.LookupEnv("LISTEN_ADDR"); ok && v != "" {
		listenAddr = v
	}
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		port = "3000"
	}

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck unexpected status: %d\n", resp.StatusCode)
		return 1
	}
	return 0
}
