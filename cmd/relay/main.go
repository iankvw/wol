package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/iankvw/wol/internal/config"
	"github.com/iankvw/wol/internal/relay"
	"github.com/iankvw/wol/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	cfg, err := config.LoadRelayConfig(args, os.LookupEnv)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		return 2
	}
	if cfg.ShowVersion {
		fmt.Println(version.String())
		return 0
	}

	logger := config.NewLogger(cfg.LogFormat, cfg.LogLevel, os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := relay.Run(ctx, cfg, logger); err != nil {
		logger.Error("wol-relay exited with error", "error", err)
		return 1
	}
	return 0
}
