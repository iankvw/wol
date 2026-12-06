package config

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadBackendConfigDefaultsAndValid(t *testing.T) {
	cfg, err := LoadBackendConfig(envMap(nil))
	if err != nil {
		t.Fatalf("default LoadBackendConfig error: %v", err)
	}
	if cfg.ListenAddr != ":3000" || cfg.RateLimitShort.Limit != 1 || cfg.RateLimitLong.Limit != 20 || cfg.WOLPacketCount != 3 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	custom := envMap(map[string]string{
		"LISTEN_ADDR":         "127.0.0.1:8080",
		"RATE_LIMIT_SHORT":    "2/5s",
		"RATE_LIMIT_LONG":     "50/30m",
		"RATE_LIMIT_MAX_KEYS": "5000",
		"TRUST_PROXY_HOPS":    "2",
		"CLIENT_IP_HEADER":    "X-Real-IP",
		"TRUSTED_PROXIES":     " 127.0.0.0/8 , , 10.0.0.0/8 ",
		"ALLOWED_TARGETS":     "192.168.0.10, 10.1.0.0/16, ",
		"DNS_TIMEOUT":         "3s",
		"REQUEST_TIMEOUT":     "8s",
		"MAX_CONCURRENT":      "64",
		"WOL_PACKET_COUNT":    "5",
		"WOL_PACKET_INTERVAL": "50ms",
		"LOG_FORMAT":          "json",
		"LOG_LEVEL":           "debug",
	})
	cfg, err = LoadBackendConfig(custom)
	if err != nil {
		t.Fatalf("custom LoadBackendConfig error: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" || cfg.RateLimitShort.Limit != 2 || cfg.RateLimitLong.Window != 30*time.Minute ||
		len(cfg.TrustedProxies) != 2 || len(cfg.AllowedTargets) != 2 ||
		cfg.AllowedTargets[0] != netip.MustParsePrefix("192.168.0.10/32") ||
		cfg.LogFormat != "json" || cfg.LogLevel != slog.LevelDebug {
		t.Fatalf("unexpected custom config: %+v", cfg)
	}
}

func TestLoadBackendConfigErrorsContainVarName(t *testing.T) {
	badCases := []struct {
		key string
		val string
	}{
		{"LISTEN_ADDR", "not-host-port"},
		{"LISTEN_ADDR", ":70000"},
		{"RATE_LIMIT_SHORT", "bad"},
		{"RATE_LIMIT_SHORT", "0/1s"},
		{"RATE_LIMIT_LONG", "10/0s"},
		{"RATE_LIMIT_MAX_KEYS", "0"},
		{"TRUST_PROXY_HOPS", "-1"},
		{"CLIENT_IP_HEADER", "Bad Header"},
		{"TRUSTED_PROXIES", "10.0.0.0/8, invalid-cidr"},
		{"ALLOWED_TARGETS", "2001:db8::/32"},
		{"ALLOWED_TARGETS", "not-an-ip"},
		{"DNS_TIMEOUT", "-1s"},
		{"REQUEST_TIMEOUT", "abc"},
		{"MAX_CONCURRENT", "0"},
		{"WOL_PACKET_COUNT", "11"},
		{"WOL_PACKET_INTERVAL", "-5ms"},
		{"LOG_FORMAT", "yaml"},
		{"LOG_LEVEL", "trace"},
	}

	for _, tc := range badCases {
		t.Run(tc.key+"="+tc.val, func(t *testing.T) {
			_, err := LoadBackendConfig(envMap(map[string]string{tc.key: tc.val}))
			if err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q should mention variable name %q", err.Error(), tc.key)
			}
		})
	}
}

func TestLoadRelayConfigPriorityAndConflicts(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := LoadRelayConfig(nil, envMap(nil))
		if err != nil {
			t.Fatalf("default LoadRelayConfig error: %v", err)
		}
		if cfg.ListenAddr != ":8009" || cfg.ListenPort != 8009 || cfg.BroadcastPort != 9 ||
			cfg.BroadcastAddr != netip.MustParseAddr("255.255.255.255") ||
			cfg.MACBurst != 3 || cfg.MACRefill != 10*time.Second || cfg.GlobalPPS != 10 {
			t.Fatalf("unexpected relay defaults: %+v", cfg)
		}
	})

	t.Run("flag overrides env even when env has both RELAY_LISTEN and RELAY_PORT", func(t *testing.T) {
		env := envMap(map[string]string{
			"RELAY_LISTEN":         "127.0.0.1:9000",
			"RELAY_PORT":           "9001",
			"RELAY_BROADCAST_PORT": "7",
		})
		cfg, err := LoadRelayConfig([]string{"-p", "18009", "--broadcast-port", "10009"}, env)
		if err != nil {
			t.Fatalf("expected CLI flags to bypass env conflict, got %v", err)
		}
		if cfg.ListenAddr != ":18009" || cfg.ListenPort != 18009 || cfg.BroadcastPort != 10009 {
			t.Fatalf("unexpected relay cfg: %+v", cfg)
		}
	})

	t.Run("--listen overrides env conflict", func(t *testing.T) {
		env := envMap(map[string]string{
			"RELAY_LISTEN": "127.0.0.1:9000",
			"RELAY_PORT":   "9001",
		})
		cfg, err := LoadRelayConfig([]string{"--listen", "127.0.0.1:7777"}, env)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ListenAddr != "127.0.0.1:7777" || cfg.ListenPort != 7777 {
			t.Fatalf("unexpected relay cfg: %+v", cfg)
		}
	})

	t.Run("CLI --listen + -p conflict", func(t *testing.T) {
		_, err := LoadRelayConfig([]string{"--listen", ":8009", "-p", "8009"}, envMap(nil))
		if err == nil || !strings.Contains(err.Error(), "--listen") {
			t.Fatalf("expected conflict error mentioning --listen, got %v", err)
		}
	})

	t.Run("ENV RELAY_LISTEN + RELAY_PORT conflict without CLI flags", func(t *testing.T) {
		_, err := LoadRelayConfig(nil, envMap(map[string]string{
			"RELAY_LISTEN": ":8009",
			"RELAY_PORT":   "8009",
		}))
		if err == nil || !strings.Contains(err.Error(), "RELAY_LISTEN") || !strings.Contains(err.Error(), "RELAY_PORT") {
			t.Fatalf("expected conflict error mentioning env vars, got %v", err)
		}
	})

	t.Run("MAC and CIDR lists via CLI and ENV", func(t *testing.T) {
		cfg, err := LoadRelayConfig([]string{
			"--allowed-macs", "aa-bb-cc-dd-ee-ff, , 02:11:22:33:44:55",
			"--allowed-sources", "203.0.113.10/32, ",
			"--broadcast-addr", "192.168.1.255",
			"--interface", "eth0",
		}, envMap(nil))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.AllowedMACs) != 2 || len(cfg.AllowedSources) != 1 || cfg.Interface != "eth0" ||
			cfg.BroadcastAddr != netip.MustParseAddr("192.168.1.255") {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
	})

	t.Run("invalid values fail with var/flag name", func(t *testing.T) {
		if _, err := LoadRelayConfig([]string{"-p", "70000"}, envMap(nil)); err == nil || !strings.Contains(err.Error(), "-p") {
			t.Fatalf("expected -p error, got %v", err)
		}
		if _, err := LoadRelayConfig(nil, envMap(map[string]string{"RELAY_ALLOWED_MACS": "zz:zz:zz:zz:zz:zz"})); err == nil || !strings.Contains(err.Error(), "RELAY_ALLOWED_MACS") {
			t.Fatalf("expected RELAY_ALLOWED_MACS error, got %v", err)
		}
		if _, err := LoadRelayConfig(nil, envMap(map[string]string{"RELAY_GLOBAL_PPS": "0"})); err == nil || !strings.Contains(err.Error(), "RELAY_GLOBAL_PPS") {
			t.Fatalf("expected RELAY_GLOBAL_PPS error, got %v", err)
		}
	})

	t.Run("NewLogger text and json", func(t *testing.T) {
		var buf bytes.Buffer
		l := NewLogger("json", slog.LevelWarn, &buf)
		l.Info("ignored")
		l.Warn("logged", "k", "v")
		if strings.Contains(buf.String(), "ignored") || !strings.Contains(buf.String(), `"msg":"logged"`) {
			t.Fatalf("unexpected logger output: %s", buf.String())
		}
	})
}
