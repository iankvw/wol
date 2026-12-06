package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iankvw/wol/internal/magic"
)

// RateLimitPolicy defines a fixed-window rate-limit rule parsed from config.
type RateLimitPolicy struct {
	Limit  int
	Window time.Duration
}

const defaultTrustedProxiesRaw = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"

// BackendConfig holds validated configuration for wol-backend.
type BackendConfig struct {
	ListenAddr        string
	RateLimitShort    RateLimitPolicy
	RateLimitLong     RateLimitPolicy
	RateLimitMaxKeys  int
	TrustProxyHops    int
	ClientIPHeader    string
	TrustedProxies    []netip.Prefix
	AllowedTargets    []netip.Prefix
	DNSTimeout        time.Duration
	RequestTimeout    time.Duration
	MaxConcurrent     int
	WOLPacketCount    int
	WOLPacketInterval time.Duration
	LogFormat         string
	LogLevel          slog.Level
}

// RelayConfig holds validated configuration for wol-relay.
type RelayConfig struct {
	ListenAddr     string
	ListenPort     uint16
	BroadcastAddr  netip.Addr
	BroadcastPort  uint16
	Interface      string
	AllowedMACs    []magic.MAC
	AllowedSources []netip.Prefix
	MACBurst       int
	MACRefill      time.Duration
	GlobalPPS      int
	LogFormat      string
	LogLevel       slog.Level
	ShowVersion    bool
}

// LoadBackendConfig parses and validates backend configuration from lookup (defaulting to os.LookupEnv).
func LoadBackendConfig(lookup func(string) (string, bool)) (BackendConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	defaultProxies, err := parseCIDRList("TRUSTED_PROXIES", defaultTrustedProxiesRaw)
	if err != nil {
		return BackendConfig{}, err
	}

	cfg := BackendConfig{
		ListenAddr:        ":3000",
		RateLimitShort:    RateLimitPolicy{Limit: 1, Window: time.Second},
		RateLimitLong:     RateLimitPolicy{Limit: 20, Window: time.Hour},
		RateLimitMaxKeys:  100000,
		TrustProxyHops:    1,
		TrustedProxies:    defaultProxies,
		DNSTimeout:        2 * time.Second,
		RequestTimeout:    5 * time.Second,
		MaxConcurrent:     32,
		WOLPacketCount:    3,
		WOLPacketInterval: 100 * time.Millisecond,
		LogFormat:         "text",
		LogLevel:          slog.LevelInfo,
	}

	if v, ok := lookupNonEmpty(lookup, "LISTEN_ADDR"); ok {
		if _, err := validateListenAddr("LISTEN_ADDR", v); err != nil {
			return BackendConfig{}, err
		}
		cfg.ListenAddr = v
	}

	if v, ok := lookupNonEmpty(lookup, "RATE_LIMIT_SHORT"); ok {
		p, err := parseRateLimitPolicy("RATE_LIMIT_SHORT", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.RateLimitShort = p
	}

	if v, ok := lookupNonEmpty(lookup, "RATE_LIMIT_LONG"); ok {
		p, err := parseRateLimitPolicy("RATE_LIMIT_LONG", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.RateLimitLong = p
	}

	if v, ok := lookupNonEmpty(lookup, "RATE_LIMIT_MAX_KEYS"); ok {
		n, err := parseIntRange("RATE_LIMIT_MAX_KEYS", v, 1, 10_000_000)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.RateLimitMaxKeys = n
	}

	if v, ok := lookupNonEmpty(lookup, "TRUST_PROXY_HOPS"); ok {
		n, err := parseIntRange("TRUST_PROXY_HOPS", v, 0, 100)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.TrustProxyHops = n
	}

	if v, ok := lookupNonEmpty(lookup, "CLIENT_IP_HEADER"); ok {
		if strings.ContainsAny(v, " \t\r\n:") {
			return BackendConfig{}, fmt.Errorf("CLIENT_IP_HEADER: invalid header name %q", v)
		}
		cfg.ClientIPHeader = v
	}

	if v, ok := lookup("TRUSTED_PROXIES"); ok {
		prefixes, err := parseCIDRList("TRUSTED_PROXIES", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.TrustedProxies = prefixes
	}

	if v, ok := lookupNonEmpty(lookup, "ALLOWED_TARGETS"); ok {
		targets, err := parseIPv4PrefixOrAddrList("ALLOWED_TARGETS", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.AllowedTargets = targets
	}

	if v, ok := lookupNonEmpty(lookup, "DNS_TIMEOUT"); ok {
		d, err := parsePositiveDuration("DNS_TIMEOUT", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.DNSTimeout = d
	}

	if v, ok := lookupNonEmpty(lookup, "REQUEST_TIMEOUT"); ok {
		d, err := parsePositiveDuration("REQUEST_TIMEOUT", v)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.RequestTimeout = d
	}

	if v, ok := lookupNonEmpty(lookup, "MAX_CONCURRENT"); ok {
		n, err := parseIntRange("MAX_CONCURRENT", v, 1, 100_000)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.MaxConcurrent = n
	}

	if v, ok := lookupNonEmpty(lookup, "WOL_PACKET_COUNT"); ok {
		n, err := parseIntRange("WOL_PACKET_COUNT", v, 1, 10)
		if err != nil {
			return BackendConfig{}, err
		}
		cfg.WOLPacketCount = n
	}

	if v, ok := lookupNonEmpty(lookup, "WOL_PACKET_INTERVAL"); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return BackendConfig{}, fmt.Errorf("WOL_PACKET_INTERVAL: invalid non-negative duration %q", v)
		}
		cfg.WOLPacketInterval = d
	}

	format, level, err := parseLogging(lookup)
	if err != nil {
		return BackendConfig{}, err
	}
	cfg.LogFormat = format
	cfg.LogLevel = level

	return cfg, nil
}

// LoadRelayConfig parses CLI flags and environment variables for wol-relay
// following precedence: CLI flags > environment variables > defaults.
func LoadRelayConfig(args []string, lookup func(string) (string, bool)) (RelayConfig, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}

	cfg := RelayConfig{
		ListenAddr:    ":8009",
		ListenPort:    8009,
		BroadcastAddr: netip.MustParseAddr("255.255.255.255"),
		BroadcastPort: 9,
		MACBurst:      3,
		MACRefill:     10 * time.Second,
		GlobalPPS:     10,
		LogFormat:     "text",
		LogLevel:      slog.LevelInfo,
	}

	fs := flag.NewFlagSet("wol-relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		flagPortShort     int
		flagPortLong      int
		flagBPortShort    int
		flagBPortLong     int
		flagListen        string
		flagBroadcastAddr string
		flagInterface     string
		flagAllowedMACs   string
		flagAllowedSrcs   string
		flagVersion       bool
	)

	fs.IntVar(&flagPortShort, "p", 0, "Listening UDP port (1-65535)")
	fs.IntVar(&flagPortLong, "port", 0, "Listening UDP port (1-65535)")
	fs.StringVar(&flagListen, "listen", "", "Listening host:port")
	fs.IntVar(&flagBPortShort, "b", 0, "Broadcast UDP port (1-65535)")
	fs.IntVar(&flagBPortLong, "broadcast-port", 0, "Broadcast UDP port (1-65535)")
	fs.StringVar(&flagBroadcastAddr, "broadcast-addr", "", "Broadcast IPv4 address")
	fs.StringVar(&flagInterface, "interface", "", "Network interface for directed broadcast")
	fs.StringVar(&flagAllowedMACs, "allowed-macs", "", "Comma-separated allowed MAC addresses")
	fs.StringVar(&flagAllowedSrcs, "allowed-sources", "", "Comma-separated allowed source CIDRs")
	fs.BoolVar(&flagVersion, "version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return RelayConfig{}, err
	}
	if fs.NArg() > 0 {
		return RelayConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})

	if flagVersion {
		cfg.ShowVersion = true
		return cfg, nil
	}

	// Determine listening address/port (§8.6 precedence & conflict checks).
	hasCLILongPort := visited["port"]
	hasCLIShortPort := visited["p"]
	hasCLIPort := hasCLILongPort || hasCLIShortPort
	hasCLIListen := visited["listen"]

	if hasCLIListen && hasCLIPort {
		return RelayConfig{}, errors.New("--listen and -p/--port cannot be used together")
	}
	if hasCLIShortPort && hasCLILongPort {
		return RelayConfig{}, errors.New("-p and --port cannot be used together")
	}

	switch {
	case hasCLIListen:
		p, err := validateListenAddr("--listen", strings.TrimSpace(flagListen))
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.ListenAddr = strings.TrimSpace(flagListen)
		cfg.ListenPort = p
	case hasCLIPort:
		rawPort := flagPortShort
		flagName := "-p"
		if hasCLILongPort {
			rawPort = flagPortLong
			flagName = "--port"
		}
		if rawPort < 1 || rawPort > 65535 {
			return RelayConfig{}, fmt.Errorf("%s: port must be between 1 and 65535, got %d", flagName, rawPort)
		}
		cfg.ListenAddr = fmt.Sprintf(":%d", rawPort)
		cfg.ListenPort = uint16(rawPort)
	default:
		envListen, hasEnvListen := lookupNonEmpty(lookup, "RELAY_LISTEN")
		envPort, hasEnvPort := lookupNonEmpty(lookup, "RELAY_PORT")
		if hasEnvListen && hasEnvPort {
			return RelayConfig{}, errors.New("RELAY_LISTEN and RELAY_PORT cannot both be set")
		}
		if hasEnvListen {
			p, err := validateListenAddr("RELAY_LISTEN", envListen)
			if err != nil {
				return RelayConfig{}, err
			}
			cfg.ListenAddr = envListen
			cfg.ListenPort = p
		} else if hasEnvPort {
			n, err := parseIntRange("RELAY_PORT", envPort, 1, 65535)
			if err != nil {
				return RelayConfig{}, err
			}
			cfg.ListenAddr = fmt.Sprintf(":%d", n)
			cfg.ListenPort = uint16(n)
		}
	}

	// Broadcast port
	if visited["b"] && visited["broadcast-port"] {
		return RelayConfig{}, errors.New("-b and --broadcast-port cannot be used together")
	}
	if visited["b"] || visited["broadcast-port"] {
		raw := flagBPortShort
		flagName := "-b"
		if visited["broadcast-port"] {
			raw = flagBPortLong
			flagName = "--broadcast-port"
		}
		if raw < 1 || raw > 65535 {
			return RelayConfig{}, fmt.Errorf("%s: port must be between 1 and 65535, got %d", flagName, raw)
		}
		cfg.BroadcastPort = uint16(raw)
	} else if v, ok := lookupNonEmpty(lookup, "RELAY_BROADCAST_PORT"); ok {
		n, err := parseIntRange("RELAY_BROADCAST_PORT", v, 1, 65535)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.BroadcastPort = uint16(n)
	}

	// Broadcast address
	if visited["broadcast-addr"] {
		addr, err := parseIPv4Addr("--broadcast-addr", flagBroadcastAddr)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.BroadcastAddr = addr
	} else if v, ok := lookupNonEmpty(lookup, "RELAY_BROADCAST_ADDR"); ok {
		addr, err := parseIPv4Addr("RELAY_BROADCAST_ADDR", v)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.BroadcastAddr = addr
	}

	// Interface
	if visited["interface"] {
		cfg.Interface = strings.TrimSpace(flagInterface)
	} else if v, ok := lookupNonEmpty(lookup, "RELAY_INTERFACE"); ok {
		cfg.Interface = v
	}

	// Allowed MACs
	if visited["allowed-macs"] {
		macs, err := parseMACList("--allowed-macs", flagAllowedMACs)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.AllowedMACs = macs
	} else if v, ok := lookup("RELAY_ALLOWED_MACS"); ok {
		macs, err := parseMACList("RELAY_ALLOWED_MACS", v)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.AllowedMACs = macs
	}

	// Allowed Sources
	if visited["allowed-sources"] {
		srcs, err := parseCIDRList("--allowed-sources", flagAllowedSrcs)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.AllowedSources = srcs
	} else if v, ok := lookup("RELAY_ALLOWED_SOURCES"); ok {
		srcs, err := parseCIDRList("RELAY_ALLOWED_SOURCES", v)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.AllowedSources = srcs
	}

	if v, ok := lookupNonEmpty(lookup, "RELAY_MAC_BURST"); ok {
		n, err := parseIntRange("RELAY_MAC_BURST", v, 1, 10_000)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.MACBurst = n
	}

	if v, ok := lookupNonEmpty(lookup, "RELAY_MAC_REFILL"); ok {
		d, err := parsePositiveDuration("RELAY_MAC_REFILL", v)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.MACRefill = d
	}

	if v, ok := lookupNonEmpty(lookup, "RELAY_GLOBAL_PPS"); ok {
		n, err := parseIntRange("RELAY_GLOBAL_PPS", v, 1, 100_000)
		if err != nil {
			return RelayConfig{}, err
		}
		cfg.GlobalPPS = n
	}

	format, level, err := parseLogging(lookup)
	if err != nil {
		return RelayConfig{}, err
	}
	cfg.LogFormat = format
	cfg.LogLevel = level

	return cfg, nil
}

// NewLogger constructs a slog.Logger configured with format ("text" or "json") and level.
func NewLogger(format string, level slog.Level, w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: level}
	if format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func lookupNonEmpty(lookup func(string) (string, bool), key string) (string, bool) {
	v, ok := lookup(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func validateListenAddr(name, addr string) (uint16, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid host:port %q: %w", name, addr, err)
	}
	n, err := parseIntRange(name, portStr, 1, 65535)
	if err != nil {
		return 0, err
	}
	return uint16(n), nil
}

func parseRateLimitPolicy(name, raw string) (RateLimitPolicy, error) {
	limitStr, durStr, ok := strings.Cut(raw, "/")
	if !ok {
		return RateLimitPolicy{}, fmt.Errorf("%s: expected <limit>/<duration>, got %q", name, raw)
	}
	limit, err := parseIntRange(name, strings.TrimSpace(limitStr), 1, 1_000_000)
	if err != nil {
		return RateLimitPolicy{}, err
	}
	d, err := parsePositiveDuration(name, strings.TrimSpace(durStr))
	if err != nil {
		return RateLimitPolicy{}, err
	}
	return RateLimitPolicy{Limit: limit, Window: d}, nil
}

func parseIntRange(name, raw string, minVal, maxVal int) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid integer %q", name, raw)
	}
	if n < minVal || n > maxVal {
		return 0, fmt.Errorf("%s: value %d out of range [%d, %d]", name, n, minVal, maxVal)
	}
	return n, nil
}

func parsePositiveDuration(name, raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: invalid positive duration %q", name, raw)
	}
	return d, nil
}

func parseCIDRList(name, raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for item := range strings.SplitSeq(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid CIDR %q: %w", name, item, err)
		}
		out = append(out, p)
	}
	return out, nil
}

func parseIPv4PrefixOrAddrList(name, raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for item := range strings.SplitSeq(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if p, err := netip.ParsePrefix(item); err == nil {
			if !p.Addr().Is4() {
				return nil, fmt.Errorf("%s: IPv6 prefix %q is not supported", name, item)
			}
			out = append(out, p)
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			a = a.Unmap()
			if !a.Is4() {
				return nil, fmt.Errorf("%s: IPv6 address %q is not supported", name, item)
			}
			out = append(out, netip.PrefixFrom(a, 32))
			continue
		}
		return nil, fmt.Errorf("%s: invalid IPv4 CIDR or address %q", name, item)
	}
	return out, nil
}

func parseIPv4Addr(name, raw string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("%s: invalid IPv4 address %q", name, raw)
	}
	return a, nil
}

func parseMACList(name, raw string) ([]magic.MAC, error) {
	var out []magic.MAC
	for item := range strings.SplitSeq(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		m, err := magic.ParseMAC(item)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid MAC address %q: %w", name, item, err)
		}
		out = append(out, m)
	}
	return out, nil
}

func parseLogging(lookup func(string) (string, bool)) (string, slog.Level, error) {
	format := "text"
	if v, ok := lookupNonEmpty(lookup, "LOG_FORMAT"); ok {
		f := strings.ToLower(v)
		if f != "text" && f != "json" {
			return "", slog.LevelInfo, fmt.Errorf("LOG_FORMAT: expected text or json, got %q", v)
		}
		format = f
	}

	level := slog.LevelInfo
	if v, ok := lookupNonEmpty(lookup, "LOG_LEVEL"); ok {
		switch strings.ToLower(v) {
		case "debug":
			level = slog.LevelDebug
		case "info":
			level = slog.LevelInfo
		case "warn":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		default:
			return "", slog.LevelInfo, fmt.Errorf("LOG_LEVEL: expected debug|info|warn|error, got %q", v)
		}
	}
	return format, level, nil
}
