package relay

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iankvw/wol/internal/config"
	"github.com/iankvw/wol/internal/magic"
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

func TestSelfDetector(t *testing.T) {
	sd, err := NewSelfDetector(45678)
	if err != nil {
		t.Fatal(err)
	}
	if !sd.IsSelf(netip.MustParseAddrPort("127.0.0.1:45678")) {
		t.Fatalf("expected loopback + matching sendPort to be detected as self")
	}
	if sd.IsSelf(netip.MustParseAddrPort("127.0.0.1:45679")) {
		t.Fatalf("different port should not match self")
	}
	if sd.IsSelf(netip.MustParseAddrPort("198.51.100.1:45678")) {
		t.Fatalf("external IP should not match self")
	}
}

func TestMACBucketAndGlobalLimiter(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	b := NewMACBucket(3, 10*time.Second, clk.Now)
	mac := magic.MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}

	for i := range 3 {
		if !b.Allow(mac) {
			t.Fatalf("burst hit %d should pass", i+1)
		}
	}
	if b.Allow(mac) {
		t.Fatalf("4th hit within burst should be rejected")
	}

	clk.Advance(10 * time.Second)
	if !b.Allow(mac) {
		t.Fatalf("expected 1 token refilled after 10s")
	}
	if b.Allow(mac) {
		t.Fatalf("expected empty after consuming refilled token")
	}

	g := NewGlobalLimiter(2, clk.Now)
	if !g.Allow() {
		t.Fatalf("1st global token should pass")
	}
	if !g.Allow() {
		t.Fatalf("2nd global token should pass")
	}
	if g.Allow() {
		t.Fatalf("3rd immediate global hit should fail")
	}
	clk.Advance(500 * time.Millisecond)
	if !g.Allow() {
		t.Fatalf("1 global token should refill after 500ms at 2 PPS")
	}
}

func TestDirectedBroadcastIPv4(t *testing.T) {
	_, net24, _ := net.ParseCIDR("192.168.0.42/24")
	got, ok := directedBroadcastIPv4([]net.Addr{net24})
	if !ok || got != netip.MustParseAddr("192.168.0.255") {
		t.Fatalf("got (%v, %v), want (192.168.0.255, true)", got, ok)
	}

	_, net16, _ := net.ParseCIDR("10.5.42.9/16")
	got16, ok := directedBroadcastIPv4([]net.Addr{net16})
	if !ok || got16 != netip.MustParseAddr("10.5.255.255") {
		t.Fatalf("got (%v, %v), want (10.5.255.255, true)", got16, ok)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestRelayForwardingFilteringAndSummary(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sinkAP := sink.LocalAddr().(*net.UDPAddr).AddrPort()

	allowedMAC := magic.MAC{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	otherMAC := magic.MAC{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}

	cfg := config.RelayConfig{
		ListenAddr:     "127.0.0.1:0",
		BroadcastAddr:  sinkAP.Addr(),
		BroadcastPort:  sinkAP.Port(),
		AllowedMACs:    []magic.MAC{allowedMAC},
		AllowedSources: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		MACBurst:       3,
		MACRefill:      10 * time.Second,
		GlobalPPS:      10,
	}

	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan netip.AddrPort, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithOptions(ctx, cfg, logger, options{
			summaryInterval: 50 * time.Millisecond,
		}, readyCh)
	}()

	listenAP := <-readyCh

	// Client UDP socket sending to relay
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. Valid 102-byte packet -> forwarded
	pkt102 := magic.Build(allowedMAC)
	if _, err := cli.WriteToUDPAddrPort(pkt102, listenAP); err != nil {
		t.Fatal(err)
	}

	// 2. Valid 108-byte SecureOn packet -> forwarded with password preserved
	pass := []byte{1, 2, 3, 4, 5, 6}
	pkt108 := append(magic.Build(allowedMAC), pass...)
	if _, err := cli.WriteToUDPAddrPort(pkt108, listenAP); err != nil {
		t.Fatal(err)
	}

	// 3. Invalid length -> dropped
	if _, err := cli.WriteToUDPAddrPort([]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, listenAP); err != nil {
		t.Fatal(err)
	}

	// 4. Malformed 102-byte packet -> dropped
	bad102 := make([]byte, 102)
	copy(bad102[10:], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	if _, err := cli.WriteToUDPAddrPort(bad102, listenAP); err != nil {
		t.Fatal(err)
	}

	// 5. Disallowed MAC -> dropped
	if _, err := cli.WriteToUDPAddrPort(magic.Build(otherMAC), listenAP); err != nil {
		t.Fatal(err)
	}

	// 6. Two more valid packets for allowedMAC: 3rd passes burst, 4th dropped by MAC bucket
	if _, err := cli.WriteToUDPAddrPort(pkt102, listenAP); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.WriteToUDPAddrPort(pkt102, listenAP); err != nil {
		t.Fatal(err)
	}

	// Read 3 forwarded packets from sink
	received := make([][]byte, 0, 3)
	_ = sink.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	for range 3 {
		n, _, err := sink.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("expected 3 forwarded packets, got %d: %v", len(received), err)
		}
		received = append(received, append([]byte(nil), buf[:n]...))
	}
	if !bytes.Equal(received[0], pkt102) || !bytes.Equal(received[1], pkt108) || !bytes.Equal(received[2], pkt102) {
		t.Fatalf("forwarded packets did not match canonical expected packets")
	}

	// Confirm no 4th packet arrives
	_ = sink.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := sink.ReadFromUDP(buf); err == nil {
		t.Fatalf("unexpected 4th packet (%d bytes) arrived", n)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("relay exited with error: %v", err)
	}

	logOut := logs.String()
	for _, want := range []string{"length=1", "malformed=1", "mac=1", "mac_rate=1", "relay dropped packets summary"} {
		if !strings.Contains(logOut, want) {
			t.Fatalf("expected %q in logs:\n%s", want, logOut)
		}
	}
}

func TestRelayDisallowedSourceAndStartupWarnings(t *testing.T) {
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	sinkAP := sink.LocalAddr().(*net.UDPAddr).AddrPort()

	cfg := config.RelayConfig{
		ListenAddr:     "127.0.0.1:0",
		BroadcastAddr:  sinkAP.Addr(),
		BroadcastPort:  sinkAP.Port(),
		AllowedSources: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
		MACBurst:       3,
		MACRefill:      10 * time.Second,
		GlobalPPS:      10,
	}

	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan netip.AddrPort, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithOptions(ctx, cfg, logger, options{summaryInterval: 40 * time.Millisecond}, readyCh)
	}()
	listenAP := <-readyCh

	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	_, _ = cli.WriteToUDPAddrPort(magic.Build(magic.MAC{0x02, 1, 2, 3, 4, 5}), listenAP)
	time.Sleep(100 * time.Millisecond)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	logOut := logs.String()
	if !strings.Contains(logOut, "RELAY_ALLOWED_MACS") || !strings.Contains(logOut, "source=1") {
		t.Fatalf("expected empty AllowedMACs warning and source drop, got:\n%s", logOut)
	}
}

func TestRegressionP03NoBroadcastLoopSamePort(t *testing.T) {
	// Bind an ephemeral port first to choose a same-port loopback listener/target.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	samePort := uint16(probe.LocalAddr().(*net.UDPAddr).Port)
	probe.Close()

	runSamePortTest := func(disableSelfDetect bool) int {
		cfg := config.RelayConfig{
			ListenAddr:    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), samePort).String(),
			ListenPort:    samePort,
			BroadcastAddr: netip.MustParseAddr("127.0.0.1"),
			BroadcastPort: samePort,
			MACBurst:      3,
			MACRefill:     10 * time.Second,
			GlobalPPS:     10,
		}
		var logs syncBuffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		readyCh := make(chan netip.AddrPort, 1)
		errCh := make(chan error, 1)
		go func() {
			errCh <- runWithOptions(ctx, cfg, logger, options{
				summaryInterval:   time.Second,
				disableSelfDetect: disableSelfDetect,
			}, readyCh)
		}()
		listenAP := <-readyCh

		cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()

		_, err = cli.WriteToUDPAddrPort(magic.Build(magic.MAC{0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE}), listenAP)
		if err != nil {
			t.Fatal(err)
		}

		// Wait to observe any loop iterations.
		time.Sleep(250 * time.Millisecond)
		cancel()
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
		return strings.Count(logs.String(), "relay forwarded")
	}

	// Layer 1 (self-detection): strictly 1 forward, self-echo dropped immediately.
	if forwarded := runSamePortTest(false); forwarded != 1 {
		t.Fatalf("with self-detection, forwarded = %d, want 1", forwarded)
	}

	// Layer 2 (rate-limit backstop with self-detection bypassed): strictly <= 3 (burst cap).
	if forwarded := runSamePortTest(true); forwarded > 3 || forwarded < 1 {
		t.Fatalf("without self-detection, forwarded = %d, want in [1, 3]", forwarded)
	}
}
