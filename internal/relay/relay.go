package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/iankvw/wol/internal/config"
	"github.com/iankvw/wol/internal/magic"
)

type dropReason string

const (
	dropLength     dropReason = "length"
	dropSelf       dropReason = "self"
	dropSource     dropReason = "source"
	dropMalformed  dropReason = "malformed"
	dropMAC        dropReason = "mac"
	dropMACRate    dropReason = "mac_rate"
	dropGlobalRate dropReason = "global_rate"
)

var dropReasonOrder = []dropReason{
	dropLength,
	dropSelf,
	dropSource,
	dropMalformed,
	dropMAC,
	dropMACRate,
	dropGlobalRate,
}

type dropTracker struct {
	mu     sync.Mutex
	counts map[dropReason]uint64
}

func newDropTracker() *dropTracker {
	return &dropTracker{counts: make(map[dropReason]uint64)}
}

func (d *dropTracker) inc(r dropReason) {
	d.mu.Lock()
	d.counts[r]++
	d.mu.Unlock()
}

func (d *dropTracker) drain() (uint64, map[dropReason]uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.counts) == 0 {
		return 0, nil
	}
	var total uint64
	snap := make(map[dropReason]uint64, len(d.counts))
	for k, v := range d.counts {
		if v > 0 {
			snap[k] = v
			total += v
		}
	}
	clear(d.counts)
	return total, snap
}

type options struct {
	clock             func() time.Time
	summaryInterval   time.Duration
	disableSelfDetect bool
}

// Run starts the UDP relay, enforces validation/loop-prevention/rate-limits, and
// shuts down cleanly when ctx is cancelled.
func Run(ctx context.Context, cfg config.RelayConfig, logger *slog.Logger) error {
	return runWithOptions(ctx, cfg, logger, options{
		clock:           time.Now,
		summaryInterval: time.Minute,
	}, nil)
}

func runWithOptions(ctx context.Context, cfg config.RelayConfig, logger *slog.Logger, opts options, readyCh chan<- netip.AddrPort) error {
	if logger == nil {
		logger = slog.Default()
	}
	if opts.clock == nil {
		opts.clock = time.Now
	}
	if opts.summaryInterval <= 0 {
		opts.summaryInterval = time.Minute
	}

	bcastDst, err := resolveBroadcastTarget(cfg)
	if err != nil {
		return err
	}

	recvPC, err := net.ListenPacket("udp4", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	recvConn := recvPC.(*net.UDPConn)
	defer recvConn.Close()

	lc := net.ListenConfig{Control: enableBroadcastSockopt}
	sendPC, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return fmt.Errorf("create broadcast socket: %w", err)
	}
	sendConn := sendPC.(*net.UDPConn)
	defer sendConn.Close()

	listenAP := recvConn.LocalAddr().(*net.UDPAddr).AddrPort()
	sendPort := uint16(sendConn.LocalAddr().(*net.UDPAddr).Port)

	var selfDetect *SelfDetector
	if !opts.disableSelfDetect {
		selfDetect, err = NewSelfDetector(sendPort)
		if err != nil {
			return fmt.Errorf("load local interface addresses: %w", err)
		}
		selfDetect.StartRefresh(ctx, time.Minute)
	}

	if listenAP.Port() == bcastDst.Port() {
		logger.Warn("listen port equals broadcast port; relying on self-detection and rate limits for loop prevention",
			"port", listenAP.Port())
	}
	if len(cfg.AllowedMACs) == 0 {
		logger.Warn("RELAY_ALLOWED_MACS가 비어 있어 모든 MAC을 브로드캐스트합니다. 개인용이면 설정을 권장합니다")
	}
	logger.Info("wol-relay started",
		"listen", listenAP.String(),
		"broadcast", bcastDst.String(),
		"interface", cfg.Interface,
		"allowed_macs", len(cfg.AllowedMACs),
		"allowed_sources", len(cfg.AllowedSources),
		"mac_burst", cfg.MACBurst,
		"mac_refill", cfg.MACRefill.String(),
		"global_pps", cfg.GlobalPPS,
	)

	if readyCh != nil {
		readyCh <- listenAP
	}

	allowedMACs := make(map[magic.MAC]struct{}, len(cfg.AllowedMACs))
	for _, m := range cfg.AllowedMACs {
		allowedMACs[m] = struct{}{}
	}
	macBucket := NewMACBucket(cfg.MACBurst, cfg.MACRefill, opts.clock)
	globalLim := NewGlobalLimiter(cfg.GlobalPPS, opts.clock)
	drops := newDropTracker()

	// Close receive socket when ctx is cancelled to unblock ReadFromUDPAddrPort.
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = recvConn.Close()
		case <-done:
		}
	}()
	defer close(done)

	summaryTicker := time.NewTicker(opts.summaryInterval)
	defer summaryTicker.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-summaryTicker.C:
				logDropSummary(logger, drops)
			}
		}
	}()

	buf := make([]byte, 2048)
	for {
		n, src, err := recvConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				logger.Info("wol-relay stopped")
				return nil
			}
			logger.Warn("udp receive error", "error", err)
			continue
		}

		srcUnmapped := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		pkt := buf[:n]

		// 1. Strict length check (102 or 108)
		if n != magic.PacketLen && n != magic.SecureOnPacketLen {
			recordDrop(logger, drops, dropLength, srcUnmapped)
			continue
		}

		// 2. Self-packet detection
		if selfDetect != nil && selfDetect.IsSelf(srcUnmapped) {
			recordDrop(logger, drops, dropSelf, srcUnmapped)
			continue
		}

		// 3. Allowed source CIDR check
		if len(cfg.AllowedSources) > 0 && !containsAddr(cfg.AllowedSources, srcUnmapped.Addr()) {
			recordDrop(logger, drops, dropSource, srcUnmapped)
			continue
		}

		// 4. Strict magic packet parsing
		mac, password, err := magic.Parse(pkt)
		if err != nil {
			recordDrop(logger, drops, dropMalformed, srcUnmapped)
			continue
		}

		// 5. Allowed MAC check
		if len(allowedMACs) > 0 {
			if _, ok := allowedMACs[mac]; !ok {
				recordDrop(logger, drops, dropMAC, srcUnmapped)
				continue
			}
		}

		// 6. Per-MAC token bucket
		if !macBucket.Allow(mac) {
			recordDrop(logger, drops, dropMACRate, srcUnmapped)
			continue
		}

		// 7. Global PPS cap
		if !globalLim.Allow() {
			recordDrop(logger, drops, dropGlobalRate, srcUnmapped)
			continue
		}

		// 8. Reconstruct canonical magic packet (+ optional 6-byte SecureOn password) and broadcast
		out := magic.Build(mac)
		if len(password) == 6 {
			out = append(out, password...)
		}
		if _, err := sendConn.WriteToUDPAddrPort(out, bcastDst); err != nil {
			logger.Error("broadcast send failed", "mac", mac.String(), "src", srcUnmapped.String(), "dst", bcastDst.String(), "error", err)
			continue
		}
		logger.Info("relay forwarded", "mac", mac.String(), "src", srcUnmapped.String(), "dst", bcastDst.String())
	}
}

func recordDrop(logger *slog.Logger, drops *dropTracker, reason dropReason, src netip.AddrPort) {
	drops.inc(reason)
	logger.Debug("relay dropped packet", "reason", string(reason), "src", src.String())
}

func logDropSummary(logger *slog.Logger, drops *dropTracker) {
	total, snap := drops.drain()
	if total == 0 {
		return
	}
	attrs := make([]any, 0, 2+len(snap)*2)
	attrs = append(attrs, "total", total)
	for _, r := range dropReasonOrder {
		if c := snap[r]; c > 0 {
			attrs = append(attrs, string(r), c)
		}
	}
	logger.Warn("relay dropped packets summary", attrs...)
}

func resolveBroadcastTarget(cfg config.RelayConfig) (netip.AddrPort, error) {
	if cfg.Interface == "" {
		return netip.AddrPortFrom(cfg.BroadcastAddr, cfg.BroadcastPort), nil
	}
	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("lookup interface %q: %w", cfg.Interface, err)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("read addresses on interface %q: %w", cfg.Interface, err)
	}
	bcast, ok := directedBroadcastIPv4(addrs)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("interface %q has no IPv4 address", cfg.Interface)
	}
	return netip.AddrPortFrom(bcast, cfg.BroadcastPort), nil
}

func directedBroadcastIPv4(addrs []net.Addr) (netip.Addr, bool) {
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || len(ipNet.Mask) < 4 {
			continue
		}
		mask4 := ipNet.Mask
		if len(mask4) == 16 {
			mask4 = mask4[12:16]
		}
		ipUint := binary.BigEndian.Uint32(ip4)
		maskUint := binary.BigEndian.Uint32(mask4)
		bcastUint := ipUint | ^maskUint
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], bcastUint)
		return netip.AddrFrom4(b), true
	}
	return netip.Addr{}, false
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
