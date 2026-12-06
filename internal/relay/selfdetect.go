package relay

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"
)

// SelfDetector identifies packets sent by this relay instance using a cached set
// of local IPv4 interface addresses and the relay's outbound socket port.
type SelfDetector struct {
	sendPort uint16
	mu       sync.RWMutex
	addrs    map[netip.Addr]struct{}
}

// NewSelfDetector initializes a SelfDetector for the given outbound UDP port.
func NewSelfDetector(sendPort uint16) (*SelfDetector, error) {
	d := &SelfDetector{
		sendPort: sendPort,
		addrs:    make(map[netip.Addr]struct{}),
	}
	if err := d.Refresh(); err != nil {
		return nil, err
	}
	return d, nil
}

// Refresh reloads local IPv4 interface addresses (including loopback).
func (d *SelfDetector) Refresh() error {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	next := make(map[netip.Addr]struct{})
	for _, a := range ifAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip4)
		if ok {
			next[addr] = struct{}{}
		}
	}

	d.mu.Lock()
	d.addrs = next
	d.mu.Unlock()
	return nil
}

// IsSelf reports whether src matches a local IPv4 address and the outbound port.
func (d *SelfDetector) IsSelf(src netip.AddrPort) bool {
	if d == nil || src.Port() != d.sendPort {
		return false
	}
	addr := src.Addr().Unmap()
	d.mu.RLock()
	_, ok := d.addrs[addr]
	d.mu.RUnlock()
	return ok
}

// StartRefresh periodically refreshes local addresses until ctx is cancelled.
func (d *SelfDetector) StartRefresh(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = d.Refresh()
			}
		}
	}()
}
