package sender

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Sender transmits a Wake-on-LAN magic packet payload to dst.
type Sender interface {
	Send(ctx context.Context, dst netip.AddrPort, payload []byte) error
}

// UDPSender sends magic packets over an unconnected IPv4 UDP socket with
// SO_BROADCAST disabled (providing kernel-level EACCES defense in depth).
type UDPSender struct {
	Count    int
	Interval time.Duration
	Logger   *slog.Logger
}

// Send transmits payload to dst Count times separated by Interval.
func (s UDPSender) Send(ctx context.Context, dst netip.AddrPort, payload []byte) error {
	count := s.Count
	if count <= 0 {
		count = 3
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			return disableBroadcastSockopt(c)
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return err
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()

	sent := 0
	for i := range count {
		if err := ctx.Err(); err != nil {
			if sent > 0 && s.Logger != nil {
				s.Logger.Warn("partial magic packet send cancelled",
					"sent", sent, "total", count, "target", dst.String(), "error", err)
			}
			return err
		}

		if _, err := conn.WriteToUDPAddrPort(payload, dst); err != nil {
			if sent == 0 {
				return err
			}
			if s.Logger != nil {
				s.Logger.Warn("partial magic packet send failure",
					"sent", sent, "total", count, "target", dst.String(), "error", err)
			}
			return nil
		}
		sent++

		if i < count-1 && s.Interval > 0 {
			timer := time.NewTimer(s.Interval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				if s.Logger != nil {
					s.Logger.Warn("partial magic packet send cancelled during interval",
						"sent", sent, "total", count, "target", dst.String(), "error", ctx.Err())
				}
				return ctx.Err()
			}
		}
	}
	return nil
}
