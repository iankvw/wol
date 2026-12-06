package sender

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestUDPSenderLoopbackAndTiming(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	payload := bytes.Repeat([]byte{0xAB}, 102)

	type pkt struct {
		data []byte
		at   time.Time
	}
	recvCh := make(chan pkt, 4)
	go func() {
		buf := make([]byte, 256)
		for {
			n, _, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			cp := append([]byte(nil), buf[:n]...)
			recvCh <- pkt{data: cp, at: time.Now()}
		}
	}()

	s := UDPSender{Count: 3, Interval: 40 * time.Millisecond}
	start := time.Now()
	if err := s.Send(context.Background(), dst, payload); err != nil {
		t.Fatalf("Send() error: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 70*time.Millisecond {
		t.Fatalf("Send() elapsed = %v, expected at least ~80ms across 2 intervals", elapsed)
	}

	var received []pkt
	for range 3 {
		select {
		case p := <-recvCh:
			if !bytes.Equal(p.data, payload) {
				t.Fatalf("received unexpected payload length %d", len(p.data))
			}
			received = append(received, p)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for packet")
		}
	}
	if received[2].at.Sub(received[0].at) < 60*time.Millisecond {
		t.Fatalf("interval between packet 1 and 3 too short: %v", received[2].at.Sub(received[0].at))
	}
}

func TestUDPSenderContextCancellation(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	dst := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	s := UDPSender{Count: 5, Interval: 200 * time.Millisecond}
	err = s.Send(ctx, dst, make([]byte, 102))
	if err == nil {
		t.Fatalf("expected context deadline error, got nil")
	}

	preCanceled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if err := s.Send(preCanceled, dst, make([]byte, 102)); err == nil {
		t.Fatalf("expected error on pre-cancelled context, got nil")
	}
}

func TestUDPSenderRejectsBroadcastWithoutSOBroadcast(t *testing.T) {
	s := UDPSender{Count: 1, Interval: 0}
	err := s.Send(context.Background(), netip.MustParseAddrPort("255.255.255.255:9"), make([]byte, 102))
	if err == nil {
		t.Fatalf("expected broadcast send to fail without SO_BROADCAST, got nil")
	}
}
