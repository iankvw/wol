//go:build unix

package sender

import "syscall"

func disableBroadcastSockopt(c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		// Go's net package enables SO_BROADCAST by default on SOCK_DGRAM sockets;
		// explicitly clear it so the kernel rejects accidental broadcast targets with EACCES.
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 0)
	}); err != nil {
		return err
	}
	return sockErr
}
