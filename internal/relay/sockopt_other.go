//go:build !unix

package relay

import "syscall"

func enableBroadcastSockopt(_, _ string, _ syscall.RawConn) error {
	return nil
}
