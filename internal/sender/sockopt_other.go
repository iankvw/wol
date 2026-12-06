//go:build !unix

package sender

import "syscall"

func disableBroadcastSockopt(syscall.RawConn) error {
	return nil
}
