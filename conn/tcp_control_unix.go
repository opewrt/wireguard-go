//go:build linux || openbsd || freebsd

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import "golang.org/x/sys/unix"

// tcpSetFwmark applies the SO_MARK (or platform equivalent, via fwmarkIoctl
// defined in mark_unix.go) to a TCP socket so its packets are not routed back
// into the WireGuard tunnel.
func tcpSetFwmark(fd uintptr, mark uint32) error {
	if fwmarkIoctl == 0 || mark == 0 {
		return nil
	}
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, fwmarkIoctl, int(mark))
}

// tcpSetReuseAddr enables SO_REUSEADDR so a fixed TCP source port can be reused
// across reconnects.
func tcpSetReuseAddr(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
}
