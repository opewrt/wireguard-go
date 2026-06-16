//go:build !linux && !openbsd && !freebsd

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

// tcpSetFwmark is a no-op on platforms without a socket mark concept.
func tcpSetFwmark(fd uintptr, mark uint32) error { return nil }

// tcpSetReuseAddr is a no-op on platforms where source-port reuse is unneeded.
func tcpSetReuseAddr(fd uintptr) error { return nil }
