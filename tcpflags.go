//go:build !windows

/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"flag"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// tcpFlags holds the --tcp-* command-line options for carrying WireGuard over
// TCP. Configuration is by command-line flags only.
type tcpFlags struct {
	mode       string
	endpoint   string
	listen     string
	peerIPs    string
	userAgent  string
	fwmark     int
	sourcePort int
	idleSec    int
	dialSec    int
}

func (t *tcpFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&t.mode, "tcp-mode", "", `carry WireGuard over TCP: "client" or "server" (UoTLV/1 over HTTP Upgrade)`)
	fs.StringVar(&t.endpoint, "tcp-endpoint", "", "client: HTTP(S) Upgrade target, e.g. https://host:443")
	fs.StringVar(&t.listen, "tcp-listen", "", "server: TCP listen address, e.g. :443")
	fs.StringVar(&t.peerIPs, "tcp-peer-ips", "", "client: comma-separated pre-resolved IPs (skip DNS)")
	fs.StringVar(&t.userAgent, "tcp-user-agent", "", "client: HTTP User-Agent header")
	fs.IntVar(&t.fwmark, "tcp-fwmark", 0, "SO_MARK applied to TCP sockets (Linux), prevents routing loops")
	fs.IntVar(&t.sourcePort, "tcp-source-port", 0, "client: fixed TCP source port")
	fs.IntVar(&t.idleSec, "tcp-idle-timeout", 0, "read/write idle timeout in seconds (default 60)")
	fs.IntVar(&t.dialSec, "tcp-dial-timeout", 0, "client dial timeout in seconds (default 10)")
}

// config resolves the effective TCPConfig from the flags. ok is false when
// --tcp-mode is not set, in which case the default UDP bind should be used.
func (t *tcpFlags) config() (conn.TCPConfig, bool) {
	var cfg conn.TCPConfig
	switch strings.ToLower(strings.TrimSpace(t.mode)) {
	case "client":
		cfg.Mode = conn.TCPModeClient
	case "server":
		cfg.Mode = conn.TCPModeServer
	default:
		return cfg, false
	}

	cfg.Endpoint = t.endpoint
	cfg.Listen = t.listen
	cfg.UserAgent = t.userAgent
	cfg.Fwmark = uint32(t.fwmark)
	cfg.TCPSourcePort = t.sourcePort
	if t.idleSec > 0 {
		cfg.IdleTimeout = time.Duration(t.idleSec) * time.Second
	}
	if t.dialSec > 0 {
		cfg.DialTimeout = time.Duration(t.dialSec) * time.Second
	}
	for _, ip := range strings.Split(t.peerIPs, ",") {
		if ip = strings.TrimSpace(ip); ip != "" {
			cfg.PeerIPS = append(cfg.PeerIPS, ip)
		}
	}
	return cfg, true
}
