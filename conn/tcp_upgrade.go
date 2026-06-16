/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

// tcpUpgradeProto is the token used in the HTTP Upgrade handshake, matching
// ProxyGuard's UoTLV/1 ("UDP over TCP, Length-Value v1").
const tcpUpgradeProto = "UoTLV/1"

var errBadUpgrade = errors.New("conn: invalid UoTLV/1 upgrade")

// headerHasToken reports whether the comma-separated header value contains token
// (case-insensitive). HTTP allows e.g. "Connection: Upgrade, close", which a
// reverse proxy or CDN may produce, so an exact match is too strict.
func headerHasToken(value, token string) bool {
	for _, part := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// tcpStream is an upgraded UoTLV/1 connection. Reads drain any bytes buffered
// during the HTTP upgrade before falling through to the underlying conn, while
// Write/Close/SetReadDeadline operate directly on the conn (so optimization-b's
// SetReadDeadline is always available). Each stream owns its write mutex and
// frame scratch so sends to different peers never block one another.
type tcpStream struct {
	net.Conn
	rd       io.Reader
	fr       *frameReader
	wmu      sync.Mutex
	fw       frameWriter
	dead     chan struct{}
	deadOnce sync.Once
}

func newTCPStream(c net.Conn, leftover []byte) *tcpStream {
	s := &tcpStream{Conn: c, rd: c, dead: make(chan struct{})}
	if len(leftover) > 0 {
		s.rd = io.MultiReader(bytes.NewReader(leftover), c)
	}
	s.fr = newFrameReader(s)
	return s
}

func (s *tcpStream) Read(p []byte) (int, error) { return s.rd.Read(p) }

// writeBatch frames and writes a batch of datagrams under this stream's own lock,
// bounding the write with wto so a stalled peer cannot block indefinitely.
func (s *tcpStream) writeBatch(bufs [][]byte, wto time.Duration) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if wto > 0 {
		_ = s.SetWriteDeadline(time.Now().Add(wto))
	}
	return s.fw.writeBatch(s, bufs)
}

// kill closes the connection and latches the dead channel exactly once.
func (s *tcpStream) kill() {
	s.deadOnce.Do(func() {
		close(s.dead)
		_ = s.Conn.Close()
	})
}

// dialEndpoint dials host:port, trying each pre-resolved IP in peerIPS in order
// (skipping DNS) when provided.
func dialEndpoint(ctx context.Context, d *net.Dialer, host, port string, peerIPS []string) (net.Conn, error) {
	if len(peerIPS) == 0 {
		return d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	var err error
	for _, ip := range peerIPS {
		var conn net.Conn
		conn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// tcpDialUpgrade dials cfg.Endpoint, performs the HTTP/1.1 Upgrade by hand (not
// via http.Client, so the underlying net.Conn is retained), and returns the
// upgraded stream. control applies fwmark / source-port options to the socket.
func tcpDialUpgrade(ctx context.Context, cfg TCPConfig, control controlFn) (*tcpStream, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, err
	}
	useTLS := u.Scheme == "https"
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}

	d := &net.Dialer{
		Timeout: orDuration(cfg.DialTimeout, defaultDialTimeout),
		Control: control,
	}
	if cfg.TCPSourcePort > 0 {
		d.LocalAddr = &net.TCPAddr{Port: cfg.TCPSourcePort}
	}
	raw, err := dialEndpoint(ctx, d, host, port, cfg.PeerIPS)
	if err != nil {
		return nil, err
	}

	var conn net.Conn = raw
	if useTLS {
		tconn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13})
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		conn = tconn
	}

	if err := writeUpgradeRequest(conn, u, cfg); err != nil {
		_ = conn.Close()
		return nil, err
	}

	leftover, err := readUpgradeResponse(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return newTCPStream(conn, leftover), nil
}

// writeUpgradeRequest sends the GET + Upgrade request line and headers.
func writeUpgradeRequest(conn net.Conn, u *url.URL, cfg TCPConfig) error {
	path := u.RequestURI()
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&b, "Host: %s\r\n", u.Host)
	b.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&b, "Upgrade: %s\r\n", tcpUpgradeProto)
	if cfg.UserAgent != "" {
		fmt.Fprintf(&b, "User-Agent: %s\r\n", cfg.UserAgent)
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(conn, b.String())
	return err
}

// readUpgradeResponse parses the 101 status line and headers, validates the
// upgrade, and returns any stream bytes that were buffered past the headers.
func readUpgradeResponse(conn net.Conn) ([]byte, error) {
	br := bufio.NewReader(conn)
	tp := textproto.NewReader(br)
	statusLine, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	// "HTTP/1.1 101 Switching Protocols"
	fields := strings.SplitN(statusLine, " ", 3)
	if len(fields) < 2 || fields[1] != "101" {
		return nil, fmt.Errorf("conn: upgrade failed, got status line %q", statusLine)
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	if !headerHasToken(hdr.Get("Connection"), "Upgrade") ||
		!headerHasToken(hdr.Get("Upgrade"), tcpUpgradeProto) {
		return nil, errBadUpgrade
	}
	// Anything already buffered belongs to the UoTLV/1 stream.
	if n := br.Buffered(); n > 0 {
		leftover := make([]byte, n)
		if _, err := io.ReadFull(br, leftover); err != nil {
			return nil, err
		}
		return leftover, nil
	}
	return nil, nil
}

// hijackUpgrade validates an inbound Upgrade request, writes the 101 response,
// hijacks the connection, and returns the resulting stream.
func hijackUpgrade(w http.ResponseWriter, r *http.Request) (*tcpStream, error) {
	if r.Method != http.MethodGet {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return nil, errBadUpgrade
	}
	if !headerHasToken(r.Header.Get("Connection"), "Upgrade") ||
		!headerHasToken(r.Header.Get("Upgrade"), tcpUpgradeProto) {
		http.Error(w, "expected "+tcpUpgradeProto+" upgrade", http.StatusUpgradeRequired)
		return nil, errBadUpgrade
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return nil, errBadUpgrade
	}
	w.Header().Set("Connection", "Upgrade")
	w.Header().Set("Upgrade", tcpUpgradeProto)
	w.WriteHeader(http.StatusSwitchingProtocols)

	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	var leftover []byte
	if n := brw.Reader.Buffered(); n > 0 {
		leftover = make([]byte, n)
		if _, err := io.ReadFull(brw.Reader, leftover); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return newTCPStream(conn, leftover), nil
}
