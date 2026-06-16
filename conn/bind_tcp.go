/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// TCPMode selects whether a TCPBind dials out (client) or listens (server).
type TCPMode int

const (
	TCPModeClient TCPMode = iota
	TCPModeServer
)

// TCPConfig configures a TCPBind. Required fields: Endpoint (client) or Listen
// (server). All durations and Backoff default when left zero.
type TCPConfig struct {
	Mode TCPMode

	Endpoint string // client: HTTP-Upgrade target, e.g. https://host:443
	Listen   string // server: TCP listen address, e.g. :443

	Fwmark uint32 // SO_MARK on the TCP socket (Linux), prevents routing loops

	PeerIPS       []string        // client: pre-resolved IPs, tried in order (skips DNS)
	TCPSourcePort int             // client: fixed TCP source port (Linux, with SO_REUSEADDR)
	DialTimeout   time.Duration   // client: default 10s
	IdleTimeout   time.Duration   // read/write idle timeout, default 60s
	Backoff       []time.Duration // client reconnect backoff, default [1,2,4,8,10]s
	UserAgent     string          // client: HTTP User-Agent

	SetupSocket func(fd int) // raw-fd hook (bind-to-interface / VRF / Android)
}

const (
	defaultDialTimeout = 10 * time.Second
	defaultIdleTimeout = 60 * time.Second
)

func defaultBackoff() []time.Duration {
	return []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		10 * time.Second,
	}
}

func orDuration(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

// TCPBind carries WireGuard datagrams over a TCP stream using UoTLV/1 framing
// and an HTTP Upgrade handshake. It implements conn.Bind.
type TCPBind struct {
	cfg TCPConfig

	mu     sync.Mutex
	open   bool
	closed chan struct{} // closed on Close; nil before Open

	mark atomic.Uint32 // current SO_MARK; read lock-free from the socket-control path

	// client state
	cond         *sync.Cond // guards cur; signalled when cur becomes available
	cur          *tcpStream // current upstream connection, nil while (re)connecting
	clientEP     *StdNetEndpoint
	clientCtx    context.Context // cancelled on Close to abort in-flight dials
	clientCancel context.CancelFunc

	// server state
	ln      net.Listener
	httpSrv *http.Server
	conns   map[netip.AddrPort]*tcpStream
	recvCh  chan tcpRx
	rxPool  sync.Pool
}

var _ Bind = (*TCPBind)(nil)

// tcpRx is one received datagram handed from a server per-conn reader to the
// ReceiveFunc. buf is owned and returned to rxPool after the copy-out.
type tcpRx struct {
	buf []byte
	ep  Endpoint
}

func NewTCPBind(cfg TCPConfig) *TCPBind {
	b := &TCPBind{cfg: cfg}
	b.mark.Store(cfg.Fwmark)
	b.cond = sync.NewCond(&b.mu)
	b.rxPool = sync.Pool{New: func() any { return make([]byte, tcpMaxDatagram) }}
	return b
}

func (b *TCPBind) BatchSize() int { return IdealBatchSize }

func (b *TCPBind) ParseEndpoint(s string) (Endpoint, error) {
	e, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	ep := &StdNetEndpoint{AddrPort: e}
	if b.cfg.Mode == TCPModeClient {
		// Client has a single upstream; remember the configured peer endpoint so
		// received datagrams can be tagged consistently.
		b.mu.Lock()
		b.clientEP = ep
		b.mu.Unlock()
	}
	return ep, nil
}

func (b *TCPBind) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.open
}

func (b *TCPBind) currentMark() uint32 {
	return b.mark.Load()
}

// socketControl applies fwmark / source-port reuse / SetupSocket to a freshly
// created socket.
func (b *TCPBind) socketControl(_, _ string, c syscall.RawConn) error {
	var operr error
	err := c.Control(func(fd uintptr) {
		if b.cfg.Mode == TCPModeClient && b.cfg.TCPSourcePort > 0 {
			_ = tcpSetReuseAddr(fd)
		}
		if mark := b.currentMark(); mark > 0 {
			operr = tcpSetFwmark(fd, mark)
		}
		if b.cfg.SetupSocket != nil {
			b.cfg.SetupSocket(int(fd))
		}
	})
	if err != nil {
		return err
	}
	return operr
}

func (b *TCPBind) Open(port uint16) ([]ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, ErrBindAlreadyOpen
	}
	b.open = true
	b.closed = make(chan struct{})

	if b.cfg.Mode == TCPModeServer {
		actual, err := b.openServer()
		if err != nil {
			b.open = false
			return nil, 0, err
		}
		return []ReceiveFunc{b.recvServer}, actual, nil
	}

	b.cur = nil
	b.clientCtx, b.clientCancel = context.WithCancel(context.Background())
	go b.clientLoop(b.closed)
	return []ReceiveFunc{b.recvClient}, port, nil
}

func (b *TCPBind) Close() error {
	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		return nil
	}
	b.open = false
	close(b.closed)

	cur := b.cur
	b.cur = nil
	ln := b.ln
	srv := b.httpSrv
	conns := b.conns
	b.ln = nil
	b.httpSrv = nil
	b.conns = nil
	recvCh := b.recvCh
	b.recvCh = nil
	cancel := b.clientCancel
	b.clientCancel = nil
	b.cond.Broadcast() // wake any recvClient blocked on cond
	b.mu.Unlock()

	if cancel != nil {
		cancel() // abort any in-flight dial
	}
	if cur != nil {
		cur.kill()
	}
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, s := range conns {
		s.kill()
	}
	if recvCh != nil {
		close(recvCh) // unblock recvServer
	}
	return nil
}

func (b *TCPBind) SetMark(mark uint32) error {
	b.mark.Store(mark)
	return nil
}

// ---- client ----

// clientLoop maintains the single upstream connection, redialing with backoff.
func (b *TCPBind) clientLoop(done chan struct{}) {
	backoff := b.cfg.Backoff
	if len(backoff) == 0 {
		backoff = defaultBackoff()
	}
	idx := 0
	for {
		select {
		case <-done:
			return
		default:
		}

		dialCtx, cancel := context.WithTimeout(b.clientCtx, orDuration(b.cfg.DialTimeout, defaultDialTimeout))
		s, err := tcpDialUpgrade(dialCtx, b.cfg, b.socketControl)
		cancel()
		if err != nil {
			wait := backoff[idx]
			if idx < len(backoff)-1 {
				idx++
			}
			select {
			case <-time.After(wait):
			case <-done:
				return
			}
			continue
		}
		idx = 0

		b.mu.Lock()
		if !b.open {
			b.mu.Unlock()
			s.kill()
			return
		}
		b.cur = s
		b.cond.Broadcast()
		b.mu.Unlock()

		// Wait until this connection dies or the bind closes.
		select {
		case <-s.dead:
		case <-done:
			s.kill()
			return
		}
		b.mu.Lock()
		if b.cur == s {
			b.cur = nil
		}
		b.mu.Unlock()
	}
}

// getClientConn blocks until a live upstream connection exists or the bind closes.
func (b *TCPBind) getClientConn() *tcpStream {
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.cur == nil && b.open {
		b.cond.Wait()
	}
	if !b.open {
		return nil
	}
	return b.cur
}

func (b *TCPBind) recvClient(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	for {
		s := b.getClientConn()
		if s == nil {
			return 0, net.ErrClosed
		}
		if to := orDuration(b.cfg.IdleTimeout, defaultIdleTimeout); to > 0 {
			_ = s.SetReadDeadline(time.Now().Add(to))
		}
		n, err := s.fr.recv(bufs, sizes)
		if err != nil {
			s.kill()
			if b.isClosed() {
				return 0, net.ErrClosed
			}
			continue
		}
		ep := b.clientEndpoint(s)
		for i := 0; i < n; i++ {
			eps[i] = ep
		}
		return n, nil
	}
}

// clientEndpoint returns the endpoint to tag received datagrams with: the
// configured peer endpoint if known, else the connection's remote address.
func (b *TCPBind) clientEndpoint(s *tcpStream) Endpoint {
	b.mu.Lock()
	ep := b.clientEP
	b.mu.Unlock()
	if ep != nil {
		return ep
	}
	if ap, err := netip.ParseAddrPort(s.RemoteAddr().String()); err == nil {
		return &StdNetEndpoint{AddrPort: ap}
	}
	return &StdNetEndpoint{}
}

// ---- server ----

func (b *TCPBind) openServer() (uint16, error) {
	lc := net.ListenConfig{Control: b.socketControl}
	ln, err := lc.Listen(context.Background(), "tcp", b.cfg.Listen)
	if err != nil {
		return 0, err
	}
	b.ln = ln
	b.conns = make(map[netip.AddrPort]*tcpStream)
	b.recvCh = make(chan tcpRx, IdealBatchSize)
	b.httpSrv = &http.Server{Handler: http.HandlerFunc(b.handleUpgrade)}

	go b.httpSrv.Serve(ln)

	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	return ap.Port(), nil
}

func (b *TCPBind) handleUpgrade(w http.ResponseWriter, r *http.Request) {
	s, err := hijackUpgrade(w, r)
	if err != nil {
		return
	}
	ap, err := netip.ParseAddrPort(s.RemoteAddr().String())
	if err != nil {
		s.kill()
		return
	}
	ep := &StdNetEndpoint{AddrPort: ap}

	b.mu.Lock()
	if !b.open {
		b.mu.Unlock()
		s.kill()
		return
	}
	if old := b.conns[ap]; old != nil {
		old.kill()
	}
	b.conns[ap] = s
	done := b.closed
	b.mu.Unlock()

	b.serveConn(s, ep, done)
}

func (b *TCPBind) serveConn(s *tcpStream, ep Endpoint, done chan struct{}) {
	ap := ep.(*StdNetEndpoint).AddrPort
	defer func() {
		b.mu.Lock()
		if b.conns != nil && b.conns[ap] == s {
			delete(b.conns, ap)
		}
		b.mu.Unlock()
		s.kill()
	}()

	for {
		if to := orDuration(b.cfg.IdleTimeout, defaultIdleTimeout); to > 0 {
			_ = s.SetReadDeadline(time.Now().Add(to))
		}
		buf := b.rxPool.Get().([]byte)[:tcpMaxDatagram]
		n, err := s.fr.recvOne(buf)
		if err != nil {
			b.rxPool.Put(buf[:tcpMaxDatagram]) //nolint:staticcheck // pooled fixed-size buffer
			return
		}
		select {
		case b.recvCh <- tcpRx{buf: buf[:n], ep: ep}:
		case <-done:
			b.rxPool.Put(buf[:tcpMaxDatagram]) //nolint:staticcheck
			return
		case <-s.dead:
			b.rxPool.Put(buf[:tcpMaxDatagram]) //nolint:staticcheck
			return
		}
	}
}

func (b *TCPBind) recvServer(bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	rx, ok := <-b.recvCh
	if !ok {
		return 0, net.ErrClosed
	}
	n := 0
	deliver := func(rx tcpRx) {
		sizes[n] = copy(bufs[n], rx.buf)
		eps[n] = rx.ep
		b.rxPool.Put(rx.buf[:tcpMaxDatagram]) //nolint:staticcheck
		n++
	}
	deliver(rx)
	for n < len(bufs) {
		select {
		case rx, ok := <-b.recvCh:
			if !ok {
				return n, nil
			}
			deliver(rx)
		default:
			return n, nil
		}
	}
	return n, nil
}

// ---- send (both modes) ----

func (b *TCPBind) Send(bufs [][]byte, ep Endpoint) error {
	if b.cfg.Mode == TCPModeServer {
		return b.sendServer(bufs, ep)
	}
	return b.sendClient(bufs)
}

func (b *TCPBind) sendClient(bufs [][]byte) error {
	if len(bufs) == 0 {
		return nil
	}
	s := b.getClientConn()
	if s == nil {
		return net.ErrClosed
	}
	err := s.writeBatch(bufs, orDuration(b.cfg.IdleTimeout, defaultIdleTimeout))
	if err != nil {
		s.kill()
	}
	return err
}

func (b *TCPBind) sendServer(bufs [][]byte, ep Endpoint) error {
	if len(bufs) == 0 {
		return nil
	}
	sne, ok := ep.(*StdNetEndpoint)
	if !ok {
		return ErrWrongEndpointType
	}
	b.mu.Lock()
	var s *tcpStream
	if b.conns != nil {
		s = b.conns[sne.AddrPort]
	}
	b.mu.Unlock()
	if s == nil {
		return nil // unknown / disconnected peer; drop silently
	}
	err := s.writeBatch(bufs, orDuration(b.cfg.IdleTimeout, defaultIdleTimeout))
	if err != nil {
		s.kill()
	}
	return err
}
