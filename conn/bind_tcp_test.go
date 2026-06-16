/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

// recvResult carries one ReceiveFunc result for assertion from a goroutine.
type recvResult struct {
	n     int
	sizes []int
	bufs  [][]byte
	eps   []Endpoint
	err   error
}

// recvOnce runs fn once in a goroutine and returns its result or fails on timeout.
func recvOnce(t *testing.T, fn ReceiveFunc, timeout time.Duration) recvResult {
	t.Helper()
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, tcpMaxDatagram)
	}
	sizes := make([]int, IdealBatchSize)
	eps := make([]Endpoint, IdealBatchSize)

	ch := make(chan recvResult, 1)
	go func() {
		n, err := fn(bufs, sizes, eps)
		ch <- recvResult{n: n, sizes: sizes, bufs: bufs, eps: eps, err: err}
	}()
	select {
	case r := <-ch:
		return r
	case <-time.After(timeout):
		t.Fatal("ReceiveFunc timed out")
		return recvResult{}
	}
}

func newServerBind(t *testing.T) (*TCPBind, ReceiveFunc, uint16) {
	t.Helper()
	b := NewTCPBind(TCPConfig{Mode: TCPModeServer, Listen: "127.0.0.1:0"})
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("server Open: %v", err)
	}
	if len(fns) != 1 {
		t.Fatalf("server returned %d ReceiveFuncs, want 1", len(fns))
	}
	return b, fns[0], port
}

func newClientBind(t *testing.T, port uint16) (*TCPBind, ReceiveFunc, Endpoint) {
	t.Helper()
	b := NewTCPBind(TCPConfig{
		Mode:     TCPModeClient,
		Endpoint: fmt.Sprintf("http://127.0.0.1:%d", port),
	})
	ep, err := b.ParseEndpoint("10.0.0.1:51820")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("client Open: %v", err)
	}
	return b, fns[0], ep
}

func TestTCPBindClientServerRoundTrip(t *testing.T) {
	srv, srvRecv, port := newServerBind(t)
	defer srv.Close()
	cli, cliRecv, peerEP := newClientBind(t, port)
	defer cli.Close()

	// Client -> Server
	msgs := [][]byte{[]byte("handshake"), []byte("data-packet-2")}
	if err := cli.Send(msgs, peerEP); err != nil {
		t.Fatalf("client Send: %v", err)
	}

	got := recvOnce(t, srvRecv, 3*time.Second)
	if got.err != nil {
		t.Fatalf("server recv err: %v", got.err)
	}
	if got.n != 2 {
		t.Fatalf("server recv n = %d, want 2", got.n)
	}
	for i, want := range msgs {
		if g := got.bufs[i][:got.sizes[i]]; !bytes.Equal(g, want) {
			t.Fatalf("server msg %d = %q, want %q", i, g, want)
		}
	}
	clientSeenEP := got.eps[0]
	if clientSeenEP == nil {
		t.Fatal("server saw nil endpoint")
	}

	// Server -> Client, replying to the endpoint it observed.
	reply := [][]byte{[]byte("reply-to-client")}
	if err := srv.Send(reply, clientSeenEP); err != nil {
		t.Fatalf("server Send: %v", err)
	}

	rgot := recvOnce(t, cliRecv, 3*time.Second)
	if rgot.err != nil {
		t.Fatalf("client recv err: %v", rgot.err)
	}
	if rgot.n != 1 || !bytes.Equal(rgot.bufs[0][:rgot.sizes[0]], reply[0]) {
		t.Fatalf("client recv = %q (n=%d), want %q", rgot.bufs[0][:rgot.sizes[0]], rgot.n, reply[0])
	}
	// Client tags received datagrams with the configured peer endpoint.
	if rgot.eps[0].DstToString() != peerEP.DstToString() {
		t.Fatalf("client recv endpoint = %s, want %s", rgot.eps[0].DstToString(), peerEP.DstToString())
	}
}

func TestTCPBindCloseUnblocksReceive(t *testing.T) {
	b := NewTCPBind(TCPConfig{Mode: TCPModeClient, Endpoint: "http://127.0.0.1:1"})
	fns, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	recv := fns[0]

	ch := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, tcpMaxDatagram)}
		sizes := make([]int, 1)
		eps := make([]Endpoint, 1)
		_, err := recv(bufs, sizes, eps)
		ch <- err
	}()

	time.Sleep(100 * time.Millisecond) // let recv block on getClientConn
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-ch:
		if err == nil {
			t.Fatal("recv returned nil error after Close, want net.ErrClosed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recv did not unblock after Close")
	}
}

func TestTCPBindReopenAfterClose(t *testing.T) {
	b := NewTCPBind(TCPConfig{Mode: TCPModeServer, Listen: "127.0.0.1:0"})
	_, _, err := b.Open(0)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatalf("reopen after close: %v", err)
	}
	if _, _, err := b.Open(0); err != ErrBindAlreadyOpen {
		t.Fatalf("double Open err = %v, want ErrBindAlreadyOpen", err)
	}
	b.Close()
}

func TestTCPBindClientReconnects(t *testing.T) {
	srv, srvRecv, port := newServerBind(t)
	cli := NewTCPBind(TCPConfig{
		Mode:     TCPModeClient,
		Endpoint: fmt.Sprintf("http://127.0.0.1:%d", port),
		Backoff:  []time.Duration{50 * time.Millisecond},
	})
	peerEP, _ := cli.ParseEndpoint("10.0.0.1:51820")
	cfns, _, err := cli.Open(0)
	if err != nil {
		t.Fatalf("client Open: %v", err)
	}
	defer cli.Close()

	// A real WireGuard device always runs its receive loop; mirror that so the
	// client notices when the server-side connection dies and redials.
	cliRecv := cfns[0]
	go func() {
		bufs := make([][]byte, IdealBatchSize)
		for i := range bufs {
			bufs[i] = make([]byte, tcpMaxDatagram)
		}
		sizes := make([]int, IdealBatchSize)
		eps := make([]Endpoint, IdealBatchSize)
		for {
			if _, err := cliRecv(bufs, sizes, eps); err == net.ErrClosed {
				return
			}
		}
	}()

	// First exchange establishes the connection.
	if err := cli.Send([][]byte{[]byte("first")}, peerEP); err != nil {
		t.Fatalf("send first: %v", err)
	}
	got := recvOnce(t, srvRecv, 3*time.Second)
	if got.err != nil || got.n != 1 {
		t.Fatalf("server recv first: n=%d err=%v", got.n, got.err)
	}

	// Restart the server on the SAME port to force the client to reconnect.
	srv.Close()
	time.Sleep(100 * time.Millisecond)
	srv2 := NewTCPBind(TCPConfig{Mode: TCPModeServer, Listen: fmt.Sprintf("127.0.0.1:%d", port)})
	var srv2Recv ReceiveFunc
	for i := 0; i < 50; i++ {
		fns2, _, err := srv2.Open(0)
		if err == nil {
			srv2Recv = fns2[0]
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if srv2Recv == nil {
		t.Fatal("could not rebind server on original port")
	}
	defer srv2.Close()

	// The client should redial; retry sends until one lands on the new server.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = cli.Send([][]byte{[]byte("after-reconnect")}, peerEP)
		bufs := make([][]byte, IdealBatchSize)
		for i := range bufs {
			bufs[i] = make([]byte, tcpMaxDatagram)
		}
		sizes := make([]int, IdealBatchSize)
		eps := make([]Endpoint, IdealBatchSize)
		done := make(chan recvResult, 1)
		go func() {
			n, err := srv2Recv(bufs, sizes, eps)
			done <- recvResult{n: n, sizes: sizes, bufs: bufs, err: err}
		}()
		select {
		case r := <-done:
			if r.err == nil && r.n >= 1 && bytes.Equal(r.bufs[0][:r.sizes[0]], []byte("after-reconnect")) {
				return // success
			}
		case <-time.After(300 * time.Millisecond):
			// retry send
		}
	}
	t.Fatal("client did not reconnect to restarted server")
}
