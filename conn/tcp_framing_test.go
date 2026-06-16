/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// oneByteReader returns at most one byte per Read, to exercise the frameReader's
// handling of datagrams split across multiple reads.
type oneByteReader struct{ r io.Reader }

func (o oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.r.Read(p[:1])
}

func writeFramedBatch(t *testing.T, w io.Writer, dgrams [][]byte) {
	t.Helper()
	var fw frameWriter
	if err := fw.writeBatch(w, dgrams); err != nil {
		t.Fatalf("writeBatch: %v", err)
	}
}

func TestFrameWriterEncoding(t *testing.T) {
	var buf bytes.Buffer
	dgrams := [][]byte{[]byte("hello"), []byte("xy")}
	writeFramedBatch(t, &buf, dgrams)

	got := buf.Bytes()
	// [00 05] hello [00 02] xy
	want := []byte{0, 5, 'h', 'e', 'l', 'l', 'o', 0, 2, 'x', 'y'}
	if !bytes.Equal(got, want) {
		t.Fatalf("encoding mismatch\n got: %v\nwant: %v", got, want)
	}
}

func TestFrameRoundTripBatch(t *testing.T) {
	var buf bytes.Buffer
	dgrams := [][]byte{[]byte("alpha"), []byte("b"), []byte("gammagamma")}
	writeFramedBatch(t, &buf, dgrams)

	fr := newFrameReader(&buf)
	bufs := make([][]byte, 4)
	for i := range bufs {
		bufs[i] = make([]byte, tcpMaxDatagram)
	}
	sizes := make([]int, 4)

	n, err := fr.recv(bufs, sizes)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if n != 3 {
		t.Fatalf("recv n = %d, want 3", n)
	}
	for i, want := range dgrams {
		if got := bufs[i][:sizes[i]]; !bytes.Equal(got, want) {
			t.Fatalf("datagram %d = %q, want %q", i, got, want)
		}
	}
}

// A datagram split one byte at a time must still be reassembled.
func TestFrameRoundTripSplitReads(t *testing.T) {
	var buf bytes.Buffer
	dgrams := [][]byte{bytes.Repeat([]byte("Z"), 1400)}
	writeFramedBatch(t, &buf, dgrams)

	fr := newFrameReader(oneByteReader{&buf})
	dst := make([]byte, tcpMaxDatagram)
	bufs := [][]byte{dst}
	sizes := make([]int, 1)

	n, err := fr.recv(bufs, sizes)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if n != 1 || sizes[0] != 1400 {
		t.Fatalf("recv n=%d size=%d, want 1/1400", n, sizes[0])
	}
	if !bytes.Equal(bufs[0][:sizes[0]], dgrams[0]) {
		t.Fatalf("reassembled datagram mismatch")
	}
}

// recv must block for the first datagram but then drain only what is already
// buffered, never blocking for a full batch.
func TestFrameRecvDrainsWithoutBlocking(t *testing.T) {
	var buf bytes.Buffer
	dgrams := [][]byte{[]byte("one"), []byte("two")}
	writeFramedBatch(t, &buf, dgrams)

	fr := newFrameReader(&buf)
	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = make([]byte, tcpMaxDatagram)
	}
	sizes := make([]int, 8)

	n, err := fr.recv(bufs, sizes)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if n != 2 {
		t.Fatalf("recv n = %d, want 2 (both buffered datagrams)", n)
	}
}

// A maximum-size datagram (65535) must fit and round-trip.
func TestFrameMaxSizeDatagram(t *testing.T) {
	var buf bytes.Buffer
	big := bytes.Repeat([]byte("M"), tcpMaxDatagram)
	writeFramedBatch(t, &buf, [][]byte{big})
	if l := binary.BigEndian.Uint16(buf.Bytes()[:2]); int(l) != tcpMaxDatagram {
		t.Fatalf("header length = %d, want %d", l, tcpMaxDatagram)
	}

	fr := newFrameReader(&buf)
	bufs := [][]byte{make([]byte, tcpMaxDatagram)}
	sizes := make([]int, 1)
	n, err := fr.recv(bufs, sizes)
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if n != 1 || sizes[0] != tcpMaxDatagram {
		t.Fatalf("recv n=%d size=%d, want 1/%d", n, sizes[0], tcpMaxDatagram)
	}
	if !bytes.Equal(bufs[0][:sizes[0]], big) {
		t.Fatalf("max-size datagram mismatch")
	}
}

func TestFrameRecvPropagatesEOF(t *testing.T) {
	fr := newFrameReader(bytes.NewReader(nil))
	bufs := [][]byte{make([]byte, tcpMaxDatagram)}
	sizes := make([]int, 1)
	_, err := fr.recv(bufs, sizes)
	if err != io.EOF {
		t.Fatalf("recv err = %v, want io.EOF", err)
	}
}
