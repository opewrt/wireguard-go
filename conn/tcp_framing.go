/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package conn

import (
	"encoding/binary"
	"errors"
	"io"
)

// UoTLV/1 ("UDP over TCP, Length-Value v1") framing, as used by ProxyGuard:
// each datagram on the TCP stream is prefixed with a 2-byte big-endian length.
const (
	tcpFrameHdrLen = 2
	tcpMaxDatagram = 1<<16 - 1                       // 65535, the largest length a 2-byte header can express
	tcpReadBufSize = tcpFrameHdrLen + tcpMaxDatagram // holds exactly one maximum frame
)

// errFrameTooLarge is returned if a frame cannot fit in the read buffer. With a
// buffer sized to one maximum frame this is unreachable for well-formed input;
// it guards against a corrupt length on a desynchronised stream.
var errFrameTooLarge = errors.New("conn: TCP frame exceeds buffer")

// frameWriter encodes a batch of datagrams as length-prefixed frames into one
// reused buffer and writes it with a single Write. It never prepends in place,
// so the caller's packet buffers (which have no leading headroom) are untouched.
// A single coalesced Write is used rather than net.Buffers gathered I/O so that a
// TLS-wrapped connection emits one record per batch instead of two per datagram.
type frameWriter struct {
	buf []byte // reused scratch for the coalesced batch
}

// writeBatch frames every datagram in bufs as [len][payload] into one buffer and
// writes it in a single call.
func (fw *frameWriter) writeBatch(w io.Writer, bufs [][]byte) error {
	total := 0
	for _, b := range bufs {
		total += tcpFrameHdrLen + len(b)
	}
	if cap(fw.buf) < total {
		fw.buf = make([]byte, total)
	}
	fw.buf = fw.buf[:total]
	off := 0
	for _, b := range bufs {
		binary.BigEndian.PutUint16(fw.buf[off:off+tcpFrameHdrLen], uint16(len(b)))
		off += tcpFrameHdrLen
		off += copy(fw.buf[off:], b)
	}
	_, err := w.Write(fw.buf)
	return err
}

// frameReader deframes the UoTLV/1 stream. It accumulates bytes from r and hands
// out complete datagrams, reassembling any that span multiple reads.
type frameReader struct {
	r    io.Reader
	buf  []byte
	todo int // number of valid bytes at buf[off:todo]
	off  int // parse offset of the next undelivered frame
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: r, buf: make([]byte, tcpReadBufSize)}
}

// pop copies the next fully-buffered datagram into dst and returns ok=true. It
// never reads from r; ok=false means more bytes are needed.
func (fr *frameReader) pop(dst []byte) (n int, ok bool) {
	if fr.todo-fr.off < tcpFrameHdrLen {
		return 0, false
	}
	dl := int(binary.BigEndian.Uint16(fr.buf[fr.off : fr.off+tcpFrameHdrLen]))
	end := fr.off + tcpFrameHdrLen + dl
	if fr.todo < end {
		return 0, false
	}
	n = copy(dst, fr.buf[fr.off+tcpFrameHdrLen:end])
	fr.off = end
	return n, true
}

// fill compacts already-consumed bytes to the front and blocks reading more
// from r. The blocking happens on the underlying conn, which the caller may bound
// with SetReadDeadline.
func (fr *frameReader) fill() error {
	if fr.off > 0 {
		fr.todo = copy(fr.buf, fr.buf[fr.off:fr.todo])
		fr.off = 0
	}
	if fr.todo == len(fr.buf) {
		return errFrameTooLarge
	}
	n, err := fr.r.Read(fr.buf[fr.todo:])
	fr.todo += n
	if n > 0 && err == io.EOF {
		// Deliver the trailing bytes before reporting EOF on the next call.
		return nil
	}
	return err
}

// recv fills bufs/sizes with as many datagrams as are available, blocking only
// until the first one is ready. It returns at least one datagram on success, or
// an error (io.EOF / net.ErrClosed / a read deadline) when none can be produced.
func (fr *frameReader) recv(bufs [][]byte, sizes []int) (int, error) {
	n := 0
	for n < len(bufs) {
		if sz, ok := fr.pop(bufs[n]); ok {
			sizes[n] = sz
			n++
			continue
		}
		if n > 0 {
			break // drain only what is buffered; never block for a full batch
		}
		if err := fr.fill(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// recvOne blocks until exactly one datagram is available, copying it into dst.
func (fr *frameReader) recvOne(dst []byte) (int, error) {
	for {
		if n, ok := fr.pop(dst); ok {
			return n, nil
		}
		if err := fr.fill(); err != nil {
			return 0, err
		}
	}
}
