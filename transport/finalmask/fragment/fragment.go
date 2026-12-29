// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

// Package fragment is the "fragment" finalmask of Xray-core: it cuts the
// first writes of a TCP stream into pieces.
//
// Ported from Xray-core v26.12.22, transport/internet/finalmask/fragment
// (MPL-2.0).
package fragment

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask"
)

const (
	// maxLength is the longest piece: more than one TLS record holds.
	maxLength = 1 << 16
	// maxPieces is the most pieces one write becomes, whatever length and
	// max-split say; the rest goes out in the last one.
	maxPieces = 1024
	maxRanges = 64
)

// Option is the mask's settings as written in the config.
type Option struct {
	// Packets: "tlshello" splits the first TLS ClientHello into TLS records,
	// "" splits every write into TCP segments, "N-M" splits writes N to M.
	Packets string `proxy:"packets,omitempty"`
	// Length (bytes) and Delay (milliseconds) are the ranges of every piece;
	// Lengths and Delays give piece i its own range instead, the last entry
	// serving every later piece.
	Length   finalmask.Range   `proxy:"length,omitempty"`
	Delay    finalmask.Range   `proxy:"delay,omitempty"`
	Lengths  []finalmask.Range `proxy:"lengths,omitempty"`
	Delays   []finalmask.Range `proxy:"delays,omitempty"`
	MaxSplit finalmask.Range   `proxy:"max-split,omitempty"` // the most pieces of a write, 0 for no limit
}

// Mask is the built mask.
type Mask struct {
	tlsHello bool
	from, to uint64 // the writes to cut, counted from 1; 0 is every one
	lengths  []finalmask.Range
	delays   []finalmask.Range
	maxSplit finalmask.Range
}

func ranges(name string, one finalmask.Range, many []finalmask.Range, limit int) ([]finalmask.Range, error) {
	if len(many) == 0 {
		many = []finalmask.Range{one}
	} else {
		if !one.IsZero() {
			return nil, fmt.Errorf("%s and %ss are exclusive", name, name)
		}
		if len(many) > maxRanges {
			return nil, fmt.Errorf("%ss has %d entries, at most %d are allowed", name, len(many), maxRanges)
		}
	}
	out := make([]finalmask.Range, len(many))
	for i, r := range many {
		r = r.Sorted()
		if r.From < 0 || r.To > limit {
			return nil, fmt.Errorf("%s %s is out of 0-%d", name, r, limit)
		}
		out[i] = r
	}
	return out, nil
}

// New checks the config.
func New(o Option) (*Mask, error) {
	m := &Mask{maxSplit: o.MaxSplit.Sorted()}
	switch packets := strings.ToLower(strings.TrimSpace(o.Packets)); packets {
	case "tlshello":
		m.tlsHello = true
	case "":
	default:
		from, to, err := finalmask.ParseRange(packets)
		if err != nil || from < 1 || to < from {
			return nil, fmt.Errorf(`packets %q is not "tlshello" or a range of writes such as 1-3`, o.Packets)
		}
		m.from, m.to = uint64(from), uint64(to)
	}
	if m.maxSplit.From < 0 {
		return nil, fmt.Errorf("max-split %s is negative", o.MaxSplit)
	}
	var err error
	if m.lengths, err = ranges("length", o.Length, o.Lengths, maxLength); err != nil {
		return nil, err
	}
	// Every later piece uses the last range: with 0 in it the cuts could go
	// on without end.
	if m.lengths[len(m.lengths)-1].From == 0 {
		return nil, errors.New("length is required, and the last range of it starts at 1 or more")
	}
	if m.delays, err = ranges("delay", o.Delay, o.Delays, finalmask.MaxDelay); err != nil {
		return nil, err
	}
	return m, nil
}

// NeedsTLSHello implements finalmask.TLSHelloMask.
func (m *Mask) NeedsTLSHello() bool { return m.tlsHello }

func (m *Mask) WrapConnClient(_ context.Context, conn net.Conn, _ *finalmask.Destination, _ *finalmask.Dialer) (net.Conn, error) {
	return &fragmentConn{Conn: conn, mask: m}, nil
}

func (m *Mask) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return &fragmentConn{Conn: conn, mask: m}, nil
}

type fragmentConn struct {
	net.Conn
	mask  *Mask
	count uint64
}

func (c *fragmentConn) CloseWrite() error { return finalmask.CloseWrite(c.Conn) }

func pick(ranges []finalmask.Range, i int) finalmask.Range {
	return ranges[min(i, len(ranges)-1)]
}

func (m *Mask) sleep(piece int) {
	if d := pick(m.delays, piece); d.To > 0 {
		time.Sleep(time.Duration(d.Draw()) * time.Millisecond)
	}
}

// cuts calls piece with every part of p in turn.
func (m *Mask) cuts(p []byte, piece func(i int, part []byte) error) error {
	pieces := m.maxSplit.Draw()
	if pieces <= 0 || pieces > maxPieces {
		pieces = maxPieces
	}
	for i := 0; ; i++ {
		n := pick(m.lengths, i).Draw()
		if n > len(p) || i+1 >= pieces {
			n = len(p)
		}
		if err := piece(i, p[:n]); err != nil {
			return err
		}
		if p = p[n:]; len(p) == 0 {
			return nil
		}
	}
}

func (c *fragmentConn) Write(p []byte) (int, error) {
	c.count++
	m := c.mask
	if m.tlsHello {
		return c.writeTLSHello(p)
	}
	if len(p) == 0 || (m.from != 0 && (c.count < m.from || c.count > m.to)) {
		return c.Conn.Write(p)
	}
	written := 0
	err := m.cuts(p, func(i int, part []byte) error {
		n, err := c.Conn.Write(part)
		written += n
		if err == nil {
			m.sleep(i)
		}
		return err
	})
	return written, err
}

// writeTLSHello cuts the TLS record the stream starts with into smaller
// records: in one write without a delay, else each in a write of its own.
func (c *fragmentConn) writeTLSHello(p []byte) (int, error) {
	const header = 5
	if c.count != 1 || len(p) <= header || p[0] != 22 {
		return c.Conn.Write(p)
	}
	end := header + int(p[3])<<8 + int(p[4])
	if end == header || len(p) < end {
		return c.Conn.Write(p)
	}
	m := c.mask
	merge := len(m.delays) == 1 && m.delays[0].To == 0
	var out []byte
	err := m.cuts(p[header:end], func(i int, part []byte) error {
		if len(part) == 0 {
			return nil // an empty handshake record is an error in TLS 1.3
		}
		out = append(out, p[0], p[1], p[2], byte(len(part)>>8), byte(len(part)))
		out = append(out, part...)
		if merge {
			return nil
		}
		_, err := c.Conn.Write(out)
		out = out[:0]
		if err == nil {
			m.sleep(i)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	if out = append(out, p[end:]...); len(out) > 0 {
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
