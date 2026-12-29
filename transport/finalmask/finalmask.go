// Package finalmask is the finalmask layer of Xray-core
// (streamSettings.finalmask): a chain of masks between the socket and TLS
// that reshape the bytes on the wire. TCP masks wrap a stream, UDP masks wrap
// a packet connection.
//
// A chain is written as in Xray: the first mask of the list is the outermost
// (nearest to TLS and the proxy protocol), the last one is the innermost
// (nearest to the socket), so the last entry is what the network sees.
//
// Ported from Prizrak-Core v1.19.34-r4 by way of the SlothClash core patch
// 0044 (github.com/Nemu-x/SlothClash, commit 640eb4d7), and checked against
// Xray-core v26.12.22 (transport/internet/finalmask, MPL-2.0).
package finalmask

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
)

// UDPSize is the largest datagram a UDP mask carries.
const UDPSize = 4096

// Dialer opens the sockets of the masks. Addresses are host:port.
type Dialer struct {
	// ListenUDP opens a socket to send to addr, a literal IP, that takes any
	// other address in WriteTo as well.
	ListenUDP func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error)
	// DialUDP and DialTCP open connected sockets; the host may be a domain.
	DialUDP func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error)
	DialTCP func(ctx context.Context, addr string) (net.Conn, error)
}

// Destination is where the chain dials to. A UDP mask that picks its own
// remote (udphop) changes it before the base socket is opened.
type Destination struct {
	Host string
	Port uint16
}

func (d Destination) Addr() string {
	return net.JoinHostPort(d.Host, strconv.Itoa(int(d.Port)))
}

// TCPMask reshapes a TCP stream.
type TCPMask interface {
	WrapConnClient(ctx context.Context, conn net.Conn, dest *Destination, dialer *Dialer) (net.Conn, error)
	WrapConnServer(conn net.Conn) (net.Conn, error)
}

// UDPMask reshapes a packet connection. The connection it returns owns the
// one it was given.
type UDPMask interface {
	WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *Destination, dialer *Dialer) (net.PacketConn, error)
	WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error)
}

// DialHandler marks a UDP mask whose client opens the network itself (udphop,
// xdns): it gets a nil conn and must be the innermost of the chain.
type DialHandler interface {
	HandleDial()
}

// TLSHelloMask marks a TCP mask that may work on the TLS ClientHello alone.
type TLSHelloMask interface {
	NeedsTLSHello() bool
}

// GrowingMask marks a UDP mask whose datagrams outgrow UDPSize, so nothing can
// be under it.
type GrowingMask interface {
	GrowsUDP()
}

// FinalMask is a chain of TCP masks and a chain of UDP masks.
type FinalMask struct {
	// Innermost first, so wrapping walks them in order; the config lists
	// them outermost first.
	tcp []TCPMask
	udp []UDPMask
}

func reversed[M any](masks []M) []M {
	out := make([]M, len(masks))
	for i, m := range masks {
		out[len(masks)-1-i] = m
	}
	return out
}

// New takes the chains as the config lists them, outermost first.
func New(tcp []TCPMask, udp []UDPMask) (*FinalMask, error) {
	for i, mask := range tcp {
		if m, ok := mask.(TLSHelloMask); ok && m.NeedsTLSHello() && i > 0 {
			return nil, fmt.Errorf(`finalmask.tcp[%d]: a fragment with packets "tlshello" must be the first entry, the masks before it hide the ClientHello`, i)
		}
	}
	for i, mask := range udp {
		if _, ok := mask.(DialHandler); ok && i < len(udp)-1 {
			return nil, fmt.Errorf("finalmask.udp[%d]: this mask opens the network itself, so it must be the last entry", i)
		}
		if _, ok := mask.(GrowingMask); ok && i < len(udp)-1 {
			return nil, fmt.Errorf("finalmask.udp[%d]: this mask makes a QUIC packet longer than the masks after it carry (%d bytes), so it must be the last entry", i, UDPSize)
		}
	}
	return &FinalMask{tcp: reversed(tcp), udp: reversed(udp)}, nil
}

func (fm *FinalMask) HasTCP() bool { return fm != nil && len(fm.tcp) > 0 }

func (fm *FinalMask) HasUDP() bool { return fm != nil && len(fm.udp) > 0 }

// NeedsTLSHello reports whether a TCP mask does nothing without TLS.
func (fm *FinalMask) NeedsTLSHello() bool {
	if fm != nil {
		for _, mask := range fm.tcp {
			if m, ok := mask.(TLSHelloMask); ok && m.NeedsTLSHello() {
				return true
			}
		}
	}
	return false
}

// WrapConnClient applies the TCP chain to a dialed connection. The chain
// takes over conn: on an error it is closed.
func (fm *FinalMask) WrapConnClient(ctx context.Context, conn net.Conn, dest *Destination, dialer *Dialer) (net.Conn, error) {
	if !fm.HasTCP() {
		return conn, nil
	}
	for _, mask := range fm.tcp {
		wrapped, err := mask.WrapConnClient(ctx, conn, dest, dialer)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

// WrapConnServer applies the TCP chain to an accepted connection.
func (fm *FinalMask) WrapConnServer(conn net.Conn) (net.Conn, error) {
	if !fm.HasTCP() {
		return conn, nil
	}
	for _, mask := range fm.tcp {
		wrapped, err := mask.WrapConnServer(conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

// DialUDP opens a packet connection to dest, an IP, through the UDP chain.
// Datagrams for the peer are written to dest; a mask that opened the network
// itself sends them where it wants.
func (fm *FinalMask) DialUDP(ctx context.Context, dest Destination, dialer *Dialer) (net.PacketConn, error) {
	var conn net.PacketConn
	open := !fm.HasUDP()
	if !open {
		_, handles := fm.udp[0].(DialHandler)
		open = !handles
	}
	if open {
		var err error
		if conn, _, err = dialer.ListenUDP(ctx, dest.Addr()); err != nil {
			return nil, err
		}
	}
	if !fm.HasUDP() {
		return conn, nil
	}
	for _, mask := range fm.udp {
		wrapped, err := mask.WrapPacketConnClient(ctx, conn, &dest, dialer)
		if err != nil {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

// WrapPacketConnServer applies the UDP chain to a listening socket, which it
// takes over: on an error it is closed.
func (fm *FinalMask) WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error) {
	if !fm.HasUDP() {
		return conn, nil
	}
	for _, mask := range fm.udp {
		wrapped, err := mask.WrapPacketConnServer(conn)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = wrapped
	}
	return conn, nil
}

// CheckClient refuses, when the config is read, what a client cannot do with
// the chain.
func (fm *FinalMask) CheckClient() error {
	return fm.checkUDP(func(mask UDPMask) error {
		if m, ok := mask.(interface{ CheckClient() error }); ok {
			return m.CheckClient()
		}
		return nil
	})
}

// CheckServer does the same for a listener, before it listens.
func (fm *FinalMask) CheckServer() error {
	return fm.checkUDP(func(mask UDPMask) error {
		if m, ok := mask.(interface{ CheckServer() error }); ok {
			return m.CheckServer()
		}
		return nil
	})
}

func (fm *FinalMask) checkUDP(check func(UDPMask) error) error {
	if fm != nil {
		for i, mask := range fm.udp {
			if err := check(mask); err != nil {
				return fmt.Errorf("finalmask.udp[%d]: %w", len(fm.udp)-1-i, err)
			}
		}
	}
	return nil
}

// ErrDownloadSettings is why finalmask and a separate download server do not
// go together: in Xray each has its own masks.
var ErrDownloadSettings = errors.New("finalmask cannot be combined with xhttp-opts.download-settings")

// Listener applies the TCP chain to every accepted connection, as Xray's
// inbound does. The masks read nothing here: a peer that sends nothing holds
// its own connection, not the accept loop.
type Listener struct {
	net.Listener
	fm *FinalMask
}

func NewListener(l net.Listener, fm *FinalMask) net.Listener {
	if !fm.HasTCP() {
		return l
	}
	return &Listener{Listener: l, fm: fm}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if wrapped, err := l.fm.WrapConnServer(conn); err == nil {
			return wrapped, nil
		}
	}
}
