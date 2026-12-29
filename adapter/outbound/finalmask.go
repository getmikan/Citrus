package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/finalmask"
	"github.com/metacubex/mihomo/transport/finalmask/option"
)

// FinalMaskOption is the finalmask block of a vless or trojan proxy, see
// option.Option.
type FinalMaskOption = option.Option

// finalMaskUse is what a proxy with a finalmask block runs, to refuse the
// masks that would do nothing on it.
type finalMaskUse struct {
	proxyType string
	network   string
	alpn      []string
	tls       bool
	fragment  bool // fragment-opts is set
	download  bool // xhttp-opts.download-settings is set
}

func (u finalMaskUse) check(fm *finalmask.FinalMask) error {
	if fm == nil {
		return nil
	}
	if u.network == "xdrive" {
		return errors.New("finalmask does not apply to network: xdrive, its connections go to the storage service")
	}
	if u.download {
		return finalmask.ErrDownloadSettings
	}
	h3 := u.network == "xhttp" && len(u.alpn) == 1 && u.alpn[0] == "h3"
	if fm.HasUDP() && !h3 {
		return fmt.Errorf("finalmask.udp needs xhttp over HTTP/3 (type: vless, network: xhttp, alpn: [h3]), this %s proxy runs over TCP", u.proxyType)
	}
	if fm.HasTCP() {
		if h3 {
			return errors.New("finalmask.tcp does nothing with alpn: [h3], which runs over UDP; use finalmask.udp")
		}
		if u.fragment {
			return errors.New("fragment-opts cannot be combined with finalmask.tcp, add a fragment mask to it instead")
		}
		if fm.NeedsTLSHello() && !u.tls {
			return errors.New(`finalmask.tcp: a fragment with packets "tlshello" needs tls: true`)
		}
	}
	return nil
}

// finalMaskDialerOf puts the finalmask chains of a proxy on its dialer d.
func finalMaskDialerOf(o FinalMaskOption, use finalMaskUse, d C.Dialer) (C.Dialer, error) {
	fm, err := o.Parse()
	if err != nil {
		return nil, err
	}
	if err = use.check(fm); err != nil {
		return nil, err
	}
	if fm == nil {
		return d, nil
	}
	if err = fm.CheckClient(); err != nil {
		return nil, err
	}
	return &finalMaskDialer{Dialer: d, masks: fm}, nil
}

// finalMaskDialer is the dialer of a proxy with a finalmask block: its TCP
// connections and packet sockets go through the chains. The sockets the masks
// open come from the proxy's own dialer, so interface-name, routing-mark and
// dialer-proxy apply to them.
type finalMaskDialer struct {
	C.Dialer
	masks *finalmask.FinalMask
}

func (d *finalMaskDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil || !strings.HasPrefix(network, "tcp") {
		return c, err
	}
	return d.masks.WrapConnClient(ctx, c, nil, d.sockets())
}

func (d *finalMaskDialer) ListenPacket(ctx context.Context, network, address string, rAddrPort netip.AddrPort) (net.PacketConn, error) {
	if !d.masks.HasUDP() {
		return d.Dialer.ListenPacket(ctx, network, address, rAddrPort)
	}
	dest := finalmask.Destination{Host: rAddrPort.Addr().String(), Port: rAddrPort.Port()}
	return d.masks.DialUDP(ctx, dest, d.sockets())
}

func (d *finalMaskDialer) sockets() *finalmask.Dialer {
	return &finalmask.Dialer{
		ListenUDP: func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error) {
			to, err := netip.ParseAddrPort(addr)
			if err != nil {
				return nil, nil, err
			}
			pc, err := d.Dialer.ListenPacket(ctx, "udp", "", to)
			if err != nil {
				return nil, nil, err
			}
			return pc, net.UDPAddrFromAddrPort(to), nil
		},
		DialUDP: func(ctx context.Context, addr string) (net.PacketConn, net.Addr, error) {
			c, err := d.Dialer.DialContext(ctx, "udp", addr)
			if err != nil {
				return nil, nil, err
			}
			return connectedPacketConn{c}, c.RemoteAddr(), nil
		},
		DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
			return d.Dialer.DialContext(ctx, "tcp", addr)
		},
	}
}

// connectedPacketConn is a connected UDP socket as a net.PacketConn: it
// writes to its peer whatever the address.
type connectedPacketConn struct{ net.Conn }

func (c connectedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.Conn.RemoteAddr(), err
}

func (c connectedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Conn.Write(p) }

var _ net.PacketConn = connectedPacketConn{}
