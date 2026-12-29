package constant

import (
	"context"
	"net"
)

type Tunnel interface {
	// HandleTCPConn will handle a tcp connection blocking
	HandleTCPConn(conn net.Conn, metadata *Metadata)
	// HandleUDPPacket will handle a udp packet nonblocking
	HandleUDPPacket(packet UDPPacket, metadata *Metadata)
	// NatTable return nat table
	NatTable() NatTable
}

// DialTunnel is a Tunnel that tells how the dial of a TCP connection went,
// for a caller that has another destination to try.
type DialTunnel interface {
	Tunnel
	// HandleTCPConnDial is HandleTCPConn that calls report with the error of
	// every failed attempt to dial, and with nil once the outbound returned a
	// connection. When it returns without that, the connection was given up.
	// Cancelling ctx gives the dial up; as an outbound may tie its connection
	// to the context, ctx must stay alive until HandleTCPConnDial returns.
	HandleTCPConnDial(ctx context.Context, conn net.Conn, metadata *Metadata, report func(err error))
}
