package socks

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/metacubex/mihomo/component/auth"
	authStore "github.com/metacubex/mihomo/listener/auth"
	"github.com/metacubex/mihomo/transport/socks5"

	"github.com/stretchr/testify/require"
)

// A client may send its first datagram as soon as it reads the UDP ASSOCIATE
// reply, so the association has to be in place before the reply is written.
func TestSocksUDPAssociationReadyWithReply(t *testing.T) {
	store := authStore.NewAuthStore(auth.NewAuthenticator([]auth.AuthUser{{User: "u", Pass: "p"}}))
	tcp, udp, _ := newSocksPair(t, store)
	for i := 0; i < 100; i++ {
		control := associate(t, tcp.Address(), &socks5.User{Username: "u", Password: "p"})
		ready := hasAssociation(store, udp.packetConn.LocalAddr(), control.LocalAddr())
		require.NoError(t, control.Close())
		require.True(t, ready, "no association yet when the client had the reply (attempt %d)", i)
		waitAssociation(t, store, udp, control, false)
	}
}

// refusingAuthenticator takes the password and then refuses to bind the
// session, as when the user is removed during the handshake.
type refusingAuthenticator struct{ auth.Authenticator }

func (refusingAuthenticator) Bind(string, io.Closer) (func(), bool) { return nil, false }

// A session that cannot be bound gets a failure reply and no association.
func TestSocksUDPAssociateRefusedSession(t *testing.T) {
	store := authStore.NewAuthStore(refusingAuthenticator{auth.NewAuthenticator([]auth.AuthUser{{User: "u", Pass: "p"}})})
	tcp, udp, _ := newSocksPair(t, store)
	conn, err := net.Dial("tcp", tcp.Address())
	require.NoError(t, err)
	defer conn.Close()

	// socks5.ClientHandshake does not check REP: take it from what the server
	// sent, VER METHOD, VER STATUS, then VER REP
	var received bytes.Buffer
	server := struct {
		io.Reader
		io.Writer
	}{io.TeeReader(conn, &received), conn}
	_, err = socks5.ClientHandshake(server, socks5.ParseAddr("0.0.0.0:0"), socks5.CmdUDPAssociate, &socks5.User{Username: "u", Password: "p"})
	require.NoError(t, err)
	require.Equal(t, byte(socks5.ErrGeneralFailure), received.Bytes()[5], "REP")
	requireServerClosed(t, conn)
	require.False(t, hasAssociation(store, udp.packetConn.LocalAddr(), conn.LocalAddr()), "a refused session left an association")
}
