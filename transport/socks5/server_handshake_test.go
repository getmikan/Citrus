package socks5

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// writeLog records what is written to a connection.
type writeLog struct {
	net.Conn
	written []byte
}

func (c *writeLog) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return c.Conn.Write(b)
}

// handshakePair returns a loopback TCP connection whose client has sent a
// greeting without authentication and a CONNECT to 1.2.3.4:80, and its server
// side, which records what the server writes. A net.Pipe has no address for
// the reply.
func handshakePair(t *testing.T) (client net.Conn, server *writeLog) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	client, err = net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	accepted, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
		_ = accepted.Close()
	})
	_, err = client.Write([]byte{5, 1, 0, 5, CmdConnect, 0, AtypIPv4, 1, 2, 3, 4, 0, 80})
	require.NoError(t, err)
	return client, &writeLog{Conn: accepted}
}

// readReply checks the method selection and returns REP of the reply.
func readReply(t *testing.T, client net.Conn) byte {
	t.Helper()
	head := make([]byte, 5) // VER METHOD, VER REP RSV
	_, err := io.ReadFull(client, head)
	require.NoError(t, err)
	require.Equal(t, []byte{5, 0}, head[:2], "method")
	_, err = ReadAddr(client, make([]byte, MaxAddrLen))
	require.NoError(t, err)
	return head[3]
}

func TestServerHandshakeRepliesAfterBeforeReply(t *testing.T) {
	client, server := handshakePair(t)
	_, _, _, err := ServerHandshake(server, nil, func(Addr, Command, string) error {
		require.Equal(t, []byte{5, 0}, server.written, "written before beforeReply")
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, byte(0), readReply(t, client), "REP")
}

func TestServerHandshakeBeforeReplyFailure(t *testing.T) {
	client, server := handshakePair(t)
	refused := errors.New("refused")
	_, _, _, err := ServerHandshake(server, nil, func(Addr, Command, string) error { return refused })
	require.ErrorIs(t, err, refused)
	require.Equal(t, byte(ErrGeneralFailure), readReply(t, client), "REP")
}
