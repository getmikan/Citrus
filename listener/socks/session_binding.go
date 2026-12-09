package socks

import (
	"errors"
	"net"

	"github.com/metacubex/mihomo/component/auth"
	authStore "github.com/metacubex/mihomo/listener/auth"
	"github.com/metacubex/mihomo/transport/socks5"
)

// errSessionRefused is returned when the user of a SOCKS5 session is gone
// before the session could be bound to it.
var errSessionRefused = errors.New("the user of the session is gone")

// sessionBinding binds a SOCKS5 control connection to its user and, for UDP
// ASSOCIATE, records the association before the handshake writes its success
// reply. A struct with methods, not closures, keeps HandleSocks5 free of
// allocations.
type sessionBinding struct {
	conn               net.Conn
	store              auth.AuthStore
	authenticator      auth.Authenticator
	releaseSession     func()
	releaseAssociation func()
}

// beforeReply is the beforeReply of socks5.ServerHandshake.
func (b *sessionBinding) beforeReply(target socks5.Addr, command socks5.Command, user string) error {
	// the session dies with the user when its users can change at runtime
	release, ok := authStore.BindSession(b.store, b.authenticator, user, b.conn)
	if !ok {
		return errSessionRefused
	}
	b.releaseSession = release
	if command == socks5.CmdUDPAssociate {
		// The association lives as long as this control connection (RFC 1928 §7);
		// the UDP listener only relays for clients that hold one when auth is on.
		b.releaseAssociation = addAssociation(b.store, b.conn.LocalAddr(), b.conn.RemoteAddr(), user, target.UDPAddr())
	}
	return nil
}

// release undoes what beforeReply bound, the association first.
func (b *sessionBinding) release() {
	if b.releaseAssociation != nil {
		b.releaseAssociation()
	}
	if b.releaseSession != nil {
		b.releaseSession()
	}
}
