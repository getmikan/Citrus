// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

package custom

import (
	"bytes"
	"context"
	"net"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/finalmask"
)

const (
	// prefixTTL is how many seconds the prefix mode keeps what a peer
	// captured; every datagram renews it.
	prefixTTL = 300
	// standaloneTTL is after how many seconds a standalone client repeats
	// the exchange, as Xray does.
	standaloneTTL = 5

	standaloneTries = 4
	standaloneWait  = 500 * time.Millisecond
)

func (c *UDPConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *finalmask.Destination, _ *finalmask.Dialer) (net.PacketConn, error) {
	return newUDPPrefixConn(c, conn, true)
}

func (c *UDPConfig) WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error) {
	return newUDPPrefixConn(c, conn, false)
}

func (c *UDPStandaloneConfig) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *finalmask.Destination, _ *finalmask.Dialer) (net.PacketConn, error) {
	return newUDPStandaloneClient(c, conn)
}

func (c *UDPStandaloneConfig) WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error) {
	return newUDPStandaloneServer(c, conn)
}

// udpPrefixConn puts own in front of every datagram it sends and takes peer
// off every one it receives.
type udpPrefixConn struct {
	net.PacketConn
	own, peer         []*UDPItem
	ownSize, peerSize int
	state             *stateStore
}

func newUDPPrefixConn(c *UDPConfig, raw net.PacketConn, isClient bool) (net.PacketConn, error) {
	sizes, err := checkUDP(c.Client, c.Server)
	if err != nil {
		return nil, err
	}
	if err = sizes.checkSide(isClient); err != nil {
		return nil, err
	}
	conn := &udpPrefixConn{PacketConn: raw, state: newStateStore(prefixTTL)}
	if isClient {
		conn.own, conn.ownSize, conn.peer, conn.peerSize = c.Client, sizes.client, c.Server, sizes.server
	} else {
		conn.own, conn.ownSize, conn.peer, conn.peerSize = c.Server, sizes.server, c.Client, sizes.client
	}
	return conn, nil
}

func (c *udpPrefixConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b := p
	if len(b) < finalmask.UDPSize {
		b = pool.Get(finalmask.UDPSize)
		defer pool.Put(b)
	}
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, addr, err
		}
		key := udpStateKey(addr)
		initial, _ := c.state.get(key)
		vars, ok := matchUDPItems(c.peer, b[:n], c.peerSize, initial)
		if !ok {
			log.Debugln("[finalmask] header-custom: drop packet from %s with size %d: header mismatch", addr, n)
			continue
		}
		if len(vars) > 0 {
			c.state.set(key, vars)
		}
		return copy(p, b[c.peerSize:n]), addr, nil
	}
}

func (c *udpPrefixConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := udpStateKey(addr)
	ctx := newEvalContextWithAddrs(c.PacketConn.LocalAddr(), addr)
	if vars, ok := c.state.get(key); ok {
		ctx.vars = vars
	}
	header, err := evaluateUDPItemsWithContext(c.own, ctx)
	if err != nil {
		log.Debugln("[finalmask] header-custom: drop packet to %s with size %d: %v", addr, len(p), err)
		return len(p), nil
	}
	if len(header) != c.ownSize || len(header)+len(p) > finalmask.UDPSize {
		log.Debugln("[finalmask] header-custom: drop packet to %s with size %d: a header of %d bytes does not fit", addr, len(p), len(header))
		return len(p), nil
	}
	if len(ctx.vars) > 0 {
		c.state.set(key, ctx.vars)
	}
	buf := pool.Get(finalmask.UDPSize)
	defer pool.Put(buf)
	copy(buf, header)
	copy(buf[len(header):], p)
	if _, err = c.PacketConn.WriteTo(buf[:len(header)+len(p)], addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// matchUDPItems compares the start of data with items, whose size is
// totalSize, and returns the captured variables.
func matchUDPItems(items []*UDPItem, data []byte, totalSize int, initial map[string][]byte) (map[string][]byte, bool) {
	if len(data) < totalSize {
		return nil, false
	}

	ctx := newEvalContext()
	ctx.vars = cloneVars(initial)
	offset := 0
	for _, item := range items {
		length, err := measureItem(item.Rand, item.Packet, item.Save, item.Var, item.Expr, sizeMapFromEvalContext(ctx))
		if err != nil {
			return nil, false
		}
		if len(data)-offset < length {
			return nil, false
		}
		segment := data[offset : offset+length]
		switch {
		case item.Rand > 0:
		case len(item.Packet) > 0:
			if !bytes.Equal(item.Packet, segment) {
				return nil, false
			}
		case item.Var != "":
			saved, ok := ctx.vars[item.Var]
			if !ok || !bytes.Equal(saved, segment) {
				return nil, false
			}
		case item.Expr != nil:
			evaluated, err := evaluateExpr(item.Expr, ctx)
			if err != nil {
				return nil, false
			}
			expected, err := evaluated.asBytes()
			if err != nil || !bytes.Equal(expected, segment) {
				return nil, false
			}
		}
		if item.Save != "" {
			ctx.vars[item.Save] = append([]byte(nil), segment...)
		}
		offset += length
	}

	return ctx.vars, true
}

func udpStateKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.String()
}

// udpStandaloneClient sends the client sequence as a datagram of its own
// before the first payload to a peer and waits for the server's. ReadFrom
// takes the answer, so it has to run beside WriteTo, as QUIC does.
type udpStandaloneClient struct {
	net.PacketConn
	client, server []*UDPItem
	read           int
	state          *stateStore

	mu        sync.Mutex
	wait      map[string]*udpStandaloneWaiter
	closed    chan struct{}
	closeOnce sync.Once
}

type udpStandaloneWaiter struct {
	vars map[string][]byte // of the last request; guarded by mu
	done chan struct{}
}

func newUDPStandaloneClient(c *UDPStandaloneConfig, raw net.PacketConn) (net.PacketConn, error) {
	sizes, err := checkUDP(c.Client, c.Server)
	if err != nil {
		return nil, err
	}
	if err = sizes.checkSide(true); err != nil {
		return nil, err
	}
	return &udpStandaloneClient{
		PacketConn: raw,
		client:     c.Client,
		server:     c.Server,
		read:       sizes.server,
		state:      newStateStore(standaloneTTL),
		wait:       make(map[string]*udpStandaloneWaiter),
		closed:     make(chan struct{}),
	}, nil
}

func (c *udpStandaloneClient) ReadFrom(p []byte) (int, net.Addr, error) {
	b := p
	if len(b) < finalmask.UDPSize {
		b = pool.Get(finalmask.UDPSize)
		defer pool.Put(b)
	}
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, addr, err
		}
		if n == c.read && c.answered(addr, b[:n]) {
			continue
		}
		return copy(p, b[:n]), addr, nil
	}
}

// answered reports whether data is the answer a WriteTo waits for.
func (c *udpStandaloneClient) answered(addr net.Addr, data []byte) bool {
	key := udpStateKey(addr)
	c.mu.Lock()
	defer c.mu.Unlock()
	waiter, ok := c.wait[key]
	if !ok {
		return false
	}
	vars, matched := matchUDPItems(c.server, data, c.read, waiter.vars)
	if !matched {
		return false
	}
	c.state.set(key, vars)
	delete(c.wait, key)
	close(waiter.done)
	return true
}

// exchange runs the exchange with addr; false when no answer came. A datagram
// may be lost either way, so it asks more than once.
func (c *udpStandaloneClient) exchange(key string, addr net.Addr) (bool, error) {
	timer := time.NewTimer(standaloneWait)
	defer timer.Stop()
	c.mu.Lock()
	waiter, running := c.wait[key]
	if !running {
		waiter = &udpStandaloneWaiter{done: make(chan struct{})}
		c.wait[key] = waiter
	}
	c.mu.Unlock()
	if !running {
		defer func() {
			c.mu.Lock()
			if c.wait[key] == waiter {
				delete(c.wait, key)
			}
			c.mu.Unlock()
		}()
	}
	for i := 0; i < standaloneTries; i++ {
		if !running {
			ctx := newEvalContextWithAddrs(c.PacketConn.LocalAddr(), addr)
			request, err := evaluateUDPItemsWithContext(c.client, ctx)
			if err != nil {
				return false, err
			}
			c.mu.Lock()
			waiter.vars = ctx.vars
			c.mu.Unlock()
			if _, err := c.PacketConn.WriteTo(request, addr); err != nil {
				return false, err
			}
		}
		select {
		case <-waiter.done:
			return true, nil
		case <-c.closed:
			return false, net.ErrClosed
		case <-timer.C:
			timer.Reset(standaloneWait)
		}
	}
	return false, nil
}

func (c *udpStandaloneClient) WriteTo(p []byte, addr net.Addr) (int, error) {
	key := udpStateKey(addr)
	if _, ok := c.state.get(key); !ok {
		answered, err := c.exchange(key, addr)
		if err != nil {
			return 0, err
		}
		if !answered {
			// As if the network lost it: QUIC sends it again or gives up.
			log.Debugln("[finalmask] header-custom: no answer from %s, drop packet with size %d", addr, len(p))
			return len(p), nil
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *udpStandaloneClient) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.PacketConn.Close()
}

// udpStandaloneServer answers a client sequence with the server one and
// passes every other datagram through.
type udpStandaloneServer struct {
	net.PacketConn
	client, server []*UDPItem
	read           int
}

func newUDPStandaloneServer(c *UDPStandaloneConfig, raw net.PacketConn) (net.PacketConn, error) {
	sizes, err := checkUDP(c.Client, c.Server)
	if err != nil {
		return nil, err
	}
	if err = sizes.checkSide(false); err != nil {
		return nil, err
	}
	return &udpStandaloneServer{PacketConn: raw, client: c.Client, server: c.Server, read: sizes.client}, nil
}

func (c *udpStandaloneServer) ReadFrom(p []byte) (int, net.Addr, error) {
	b := p
	if len(b) < finalmask.UDPSize {
		b = pool.Get(finalmask.UDPSize)
		defer pool.Put(b)
	}
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, addr, err
		}
		if n == c.read {
			if vars, ok := matchUDPItems(c.client, b[:n], c.read, nil); ok {
				// An error here is about this peer; returning it would end
				// the listener for all of them.
				if err = c.answer(vars, addr); err != nil {
					log.Debugln("[finalmask] header-custom: cannot answer %s: %v", addr, err)
				}
				continue
			}
		}
		return copy(p, b[:n]), addr, nil
	}
}

func (c *udpStandaloneServer) answer(vars map[string][]byte, addr net.Addr) error {
	ctx := newEvalContextWithAddrs(c.PacketConn.LocalAddr(), addr)
	ctx.vars = vars
	response, err := evaluateUDPItemsWithContext(c.server, ctx)
	if err != nil {
		return err
	}
	_, err = c.PacketConn.WriteTo(response, addr)
	return err
}
