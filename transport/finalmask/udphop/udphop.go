// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

// Package udphop is the "udphop" finalmask of Xray-core: the client changes
// its local UDP socket, the remote address or both at random intervals, so
// one QUIC connection does not stay on one 5-tuple.
package udphop

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/contextutils"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/finalmask"

	mrand "github.com/metacubex/randv2"
)

// Config is the built mask.
type Config struct {
	Local       bool // open a new local socket on every hop
	Remote      bool // pick a new remote IP and port on every hop
	RemoteOnce  bool // pick a remote IP and port once per connection
	IntervalMin int64
	IntervalMax int64 // seconds
	RemoteIPs   []netip.Prefix
	RemotePorts []uint16
}

// Option is the mask's settings as written in the config. Mode is a
// comma-separated set of intervalLocal, intervalRemote and perConnRemote.
type Option struct {
	Mode        string          `proxy:"mode,omitempty"`
	Interval    finalmask.Range `proxy:"interval,omitempty"` // seconds, 30 by default, at least 5
	RemoteIPs   []string        `proxy:"remote-ips,omitempty"`
	RemotePorts Ports           `proxy:"remote-ports,omitempty"`
}

// Ports is a list of ports and ranges, "443,20000-30000", as Xray writes it.
type Ports []uint16

func (p *Ports) UnmarshalText(text []byte) error {
	seen := make(map[int]bool)
	for _, part := range strings.Split(string(text), ",") {
		if part = strings.TrimSpace(part); part == "" {
			return fmt.Errorf("invalid port list %q", text)
		}
		from, to, err := finalmask.ParseRange(part)
		if err != nil || from < 1 || to > 65535 || from > to {
			return fmt.Errorf("invalid port range %q", part)
		}
		for port := from; port <= to; port++ {
			if !seen[port] {
				seen[port] = true
				*p = append(*p, uint16(port))
			}
		}
	}
	return nil
}

const (
	maxIPs      = 1024
	maxInterval = 24 * 60 * 60 // seconds
)

func New(o Option) (*Config, error) {
	c := &Config{}
	for _, mode := range strings.Split(o.Mode, ",") {
		switch strings.ToLower(strings.TrimSpace(mode)) {
		case "":
		case "intervallocal":
			c.Local = true
		case "intervalremote":
			c.Remote = true
		case "perconnremote":
			c.RemoteOnce = true
		default:
			return nil, fmt.Errorf("mode: unknown %q, want intervalLocal, intervalRemote or perConnRemote", strings.TrimSpace(mode))
		}
	}
	if !c.Local && !c.Remote && !c.RemoteOnce {
		return nil, errors.New("mode is missing")
	}
	if len(o.RemoteIPs) > maxIPs {
		return nil, fmt.Errorf("remote-ips: %d entries, at most %d are allowed", len(o.RemoteIPs), maxIPs)
	}
	for _, ip := range o.RemoteIPs {
		if prefix, err := netip.ParsePrefix(ip); err == nil {
			c.RemoteIPs = append(c.RemoteIPs, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(ip); err == nil {
			c.RemoteIPs = append(c.RemoteIPs, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		return nil, fmt.Errorf("remote-ips: invalid ip %q", ip)
	}
	c.RemotePorts = o.RemotePorts
	if (c.Remote || c.RemoteOnce) && len(c.RemoteIPs) == 0 && len(c.RemotePorts) == 0 {
		return nil, errors.New("mode: intervalRemote and perConnRemote need remote-ips or remote-ports")
	}
	if !c.Remote && !c.RemoteOnce && (len(c.RemoteIPs) > 0 || len(c.RemotePorts) > 0) {
		return nil, errors.New("remote-ips and remote-ports need mode intervalRemote or perConnRemote")
	}
	interval := o.Interval.Sorted()
	if interval.IsZero() {
		interval = finalmask.Range{From: 30, To: 30}
	} else if !c.Local && !c.Remote {
		return nil, errors.New("interval needs mode intervalLocal or intervalRemote")
	}
	if interval.From < 5 || interval.To > maxInterval {
		return nil, fmt.Errorf("interval: %s is not between 5 and %d seconds", o.Interval, maxInterval)
	}
	c.IntervalMin, c.IntervalMax = int64(interval.From), int64(interval.To)
	return c, nil
}

func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, dest *finalmask.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewConn(ctx, c, dest, dialer)
}

// CheckServer: the hops are the client's.
func (c *Config) CheckServer() error {
	return errors.New("udphop works on the client only; let the listener take the ports, for example 20000-30000")
}

func (c *Config) WrapPacketConnServer(net.PacketConn) (net.PacketConn, error) {
	return nil, c.CheckServer()
}

var pool = sync.Pool{
	New: func() any {
		return make([]byte, finalmask.UDPSize)
	},
}

type packet struct {
	p    []byte
	addr net.Addr
	err  error
}

type hopConn struct {
	ctx    context.Context // done once Close was called
	cancel context.CancelFunc
	dialer *finalmask.Dialer
	config *Config

	deadline      time.Time
	readDeadline  time.Time
	writeDeadline time.Time

	pre       net.PacketConn
	cur       net.PacketConn
	addr      *net.UDPAddr // replaced by a hop, never changed
	readCh    chan packet
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.RWMutex
}

// NewConn opens the first socket to dest, which it changes to a random
// remote when the config asks for one, and starts hopping.
func NewConn(ctx context.Context, c *Config, dest *finalmask.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	if c.IntervalMin < 5 || c.IntervalMax < 5 {
		return nil, errors.New("invalid interval")
	}
	if c.Remote || c.RemoteOnce {
		if len(c.RemoteIPs) > 0 {
			dest.Host = randPrefix(c.RemoteIPs[mrand.IntN(len(c.RemoteIPs))]).String()
		}
		if len(c.RemotePorts) > 0 {
			dest.Port = c.RemotePorts[mrand.IntN(len(c.RemotePorts))]
		}
	}
	conn, raddr, err := dialer.ListenUDP(ctx, dest.Addr())
	if err != nil {
		return nil, err
	}
	addr, ok := raddr.(*net.UDPAddr)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("udphop: remote address is %T, not UDP", raddr)
	}
	hop := &hopConn{
		dialer: dialer,
		config: c,
		cur:    conn,
		addr:   &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone},
		readCh: make(chan packet),
	}
	hop.ctx, hop.cancel = context.WithCancel(contextutils.WithoutCancel(ctx))
	if c.Local || c.Remote {
		go hop.run()
	}
	hop.wg.Add(1)
	go hop.recv(hop.cur)
	return hop, nil
}

func (c *hopConn) interval() time.Duration {
	return time.Second * time.Duration(finalmask.RandBetween(c.config.IntervalMin, c.config.IntervalMax+1))
}

func (c *hopConn) run() {
	ticker := time.NewTicker(c.interval())
	defer ticker.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			ticker.Reset(c.interval())
			c.hop()
		}
	}
}

func (c *hopConn) hop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return
	}
	addr := *c.addr
	if c.config.Remote {
		if len(c.config.RemoteIPs) > 0 {
			addr.IP = randPrefix(c.config.RemoteIPs[mrand.IntN(len(c.config.RemoteIPs))]).AsSlice()
		}
		if len(c.config.RemotePorts) > 0 {
			addr.Port = int(c.config.RemotePorts[mrand.IntN(len(c.config.RemotePorts))])
		}
	}
	if c.config.Local {
		conn, _, err := c.dialer.ListenUDP(c.ctx, addr.String())
		if err != nil {
			log.Warnln("[finalmask] udphop: hop failed: %v", err)
			return
		}
		if c.ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		_ = conn.SetDeadline(c.deadline)
		_ = conn.SetReadDeadline(c.readDeadline)
		_ = conn.SetWriteDeadline(c.writeDeadline)
		if c.pre != nil {
			_ = c.pre.Close()
		}
		c.pre = c.cur
		c.cur = conn
		c.wg.Add(1)
		go c.recv(c.cur)
	}
	c.addr = &addr
}

func (c *hopConn) recv(conn net.PacketConn) {
	defer c.wg.Done()

	for {
		p := pool.Get().([]byte)
		n, addr, err := conn.ReadFrom(p)
		if err != nil {
			pool.Put(p[:cap(p)])
			if c.ctx.Err() != nil {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				select {
				case c.readCh <- packet{err: err}:
				case <-c.ctx.Done():
					return
				}
				continue
			}
			// hop() closed the previous socket.
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warnln("[finalmask] udphop: recv failed: %v", err)
			return
		}
		select {
		case c.readCh <- packet{p: p[:n], addr: addr}:
		case <-c.ctx.Done():
			pool.Put(p[:cap(p)])
			return
		}
	}
}

func (c *hopConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	packet, ok := <-c.readCh
	if ok {
		if packet.p != nil {
			n = copy(p, packet.p)
			pool.Put(packet.p[:cap(packet.p)])
		}
		return n, packet.addr, packet.err
	}
	return 0, nil, io.ErrClosedPipe
}

// WriteTo sends to the current remote whatever addr says: the hop decides
// where the peer is.
func (c *hopConn) WriteTo(p []byte, _ net.Addr) (n int, err error) {
	if c.ctx.Err() != nil {
		return 0, io.ErrClosedPipe
	}
	c.mu.RLock()
	conn, remote := c.cur, c.addr
	c.mu.RUnlock()
	_, err = conn.WriteTo(p, remote)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *hopConn) Close() error {
	c.closeOnce.Do(func() {
		// First, because a hop may be dialing while it holds mu.
		c.cancel()
		c.mu.Lock()
		pre, cur := c.pre, c.cur
		c.mu.Unlock()
		if pre != nil {
			_ = pre.Close()
		}
		_ = cur.Close()
		c.wg.Wait()
		close(c.readCh)
	})
	return nil
}

func (c *hopConn) LocalAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur.LocalAddr()
}

// RemoteAddr is the current remote, for the layers that want to know it.
func (c *hopConn) RemoteAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.addr
}

func (c *hopConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	if c.pre != nil {
		_ = c.pre.SetDeadline(t)
	}
	return c.cur.SetDeadline(t)
}

func (c *hopConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	if c.pre != nil {
		_ = c.pre.SetReadDeadline(t)
	}
	return c.cur.SetReadDeadline(t)
}

func (c *hopConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	if c.pre != nil {
		_ = c.pre.SetWriteDeadline(t)
	}
	return c.cur.SetWriteDeadline(t)
}

// randPrefix draws a random address inside p.
func randPrefix(p netip.Prefix) netip.Addr {
	if p.IsSingleIP() {
		return p.Addr()
	}
	b := p.Addr().AsSlice()
	bits := p.Bits()
	var random [16]byte
	if _, err := rand.Read(random[:len(b)]); err != nil {
		panic(err)
	}
	i := bits / 8
	j := bits % 8
	if i+1 < len(b) {
		copy(b[i+1:], random[i+1:len(b)])
	}
	if i < len(b) {
		mask := byte(0xff << (8 - j))
		b[i] = (b[i] & mask) | (random[i] &^ mask)
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr
}
