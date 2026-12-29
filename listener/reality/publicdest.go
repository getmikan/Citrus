package reality

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/component/egress"
	"github.com/metacubex/mihomo/component/publicaddr"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/log"
)

var errNoPublicDest = errors.New("no public address")

// checkPublicDest refuses, when the config is loaded, a dest that public-dest
// can never let through: the server dials dest for every connection, its own
// clients included, so such a listener would accept nobody. A name is judged
// when it is dialed, see publicDest, and so is an address of this host: those
// come and go while the config stays.
func checkPublicDest(dest string) error {
	host, _, err := net.SplitHostPort(dest)
	if err != nil {
		return fmt.Errorf("dest %q is not host:port: %w", dest, err)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !publicaddr.IsPublicIP(addr) {
			return fmt.Errorf("dest %s is not a public address", addr)
		}
		return nil
	}
	if isLocalhost(host) {
		return fmt.Errorf("dest %s is this host", host)
	}
	return nil
}

// isLocalhost reports the names that always mean loopback (RFC 6761).
func isLocalhost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// maxPublicDestAddrs bounds the addresses tried for one connection: a stranger
// starts these dials.
const maxPublicDestAddrs = 4

// publicDestWarnInterval keeps a dest that is refused for every connection
// from filling the log.
const publicDestWarnInterval = time.Minute

// publicDest dials dest under public-dest.
type publicDest struct {
	Config
	tunnel C.Tunnel
	// lastGood is the address that answered last. It goes first while the name
	// still resolves to it, so that a dead address does not slow down every
	// handshake.
	lastGood atomic.Pointer[netip.Addr]
	lastWarn atomic.Int64 // unix nanoseconds
}

// dial looks dest up and connects to an address of it that passed the check.
//
// What is dialed is always a checked address, whatever the route: DIRECT gets
// the address, and so does a remote proxy. Handing a proxy the name would let
// it look the name up again, with an answer that nobody checked. The rules
// still match the name (see inner.DialPinned). The check is made here, on the
// answer this host gets: an address that is only special where the proxy
// server stands, such as that server's own public address, is not known here.
func (d *publicDest) dial(ctx context.Context, dest string) (net.Conn, error) {
	host, port, err := splitDest(dest)
	if err != nil {
		return nil, err
	}
	addrs, err := d.resolve(ctx, host)
	if err != nil {
		if errors.Is(err, errNoPublicDest) && d.shouldWarn() {
			log.Warnln("[REALITY] public-dest: dest %s is not dialed, connections are refused: %v", dest, err)
		} else {
			log.Debugln("[REALITY] public-dest: dest %s is not dialed: %v", dest, err)
		}
		return nil, fmt.Errorf("public-dest %s: %w", dest, err)
	}
	if last := d.lastGood.Load(); last != nil {
		if i := slices.Index(addrs, *last); i > 0 {
			addrs = slices.Insert(slices.Delete(addrs, i, i+1), 0, *last)
		}
	}
	if len(addrs) > maxPublicDestAddrs {
		addrs = addrs[:maxPublicDestAddrs]
	}
	conn, addr, err := inner.DialPinned(ctx, d.tunnel, host, addrs, port, d.Proxy)
	if err != nil {
		return nil, fmt.Errorf("public-dest %s: %w", dest, err)
	}
	if len(addrs) > 1 {
		d.lastGood.Store(&addr)
	}
	return conn, nil
}

func (d *publicDest) shouldWarn() bool {
	now, last := time.Now().UnixNano(), d.lastWarn.Load()
	return (last == 0 || now-last >= int64(publicDestWarnInterval)) && d.lastWarn.CompareAndSwap(last, now)
}

// resolve returns the addresses of host that may be dialed, IPv4 and IPv6 in
// turn, IPv4 first. Loopback, private, link-local, CGNAT, multicast,
// unspecified and other non-public addresses are dropped, and so are the
// addresses this host has now (egress.BlockReason): a dest that is this host
// can be the listener itself, dialing itself for every connection.
func (c Config) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	answer, err := c.lookupDest(ctx, host)
	if err != nil {
		return nil, err
	}
	blockReason := c.blockReason
	if blockReason == nil {
		blockReason = egress.BlockReason
	}
	var ipv4s, ipv6s []netip.Addr
	var refused []string
	for _, addr := range answer {
		addr = addr.Unmap().WithZone("")
		if reason := blockReason(addr); reason != "" {
			refused = append(refused, fmt.Sprintf("%s: %s", addr, reason))
			continue
		}
		family := &ipv6s
		if addr.Is4() {
			family = &ipv4s
		}
		if !slices.Contains(*family, addr) {
			*family = append(*family, addr)
		}
	}
	if len(ipv4s)+len(ipv6s) == 0 {
		return nil, fmt.Errorf("%w (%s)", errNoPublicDest, strings.Join(refused, "; "))
	}
	addrs := make([]netip.Addr, 0, len(ipv4s)+len(ipv6s))
	for i := 0; i < max(len(ipv4s), len(ipv6s)); i++ {
		if i < len(ipv4s) {
			addrs = append(addrs, ipv4s[i])
		}
		if i < len(ipv6s) {
			addrs = append(addrs, ipv6s[i])
		}
	}
	return addrs, nil
}

func splitDest(dest string) (host string, port uint16, err error) {
	host, portText, err := net.SplitHostPort(dest)
	if err != nil {
		return "", 0, err
	}
	number, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("port of dest %q: %w", dest, err)
	}
	return host, uint16(number), nil
}

func (c Config) lookupDest(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	lookupIP := c.lookupIP
	if lookupIP == nil {
		lookupIP = resolver.LookupIP
	}
	ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDNSTimeout)
	defer cancel()
	addrs, err := lookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s", resolver.ErrIPNotFound, host)
	}
	return addrs, nil
}
