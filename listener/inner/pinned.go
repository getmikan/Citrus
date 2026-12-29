package inner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

// pinnedAttemptDelay is how long a dial may stay unanswered before the next
// address is tried beside it. A dial that fails does not wait for it.
const pinnedAttemptDelay = 500 * time.Millisecond

// DialPinned connects through the tunnel to one of addrs, which the caller
// resolved from host and validated: nothing else is dialed. DIRECT connects to
// the address, and an outbound that is a proxy is sent the address and not
// host, so the far end has no name to look up again. The domain rules match
// host, the IP rules the address in turn, and neither the sniffer nor the DNS
// mapping changes the destination.
//
// A single address is dialed in the background, as HandleTcp does. Of several,
// the next one starts when one fails or is silent for pinnedAttemptDelay, the
// first to connect is returned and the other dials are cancelled; each has the
// connect timeout of the tunnel. "Connected" is what the outbound reports: a
// proxy that does not tell whether the far end reached the address counts.
func DialPinned(ctx context.Context, tunnel C.Tunnel, host string, addrs []netip.Addr, port uint16, proxy string) (net.Conn, netip.Addr, error) {
	if tunnel == nil {
		return nil, netip.Addr{}, errors.New("tunnel uninitialized")
	}
	if len(addrs) == 0 {
		return nil, netip.Addr{}, errors.New("no address to dial")
	}
	dialTunnel, ok := tunnel.(C.DialTunnel)
	if len(addrs) == 1 || !ok {
		conn1, conn2 := N.Pipe()
		go tunnel.HandleTCPConn(conn2, pinnedMetadata(host, addrs[0], port, proxy))
		return conn1, addrs[0], nil
	}

	type event struct {
		attempt int
		err     error
		ended   bool // the tunnel is done with the attempt
	}
	type attempt struct {
		conn   net.Conn
		cancel context.CancelFunc
	}
	// each attempt sends at most three events: its first error, connected, ended
	events := make(chan event, 3*len(addrs))
	attempts := make([]attempt, 0, len(addrs))
	start := func() {
		i := len(attempts)
		conn1, conn2 := N.Pipe()
		// Not derived from ctx, which may end with the handshake: the context
		// of the attempt that wins lives as long as its connection.
		attemptCtx, cancel := context.WithCancel(context.Background())
		attempts = append(attempts, attempt{conn1, cancel})
		go func() {
			defer cancel()
			failed := false
			dialTunnel.HandleTCPConnDial(attemptCtx, conn2, pinnedMetadata(host, addrs[i], port, proxy), func(err error) {
				if err != nil {
					if failed {
						return // a retry
					}
					failed = true
				}
				events <- event{attempt: i, err: err}
			})
			events <- event{attempt: i, ended: true}
		}()
	}
	giveUp := func(except int) {
		for i, a := range attempts {
			if i != except {
				a.cancel()
				_ = a.conn.Close()
			}
		}
	}

	start()
	timer := time.NewTimer(pinnedAttemptDelay)
	defer timer.Stop()
	next := func() {
		if len(attempts) < len(addrs) {
			start()
			timer.Reset(pinnedAttemptDelay)
		}
	}
	var errs []error
	for ended := 0; ; {
		select {
		case <-ctx.Done():
			giveUp(-1)
			return nil, netip.Addr{}, ctx.Err()
		case <-timer.C:
			next()
		case e := <-events:
			switch {
			case e.ended:
				if ended++; ended == len(addrs) {
					giveUp(-1)
					return nil, netip.Addr{}, fmt.Errorf("no address of %s could be dialed: %w", host, errors.Join(errs...))
				}
				if ended == len(attempts) {
					next() // refused without a dial
				}
			case e.err != nil:
				errs = append(errs, fmt.Errorf("%s: %w", addrs[e.attempt], e.err))
				next()
			default:
				giveUp(e.attempt)
				return attempts[e.attempt].conn, addrs[e.attempt], nil
			}
		}
	}
}

func pinnedMetadata(host string, addr netip.Addr, port uint16, proxy string) *C.Metadata {
	return &C.Metadata{
		NetWork:      C.TCP,
		Type:         C.INNER,
		DNSMode:      C.DNSNormal,
		Process:      C.MihomoName,
		SpecialProxy: proxy,
		DstIP:        addr.Unmap(),
		DstPort:      port,
		DstIPPinned:  true,
		SniffHost:    C.NormalizeHost(host),
	}
}
