package inner

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

// scriptedTunnel is a DialTunnel whose dials do what answers says.
type scriptedTunnel struct {
	C.Tunnel
	answers map[string]string // address: ok, fail, silent or closed
	running sync.WaitGroup

	mu     sync.Mutex
	dialed []*C.Metadata
}

func (t *scriptedTunnel) HandleTCPConnDial(ctx context.Context, conn net.Conn, metadata *C.Metadata, report func(error)) {
	t.running.Add(1)
	defer t.running.Done()
	defer conn.Close()
	t.mu.Lock()
	t.dialed = append(t.dialed, metadata)
	t.mu.Unlock()
	switch t.answers[metadata.DstIP.String()] {
	case "ok":
		report(nil)
		_, _ = conn.Read(make([]byte, 1)) // relays until the caller closes
	case "fail":
		for i := 0; i < 10; i++ { // the tunnel retries and reports each time
			report(errors.New("refused"))
		}
	case "silent":
		<-ctx.Done()
	}
}

func addrsOf(list ...string) (addrs []netip.Addr) {
	for _, addr := range list {
		addrs = append(addrs, netip.MustParseAddr(addr))
	}
	return addrs
}

func TestDialPinned(t *testing.T) {
	for name, test := range map[string]struct {
		answers map[string]string
		addrs   []netip.Addr
		want    string // "": fails
		dials   int
		within  time.Duration
	}{
		"first":           {map[string]string{"1.1.1.1": "ok", "2.2.2.2": "ok"}, addrsOf("1.1.1.1", "2.2.2.2"), "1.1.1.1", 1, pinnedAttemptDelay},
		"after a failure": {map[string]string{"1.1.1.1": "fail", "2.2.2.2": "ok"}, addrsOf("1.1.1.1", "2.2.2.2"), "2.2.2.2", 2, pinnedAttemptDelay},
		"after silence":   {map[string]string{"1.1.1.1": "silent", "2::2": "ok"}, addrsOf("1.1.1.1", "2::2"), "2::2", 2, 4 * pinnedAttemptDelay},
		"after a refusal": {map[string]string{"1.1.1.1": "closed", "2.2.2.2": "ok"}, addrsOf("1.1.1.1", "2.2.2.2"), "2.2.2.2", 2, pinnedAttemptDelay},
		"none":            {map[string]string{"1.1.1.1": "fail", "2.2.2.2": "closed"}, addrsOf("1.1.1.1", "2.2.2.2"), "", 2, pinnedAttemptDelay},
	} {
		t.Run(name, func(t *testing.T) {
			tun := &scriptedTunnel{answers: test.answers}
			start := time.Now()
			conn, addr, err := DialPinned(context.Background(), tun, "CDN.example.", test.addrs, 443, "PROXY")
			if elapsed := time.Since(start); elapsed > test.within {
				t.Errorf("took %v, want at most %v", elapsed, test.within)
			}
			if test.want == "" {
				if err == nil {
					t.Fatalf("connected to %v", addr)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if addr.String() != test.want {
					t.Errorf("connected to %v, want %s", addr, test.want)
				}
				_ = conn.Close()
			}
			tun.running.Wait() // nothing outlives the connection
			if len(tun.dialed) != test.dials {
				t.Errorf("%d dials, want %d", len(tun.dialed), test.dials)
			}
			for i, m := range tun.dialed {
				if m.Host != "" || m.DstIP != test.addrs[i] || !m.DstIPPinned || m.DstPort != 443 {
					t.Errorf("dial %d goes to %s (pinned %v)", i, m.RemoteAddress(), m.DstIPPinned)
				}
				if m.RuleHost() != "cdn.example" || m.SpecialProxy != "PROXY" || m.Type != C.INNER {
					t.Errorf("dial %d: rules see host %q, proxy %q, type %s", i, m.RuleHost(), m.SpecialProxy, m.Type)
				}
			}
		})
	}
}

func TestDialPinnedStopsWithTheContext(t *testing.T) {
	tun := &scriptedTunnel{answers: map[string]string{"1.1.1.1": "silent", "2.2.2.2": "silent"}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _, err := DialPinned(ctx, tun, "cdn.example", addrsOf("1.1.1.1", "2.2.2.2"), 443, "")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	tun.running.Wait()
}

// The connection does not depend on the context of the dial, which may end
// with the handshake it was made for.
func TestDialPinnedOutlivesTheContext(t *testing.T) {
	tun := &scriptedTunnel{answers: map[string]string{"1.1.1.1": "ok", "2.2.2.2": "ok"}}
	ctx, cancel := context.WithCancel(context.Background())
	conn, _, err := DialPinned(ctx, tun, "cdn.example", addrsOf("1.1.1.1", "2.2.2.2"), 443, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err = conn.Read(make([]byte, 1)); err == nil || errors.Is(err, net.ErrClosed) || err.Error() == "EOF" {
		t.Fatalf("the connection ended with the context: %v", err)
	}
}

// A tunnel that is not a DialTunnel gets the first address.
func TestDialPinnedPlainTunnel(t *testing.T) {
	tun := &recordTunnel{got: make(chan *C.Metadata, 2)}
	conn, addr, err := DialPinned(context.Background(), tun, "cdn.example", addrsOf("1.1.1.1", "2.2.2.2"), 443, "")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if m := <-tun.got; m.DstIP.String() != "1.1.1.1" || addr != m.DstIP || !m.DstIPPinned {
		t.Fatalf("dialed %v, returned %v", m.DstIP, addr)
	}
}
