package inbound_test

// Investigation only, not for merging.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/require"
)

type wireLog struct {
	mu    sync.Mutex
	lines []string
	n     int
}

func (l *wireLog) add(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, time.Now().Format("05.000000 ")+fmt.Sprintf(f, a...))
	if len(l.lines) > 400 {
		l.lines = l.lines[100:]
	}
}

func (l *wireLog) dump() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type wireDialer struct {
	C.Dialer
	log *wireLog
}

type wireConn struct {
	net.Conn
	log *wireLog
	id  int
}

func (d wireDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	d.log.mu.Lock()
	d.log.n++
	id := d.log.n
	d.log.mu.Unlock()
	if err != nil {
		d.log.add("#%d dial error %v", id, err)
		return nil, err
	}
	d.log.add("#%d dialled %v", id, c.LocalAddr())
	return &wireConn{c, d.log, id}, nil
}

func head(p []byte) string { return fmt.Sprintf("%q", p[:min(len(p), 420)]) }

func (c *wireConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.log.add("#%d read %d %v %s", c.id, n, err, head(p[:max(n, 0)]))
	return n, err
}

func (c *wireConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.log.add("#%d write %d/%d %v %s", c.id, n, len(p), err, head(p))
	return n, err
}

func (c *wireConn) Close() error {
	c.log.add("#%d close", c.id)
	return c.Conn.Close()
}

func probeRuns() int {
	n, _ := strconv.Atoi(os.Getenv("PROBE_RUNS"))
	return n
}

// TestProbeNaive repeats the dial of TestNaiveRemovedUserNotReading/http and
// prints what went over the wire when it fails.
func TestProbeNaive(t *testing.T) {
	bad := 0
	for i := 0; i < probeRuns(); i++ {
		func() {
			p := naiveRuntimeUsers("naive", "http")
			alice := p.newUser("alice")
			in := p.newIn(t, "naive-probe", []C.InboundUser{alice}).(*inbound.Naive)
			tunnel := writingTunnel{started: make(chan struct{}), ended: make(chan struct{})}
			require.NoError(t, in.Listen(tunnel))
			defer in.Close()
			addr := netip.MustParseAddrPort(in.Address())
			w := &wireLog{}
			basic := testBasic
			basic.DialerForAPI = wireDialer{NewHttpTestTunnel().NewDialer(), w}
			out, err := outbound.NewNaive(outbound.NaiveOption{BasicOption: basic, Name: "out", Server: addr.Addr().String(), Port: int(addr.Port()),
				UserName: alice.Name, Password: alice.Secret, Protocol: "http", UDP: true, UDPOverTCP: true})
			require.NoError(t, err)
			defer out.Close()
			conn, err := out.DialContext(t.Context(), &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
			if err != nil {
				bad++
				select {
				case <-tunnel.started:
					w.add("the tunnel had started")
				default:
				}
				if bad <= 5 {
					t.Logf("run %d: %v\n%s", i, err, w.dump())
				}
				return
			}
			conn.Close()
		}()
	}
	t.Logf("NAIVE bad=%d of %d", bad, probeRuns())
}

// TestProbeSudokuMask repeats TestInboundSudokuV2_HTTPMask/Concurrent, several
// at a time, and prints the wire of a repetition that fails.
func TestProbeSudokuMask(t *testing.T) {
	for i := 0; i < probeRuns(); i++ {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			w := &wireLog{}
			in, out := sudokuV2Options()
			in.HTTPMaskOptions = &inbound.SudokuHTTPMaskOptions{}
			out.HTTPMaskOptions = &outbound.SudokuHTTPMaskOptions{Host: "example.com"}
			in.BaseOption = inbound.BaseOption{NameStr: "sudoku_probe", Listen: "127.0.0.1", Port: "0"}
			li, err := inbound.NewSudoku(&in)
			require.NoError(t, err)
			tunnel := NewHttpTestTunnel()
			defer tunnel.Close()
			if !listenV2(t, li, tunnel) {
				return
			}
			defer li.Close()
			addr := netip.MustParseAddrPort(li.Address())
			out.Name, out.Server, out.Port = "sudoku_probe", addr.Addr().String(), int(addr.Port())
			out.DialerForAPI = wireDialer{tunnel.NewDialer(), w}
			out.TunnelForAPI = tunnel
			o, err := outbound.NewSudoku(out)
			require.NoError(t, err)
			defer o.Close()
			tunnel.DoConcurrentTest(t, o)
			if t.Failed() {
				t.Logf("WIRE of a failed run\n%s", w.dump())
			}
		})
	}
}
