package reality

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/publicaddr"
	C "github.com/metacubex/mihomo/constant"
)

// dialedTunnel records what the REALITY server asks the tunnel to dial.
type dialedTunnel struct {
	dialed chan *C.Metadata
}

func newDialedTunnel() *dialedTunnel {
	return &dialedTunnel{dialed: make(chan *C.Metadata, 1)}
}

func (t *dialedTunnel) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	_ = conn.Close()
	t.dialed <- metadata
}

func (t *dialedTunnel) HandleUDPPacket(C.UDPPacket, *C.Metadata) {}

func (t *dialedTunnel) NatTable() C.NatTable { return nil }

// dialDest builds the config and makes the one dial the server does for a connection.
func dialDest(t *testing.T, config Config) (*C.Metadata, error) {
	t.Helper()
	tunnel := newDialedTunnel()
	builder, err := config.Build(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	return dialBuilt(t, builder, tunnel)
}

func dialBuilt(t *testing.T, builder *Builder, tunnel *dialedTunnel) (*C.Metadata, error) {
	t.Helper()
	realityConfig := builder.realityConfig
	conn, err := realityConfig.DialContext(context.Background(), realityConfig.Type, realityConfig.Dest)
	if err != nil {
		select {
		case metadata := <-tunnel.dialed:
			t.Fatalf("refused, and yet dialed %s", metadata.RemoteAddress())
		default:
		}
		return nil, err
	}
	_ = conn.Close()
	select {
	case metadata := <-tunnel.dialed:
		return metadata, nil
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel was not asked to dial")
		return nil, nil
	}
}

func lookupOf(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		answer, found := answers[host]
		if !found {
			return nil, errors.New("no such host")
		}
		addrs := make([]netip.Addr, 0, len(answer))
		for _, addr := range answer {
			addrs = append(addrs, netip.MustParseAddr(addr))
		}
		return addrs, nil
	}
}

var nonPublicDestAddrs = []string{
	"127.0.0.1",
	"::1",
	"10.1.2.3",
	"172.16.0.1",
	"192.168.1.1",
	"169.254.169.254",
	"100.64.0.1",
	"fe80::1",
	"fc00::1",
	"fd12:3456::1",
	"224.0.0.1",
	"ff02::1",
	"0.0.0.0",
	"::",
	"::ffff:127.0.0.1",
	"::ffff:10.0.0.1",
	"::ffff:192.168.1.1",
	"::ffff:169.254.169.254",
	"::ffff:100.64.0.1",
}

func TestPublicDestRefusesLiteralAtLoad(t *testing.T) {
	dests := []string{"localhost:443", "LOCALHOST.:443", "web.localhost:443", "/run/nginx.sock", "example.com"}
	for _, addr := range nonPublicDestAddrs {
		dests = append(dests, net.JoinHostPort(addr, "443"))
	}
	for _, dest := range dests {
		t.Run(dest, func(t *testing.T) {
			config := testConfig()
			config.Dest = dest
			config.PublicDest = true
			_, err := config.Build(newDialedTunnel())
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), "public-dest") {
				t.Errorf("the error does not name public-dest: %v", err)
			}
		})
	}
}

func TestPublicDestRefusesNameWithoutPublicAddress(t *testing.T) {
	for _, addr := range nonPublicDestAddrs {
		t.Run(addr, func(t *testing.T) {
			config := testConfig()
			config.PublicDest = true
			config.lookupIP = lookupOf(map[string][]string{"example.com": {addr}})
			_, err := dialDest(t, config)
			if !errors.Is(err, errNoPublicDest) {
				t.Errorf("want %v, got %v", errNoPublicDest, err)
			}
		})
	}
	t.Run("every address", func(t *testing.T) {
		config := testConfig()
		config.PublicDest = true
		config.lookupIP = lookupOf(map[string][]string{"example.com": nonPublicDestAddrs})
		if _, err := dialDest(t, config); !errors.Is(err, errNoPublicDest) {
			t.Errorf("want %v, got %v", errNoPublicDest, err)
		}
	})
	t.Run("lookup fails", func(t *testing.T) {
		config := testConfig()
		config.PublicDest = true
		config.lookupIP = lookupOf(nil)
		if _, err := dialDest(t, config); err == nil {
			t.Error("dialed a name that does not resolve")
		}
	})
	t.Run("no addresses", func(t *testing.T) {
		config := testConfig()
		config.PublicDest = true
		config.lookupIP = lookupOf(map[string][]string{"example.com": {}})
		if _, err := dialDest(t, config); err == nil {
			t.Error("dialed a name without addresses")
		}
	})
}

func TestPublicDestDialsTheCheckedAddress(t *testing.T) {
	for name, testCase := range map[string]struct {
		dest    string
		answers []string
		want    string
	}{
		"literal IPv4":          {dest: "93.184.216.34:443", want: "93.184.216.34:443"},
		"literal IPv6":          {dest: "[2606:4700::1111]:8443", want: "[2606:4700::1111]:8443"},
		"literal IPv4-mapped":   {dest: "[::ffff:93.184.216.34]:443", want: "93.184.216.34:443"},
		"name":                  {dest: "example.com:443", answers: []string{"93.184.216.34"}, want: "93.184.216.34:443"},
		"name, IPv6 only":       {dest: "example.com:443", answers: []string{"2606:4700::1111"}, want: "[2606:4700::1111]:443"},
		"name, IPv4 first":      {dest: "example.com:443", answers: []string{"2606:4700::1111", "1.1.1.1"}, want: "1.1.1.1:443"},
		"name, private dropped": {dest: "example.com:443", answers: []string{"10.0.0.1", "::1", "93.184.216.34"}, want: "93.184.216.34:443"},
	} {
		t.Run(name, func(t *testing.T) {
			config := testConfig()
			config.Dest = testCase.dest
			config.PublicDest = true
			config.lookupIP = lookupOf(map[string][]string{"example.com": testCase.answers})
			metadata, err := dialDest(t, config)
			if err != nil {
				t.Fatal(err)
			}
			if metadata.Host != "" {
				t.Errorf("the name %q is dialed, and would be looked up again", metadata.Host)
			}
			if !metadata.DstIPPinned {
				t.Error("the tunnel may put another destination in place of the address")
			}
			if testCase.answers != nil && metadata.RuleHost() != "example.com" {
				t.Errorf("the rules see the name %q", metadata.RuleHost())
			}
			if got := metadata.RemoteAddress(); got != testCase.want {
				t.Errorf("dialed %s, want %s", got, testCase.want)
			}
		})
	}
}

// A name that is public at one dial and leads inside at the next (DNS rebinding)
// is judged each time, and the dial never carries the name.
func TestPublicDestRebinding(t *testing.T) {
	answers := [][]string{{"93.184.216.34"}, {"127.0.0.1"}, {"93.184.216.34"}}
	lookups := 0
	config := testConfig()
	config.PublicDest = true
	config.lookupIP = func(ctx context.Context, host string) ([]netip.Addr, error) {
		answer := answers[lookups]
		lookups++
		return lookupOf(map[string][]string{"example.com": answer})(ctx, host)
	}
	tunnel := newDialedTunnel()
	builder, err := config.Build(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	for i, wantDialed := range []bool{true, false, true} {
		metadata, err := dialBuilt(t, builder, tunnel)
		if wantDialed != (err == nil) {
			t.Fatalf("dial %d: dialed is not %v: %v", i, wantDialed, err)
		}
		if wantDialed && (metadata.Host != "" || metadata.RemoteAddress() != "93.184.216.34:443") {
			t.Errorf("dial %d went to %s (host %q)", i, metadata.RemoteAddress(), metadata.Host)
		}
	}
}

func TestWithoutPublicDestEveryDestIsDialedAsWritten(t *testing.T) {
	dests := []string{"example.com:443", "localhost:443"}
	for _, addr := range nonPublicDestAddrs {
		dests = append(dests, net.JoinHostPort(addr, "443"))
	}
	for _, dest := range dests {
		t.Run(dest, func(t *testing.T) {
			config := testConfig()
			config.Dest = dest
			config.lookupIP = func(context.Context, string) ([]netip.Addr, error) {
				t.Error("the dest is looked up without public-dest")
				return nil, errors.New("unexpected lookup")
			}
			metadata, err := dialDest(t, config)
			if err != nil {
				t.Fatal(err)
			}
			want := &C.Metadata{}
			if err = want.SetRemoteAddress(dest); err != nil {
				t.Fatal(err)
			}
			if metadata.Host != want.Host || metadata.RemoteAddress() != want.RemoteAddress() {
				t.Errorf("dialed %s (host %q), want %s (host %q)", metadata.RemoteAddress(), metadata.Host, want.RemoteAddress(), want.Host)
			}
		})
	}
}

// The addresses of the host change while the config stays: each dial asks anew.
func TestPublicDestOwnAddressComesAndGoes(t *testing.T) {
	own := ""
	config := testConfig()
	config.PublicDest = true
	config.lookupIP = lookupOf(map[string][]string{"example.com": {"93.184.216.34", "2606:4700::1111"}})
	config.blockReason = func(addr netip.Addr) string {
		if addr.String() == own {
			return "address of this host"
		}
		return ""
	}
	tunnel := newDialedTunnel()
	builder, err := config.Build(tunnel)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ own, want string }{
		{"", "93.184.216.34:443"},
		{"93.184.216.34", "[2606:4700::1111]:443"},
		{"2606:4700::1111", "93.184.216.34:443"},
	} {
		own = step.own
		metadata, err := dialBuilt(t, builder, tunnel)
		if err != nil {
			t.Fatal(err)
		}
		if got := metadata.RemoteAddress(); got != step.want {
			t.Errorf("with %q on this host, dialed %s, want %s", own, got, step.want)
		}
	}
}

func TestPublicDestRefusesOwnAddress(t *testing.T) {
	for _, dest := range []string{"example.com:443", "93.184.216.34:443"} {
		config := testConfig()
		config.Dest = dest
		config.PublicDest = true
		config.lookupIP = lookupOf(map[string][]string{"example.com": {"93.184.216.34"}})
		config.blockReason = func(netip.Addr) string { return "address of this host" }
		if _, err := dialDest(t, config); !errors.Is(err, errNoPublicDest) || !strings.Contains(err.Error(), "address of this host") {
			t.Errorf("%s: %v", dest, err)
		}
	}
}

func TestPublicDestOrder(t *testing.T) {
	config := testConfig()
	config.lookupIP = lookupOf(map[string][]string{"example.com": {
		"2606:4700::1", "::ffff:1.1.1.1", "1.1.1.1", "10.0.0.1", "2606:4700::2", "2606:4700::3", "8.8.8.8",
	}})
	config.blockReason = publicOnly
	addrs, err := config.resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := "[1.1.1.1 2606:4700::1 8.8.8.8 2606:4700::2 2606:4700::3]"
	if got := fmt.Sprint(addrs); got != want {
		t.Errorf("order %s, want %s", got, want)
	}
}

func publicOnly(addr netip.Addr) string {
	if !publicaddr.IsPublicIP(addr) {
		return "not public"
	}
	return ""
}
