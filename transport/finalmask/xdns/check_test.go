package xdns

import (
	"context"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func zone(edns0 int, types ...int) []DomainOption {
	return []DomainOption{{Names: []string{"t.example.com"}, Types: types, EDNS0: edns0}}
}

var resolvers = []ResolverOption{{Addrs: []string{"127.0.0.1"}}}

func TestOptionRefuses(t *testing.T) {
	names := make([]string, maxDomains+1)
	for i := range names {
		names[i] = "t.example.com"
	}
	addrs := make([]string, maxResolvers+1)
	for i := range addrs {
		addrs[i] = "127.0.0.1"
	}
	with := func(change func(*DomainOption)) Option {
		o := Option{Domains: zone(4096)}
		change(&o.Domains[0])
		return o
	}
	for want, o := range map[string]Option{
		"domains are missing":           {},
		"names is empty":                {Domains: []DomainOption{{}}},
		"addrs is empty":                {Domains: zone(0), Resolvers: []ResolverOption{{}}},
		"at most 64 are allowed":        {Domains: []DomainOption{{Names: names}}},
		"resolvers: 65":                 {Domains: zone(0), Resolvers: []ResolverOption{{Addrs: addrs}}},
		"types: 15 is not one of":       {Domains: zone(0, 15)},
		"types: invalid type":           {Domains: zone(0, 1<<20)},
		"edns0: 100 ":                   {Domains: zone(100)},
		"edns0: 65552 ":                 {Domains: zone(1<<16 + 16)},
		"extra-poll: 4 ":                {Domains: zone(0), ExtraPoll: 4},
		"len-limit: 256 ":               with(func(d *DomainOption) { d.LenLimit = 256 }),
		"label-limit: 64 ":              with(func(d *DomainOption) { d.LabelLimit = 64 }),
		"alphabet: 3 characters":        with(func(d *DomainOption) { d.Alphabet = "abc" }),
		"32 different letters":          with(func(d *DomainOption) { d.Alphabet = strings.Repeat("a", 32) }),
		"DNS over HTTPS is not support": {Domains: zone(0), Resolvers: []ResolverOption{{Addrs: []string{"https://1.1.1.1/dns-query"}}}},
	} {
		_, err := New(o)
		require.ErrorContains(t, err, want)
	}
}

func TestCheckSides(t *testing.T) {
	check := func(client bool, o Option) error {
		c, err := New(o)
		require.NoError(t, err)
		if client {
			return c.CheckClient()
		}
		return c.CheckServer()
	}
	for _, types := range [][]int{nil, {16}, {5}, {28}, {16, 5, 28}} {
		require.NoError(t, check(true, Option{Domains: zone(4096, types...), Resolvers: resolvers}), "%v", types)
		require.NoError(t, check(false, Option{Domains: zone(4096, types...)}), "%v", types)
		require.ErrorContains(t, check(true, Option{Domains: zone(0, types...), Resolvers: resolvers}), "edns0", "%v", types)
		require.ErrorContains(t, check(false, Option{Domains: zone(1232, types...)}), "edns0", "%v", types)
	}
	require.ErrorContains(t, check(true, Option{Domains: zone(4096, 16, 1), Resolvers: resolvers}), "type 1 (A)")
	require.NoError(t, check(false, Option{Domains: zone(4096, 16, 1)}))
	require.ErrorContains(t, check(false, Option{Domains: zone(4096, 1)}), "type 1 (A)")
	require.ErrorContains(t, check(true, Option{Domains: zone(4096)}), "resolvers are missing")
	require.ErrorContains(t, check(false, Option{Domains: zone(4096), Resolvers: resolvers}), "belong to the client")
}

func TestIsCompact(t *testing.T) {
	for _, settings := range []map[string]any{
		{"domain": "t.example.com"},
		{"domains": "t.example.com"},
		{"domains": []any{"t.example.com:txt"}},
		{"resolvers": []any{"t.example.com:aaaa+udp://1.1.1.1:53"}},
		{"domains": []any{map[string]any{"names": []any{"a.b"}}}, "resolvers": []any{"1.1.1.1"}},
	} {
		require.True(t, IsCompact(settings), "%v", settings)
	}
	require.False(t, IsCompact(nil))
	require.False(t, IsCompact(map[string]any{"domains": []any{map[string]any{"names": []any{"t.example.com"}}}}))
}

func TestAlphabet(t *testing.T) {
	const alphabet = "0123456789abcdefghijklmnopqrstuv"
	a, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0, strings.ToUpper(alphabet))
	require.NoError(t, err)
	b, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0, "")
	require.NoError(t, err)
	data := []byte("some bytes of data")
	name := a.Encode(data)
	require.True(t, strings.HasPrefix(name.String(), "ednm")) // base32hex of "som"
	var decoded [255]byte
	n := a.Decode(&decoded, name)
	require.Equal(t, data, decoded[:n])
	require.NotEqual(t, name, b.Encode(data))
}

// QUIC closes a transport by waking ReadFrom with a deadline in the past, and
// waits for it.
func TestReadDeadlineWakesRead(t *testing.T) {
	cfg, err := New(Option{Domains: zone(4096)})
	require.NoError(t, err)
	server, addr := startServer(t, cfg)
	cfg, err = New(Option{Domains: zone(4096), Resolvers: []ResolverOption{{Addrs: []string{addr}}}})
	require.NoError(t, err)
	client, err := cfg.WrapPacketConnClient(context.Background(), nil, nil, localDialer())
	require.NoError(t, err)
	defer client.Close()
	for _, conn := range []net.PacketConn{server, client} {
		done := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFrom(make([]byte, 100))
			done <- err
		}()
		time.Sleep(20 * time.Millisecond)
		require.NoError(t, conn.SetReadDeadline(time.Now()))
		select {
		case err = <-done:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		case <-time.After(2 * time.Second):
			t.Fatal("ReadFrom sleeps on")
		}
		require.NoError(t, conn.SetReadDeadline(time.Time{}))
	}
	// Both work on after it.
	_, err = client.WriteTo([]byte("ping"), nil)
	require.NoError(t, err)
	buf := make([]byte, 100)
	n, _, err := readWithTimeout(server, buf, 5*time.Second)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf[:n]))
}

// A datagram longer than any query is junk, not an error of the socket.
func TestServerIgnoresLongDatagram(t *testing.T) {
	cfg, err := New(Option{Domains: zone(4096)})
	require.NoError(t, err)
	_, addr := startServer(t, cfg)
	conn, err := net.Dial("udp", addr)
	require.NoError(t, err)
	defer conn.Close()
	for i := 0; i < 200; i++ {
		_, err = conn.Write(make([]byte, 9000))
		require.NoError(t, err)
	}
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("other.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}}}
	packed, err := query.Pack()
	require.NoError(t, err)
	start := time.Now()
	buf := make([]byte, 512)
	for {
		_, err = conn.Write(packed)
		require.NoError(t, err)
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err = conn.Read(buf); err == nil {
			break
		}
		require.Less(t, time.Since(start), 5*time.Second, "no answer")
	}
	require.Less(t, time.Since(start), 900*time.Millisecond)
}

func TestFragManagerBounded(t *testing.T) {
	m := NewFragManager()
	defer m.Close()
	out := make([]byte, 4096)
	key := func(i int) FragKey { return FragKey{fragID: byte(i), nonce: [3]byte{byte(i >> 8), byte(i >> 16)}} }
	for i := 0; i < 3*fragCount; i++ {
		require.Zero(t, m.Feed(out, key(i), 0, 2, []byte("a")))
		// Fragments that cannot be right take no place.
		require.Zero(t, m.Feed(out, key(1<<20+i), 2, 2, []byte("a")))
	}
	require.Len(t, m.m, fragCount)
	require.Equal(t, fragCount, m.order.Len())
	require.Equal(t, 0, m.Feed(out, key(0), 1, 2, []byte("b")), "the oldest is gone")
	n := m.Feed(out, key(3*fragCount-1), 1, 2, []byte("b"))
	require.Equal(t, "ab", string(out[:n]))
	require.Equal(t, len(m.m), m.order.Len())
}

var _ finalmask.DialHandler = (*Config)(nil)
