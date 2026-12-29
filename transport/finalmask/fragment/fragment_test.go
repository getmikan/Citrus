package fragment

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/finalmask"

	"github.com/stretchr/testify/require"
)

type recorder struct {
	net.Conn
	writes [][]byte
	at     []time.Time
}

func (r *recorder) Write(p []byte) (int, error) {
	r.writes = append(r.writes, bytes.Clone(p))
	r.at = append(r.at, time.Now())
	return len(p), nil
}

func (r *recorder) sizes() []int {
	var out []int
	for _, w := range r.writes {
		out = append(out, len(w))
	}
	r.writes = nil
	return out
}

func r(from, to int) finalmask.Range { return finalmask.Range{From: from, To: to} }

func open(t *testing.T, o Option) (net.Conn, *recorder) {
	t.Helper()
	m, err := New(o)
	require.NoError(t, err)
	rec := &recorder{}
	conn, err := m.WrapConnClient(context.Background(), rec, nil, nil)
	require.NoError(t, err)
	return conn, rec
}

func write(t *testing.T, conn net.Conn, p []byte) {
	t.Helper()
	n, err := conn.Write(p)
	require.NoError(t, err)
	require.Equal(t, len(p), n)
}

func TestSegments(t *testing.T) {
	conn, rec := open(t, Option{Packets: "2-3", Lengths: []finalmask.Range{r(1, 1), r(3, 3)}, MaxSplit: r(3, 3)})
	for _, want := range [][]int{{10}, {1, 3, 6}, {1, 3, 6}, {10}} {
		write(t, conn, make([]byte, 10))
		require.Equal(t, want, rec.sizes())
	}

	conn, rec = open(t, Option{Length: r(4, 4), Delays: []finalmask.Range{r(30, 30), r(0, 0)}})
	write(t, conn, make([]byte, 10))
	require.Equal(t, []int{4, 4, 2}, rec.sizes())
	require.GreaterOrEqual(t, rec.at[1].Sub(rec.at[0]), 25*time.Millisecond)

	// Whatever the config, a write becomes a bounded number of pieces.
	conn, rec = open(t, Option{Length: r(1, 1)})
	write(t, conn, make([]byte, 5000))
	require.Len(t, rec.sizes(), maxPieces)
}

func TestTLSHello(t *testing.T) {
	hello := append([]byte{22, 3, 1, 0, 100}, bytes.Repeat([]byte("h"), 100)...)
	records := func(b []byte) (body []byte, n int) {
		for len(b) > 0 {
			require.Equal(t, []byte{22, 3, 1}, b[:3])
			size := int(b[3])<<8 + int(b[4])
			require.NotZero(t, size)
			body = append(body, b[5:5+size]...)
			b = b[5+size:]
			n++
		}
		return
	}
	for _, delay := range []finalmask.Range{{}, r(1, 1)} {
		conn, rec := open(t, Option{Packets: "tlshello", Length: r(30, 30), Delay: delay})
		write(t, conn, hello)
		body, n := records(bytes.Join(rec.writes, nil))
		require.Equal(t, hello[5:], body)
		require.Equal(t, 4, n)
		if delay.IsZero() {
			require.Len(t, rec.writes, 1)
		} else {
			require.Len(t, rec.writes, 4)
		}
		rec.sizes()
		write(t, conn, hello)
		require.Equal(t, []int{105}, rec.sizes(), "the first write only")
	}
	for _, p := range [][]byte{nil, {22}, hello[:50], []byte("GET / HTTP/1.1\r\n"), {22, 3, 1, 0, 0, 1}} {
		conn, rec := open(t, Option{Packets: "tlshello", Length: r(1, 1)})
		write(t, conn, p)
		require.Equal(t, []int{len(p)}, rec.sizes())
	}
}

func TestRefuses(t *testing.T) {
	for want, o := range map[string]Option{
		"length is required": {},
		"packets":            {Packets: "tlshelo", Length: r(1, 1)},
		"packets \"0-1\"":    {Packets: "0-1", Length: r(1, 1)},
		"packets \"3-1\"":    {Packets: "3-1", Length: r(1, 1)},
		"exclusive":          {Length: r(1, 1), Lengths: []finalmask.Range{r(1, 1)}},
		"starts at 1":        {Lengths: []finalmask.Range{r(1, 1), r(0, 5)}},
		"out of 0-65536":     {Length: r(1, 1<<20)},
		"out of 0-60000":     {Length: r(1, 1), Delay: r(0, 60_001)},
		"max-split":          {Length: r(1, 1), MaxSplit: r(-1, 1)},
		"at most 64":         {Lengths: make([]finalmask.Range, 65)},
	} {
		_, err := New(o)
		require.ErrorContains(t, err, want)
	}
}
