package xdns

import (
	"bytes"
	"container/list"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func fuzzDomains(tb testing.TB) []*Domain {
	var out []*Domain
	for _, d := range []struct {
		name       string
		len, label int
		alphabet   string
	}{{"t.example.com", 255, 63, ""}, {"x.org", 60, 5, "0123456789abcdefghijklmnopqrstuv"}} {
		domain, err := NewDomain(d.name, d.len, d.label, []uint16{TypeA, TypeCNAME, TypeTXT, TypeAAAA}, 4096, d.alphabet)
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, domain)
	}
	return out
}

type sinkConn struct{ net.PacketConn }

func (sinkConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func pack(tb testing.TB, msg dnsmessage.Message) []byte {
	b, err := msg.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func queryFor(d *Domain, qtype uint16, data []byte) dnsmessage.Message {
	return dnsmessage.Message{
		Questions: []dnsmessage.Question{{Name: d.Encode(data), Type: dnsmessage.Type(qtype), Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 4096},
			Body:   &dnsmessage.OPTResource{},
		}},
	}
}

// FuzzServerRead feeds datagrams of strangers to the server and answers
// every query it takes, with and without data.
func FuzzServerRead(f *testing.F) {
	domains := fuzzDomains(f)
	for _, d := range domains {
		for qtype, bits := range typeMap {
			poll := make([]byte, 17)
			poll[0], poll[8] = bits, 8
			f.Add(pack(f, queryFor(d, qtype, poll)))
			whole := append(make([]byte, 12), "data"...)
			whole[0], whole[8] = bits, 3
			f.Add(pack(f, queryFor(d, qtype, whole)))
			part := append(make([]byte, 15), "part"...)
			part[0], part[8], part[14] = bits, 3|0xC0, 2
			f.Add(pack(f, queryFor(d, qtype, part)))
		}
	}
	f.Add(pack(f, dnsmessage.Message{Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("t.example.com."), Type: dnsmessage.TypeTXT}}}))
	f.Add([]byte{})
	from := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	payload := bytes.Repeat([]byte("x"), 4096)
	frags := NewFragManager()
	f.Fuzz(func(t *testing.T, query []byte) {
		s := &xdnsServer{
			PacketConn:  sinkConn{},
			domains:     domains,
			fragManager: frags,
			readCh:      make(chan packet, 1),
			recCh:       make(chan *Rec, 1),
			drCh:        make(chan resp, 2),
			closeCh:     make(chan struct{}),
		}
		s.read(query, from)
		select {
		case p := <-s.readCh:
			if len(p.p) == 0 || len(p.p) > 4096 {
				t.Fatalf("packet of %d bytes", len(p.p))
			}
		default:
		}
		select {
		case rec := <-s.recCh:
			if rec.resp.cap > len(payload) {
				t.Fatalf("answer of %d bytes", rec.resp.cap)
			}
			limit := 512
			if e := int(rec.resp.edns0); e > limit {
				limit = e
			}
			rec.resp.Encode(nil, nil)
			if rec.resp.cap > 0 {
				if n := len(rec.resp.Encode(nil, payload[:rec.resp.cap])); n > limit {
					t.Fatalf("answer of %d bytes to a query that allows %d", n, limit)
				}
			}
		default:
		}
		if len(s.drCh) > 0 {
			r := <-s.drCh
			formErr := formatError(&r.msg)
			_, _ = r.msg.Pack()
			_, _ = formErr.Pack()
		}
	})
}

// FuzzClientRead feeds answers of a hostile resolver to the client.
func FuzzClientRead(f *testing.F) {
	domains := fuzzDomains(f)
	for _, d := range domains {
		for qtype := range typeMap {
			r := NewResp(queryFor(d, qtype, []byte("poll")), d, 4096)
			f.Add(r.Encode(nil, nil))
			f.Add(r.Encode(nil, []byte("\xc0\x05hello")))
			f.Add(r.Encode(nil, append([]byte("\x01\x00"), make([]byte, 256+5)...)))
		}
	}
	f.Fuzz(func(t *testing.T, answer []byte) {
		c := &xdnsClient{domains: domains, readCh: make(chan packet, 4096), closeCh: make(chan struct{})}
		data := c.read(answer, nil)
		if data != (len(c.readCh) > 0) {
			t.Fatalf("read says %v with %d packets", data, len(c.readCh))
		}
		for len(c.readCh) > 0 {
			if p := <-c.readCh; len(p.p) > 4096 {
				t.Fatalf("packet of %d bytes", len(p.p))
			}
		}
	})
}

// FuzzDomain: what one side writes into a name the other one reads, and no
// name breaks the reader.
func FuzzDomain(f *testing.F) {
	f.Add([]byte("payload"), "abc.t.example.com.")
	f.Add([]byte{0}, ".t.example.com.")
	f.Add([]byte{}, "a.b.c.X.ORG.")
	domains := fuzzDomains(f)
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		for _, d := range domains {
			var decoded [255]byte
			if n, err := dnsmessage.NewName(name); err == nil {
				d.Decode(&decoded, n)
			}
			p := data
			if len(p) > d.cap {
				p = p[:d.cap]
			}
			encoded := d.Encode(p)
			if int(encoded.Length) > d.lenMax {
				t.Fatalf("name of %d bytes, at most %d", encoded.Length, d.lenMax)
			}
			for _, label := range strings.Split(strings.TrimSuffix(encoded.String(), "."), ".") {
				if len(label) > 63 {
					t.Fatalf("label of %d bytes", len(label))
				}
			}
			if len(p) > 0 {
				if n := d.Decode(&decoded, encoded); !bytes.Equal(p, decoded[:n]) {
					t.Fatalf("%x came back as %x", p, decoded[:n])
				}
			}
		}
	})
}

// FuzzFrag reads the input as a list of fragments: key, index, count, data.
func FuzzFrag(f *testing.F) {
	f.Add([]byte{1, 0, 2, 1, 'a', 1, 1, 2, 1, 'b'})
	f.Fuzz(func(t *testing.T, in []byte) {
		m := &FragManager{m: make(map[FragKey]*FragEntry), order: list.New(), ch: make(chan struct{})}
		out := make([]byte, fragSize)
		for len(in) >= 4 {
			size := int(in[3])
			if size > len(in)-4 {
				size = len(in) - 4
			}
			if n := m.Feed(out, FragKey{fragID: in[0]}, in[1], in[2], in[4:4+size]); n > fragSize {
				t.Fatalf("packet of %d bytes", n)
			}
			if len(m.m) != m.order.Len() {
				t.Fatalf("%d entries, %d in order", len(m.m), m.order.Len())
			}
			in = in[4+size:]
		}
	})
}
