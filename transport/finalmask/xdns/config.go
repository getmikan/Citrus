// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

package xdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/transport/finalmask"

	"golang.org/x/net/dns/dnsmessage"
)

// DomainConfig is one zone of the tunnel.
type DomainConfig struct {
	Name       string
	LenLimit   int      // longest query name, 255 by default
	LabelLimit int      // longest label, 63 by default
	Types      []uint16 // query types, TXT by default on the client
	EDNS0      uint16   // EDNS0 payload size to advertise, 0 for none
	Alphabet   string   // of the base32 names, 32 letters and digits; "" for the usual one
}

// Config is the built mask.
type Config struct {
	Domains   []DomainConfig
	Resolvers []ResolverConfig
	ExtraPoll int32 // extra polls after every write, 0 to 3
}

// Option is the mask's settings as written in the config.
type Option struct {
	Domains   []DomainOption   `proxy:"domains,omitempty"`
	Resolvers []ResolverOption `proxy:"resolvers,omitempty"`
	ExtraPoll int              `proxy:"extra-poll,omitempty"`
}

type DomainOption struct {
	Names      []string `proxy:"names"`
	LenLimit   int      `proxy:"len-limit,omitempty"`
	LabelLimit int      `proxy:"label-limit,omitempty"`
	// Types are DNS record types by number: 1 (A), 5 (CNAME), 16 (TXT), 28
	// (AAAA); TXT by default.
	Types []int `proxy:"types,omitempty"`
	EDNS0 int   `proxy:"edns0,omitempty"`
	// Alphabet replaces a-z2-7 as the characters of the names; both sides
	// have to agree.
	Alphabet string `proxy:"alphabet,omitempty"`
}

// ResolverOption lists resolver addresses: "udp://1.1.1.1:53",
// "tcp://1.1.1.1", or "1.1.1.1" for UDP on port 53.
type ResolverOption struct {
	Addrs []string `proxy:"addrs,omitempty"`
}

const (
	maxDomains   = 64
	maxResolvers = 64

	// minAnswer is what an answer has to carry: a QUIC packet of the size
	// quic-go starts with, and its length.
	minAnswer = 1280 + 2
)

func New(o Option) (*Config, error) {
	c := &Config{}
	for i, d := range o.Domains {
		if len(d.Names) == 0 {
			return nil, fmt.Errorf("domains[%d]: names is empty", i)
		}
		lenLimit := d.LenLimit
		if lenLimit == 0 {
			lenLimit = 255
		}
		labelLimit := d.LabelLimit
		if labelLimit == 0 {
			labelLimit = 63
		}
		types := make([]uint16, 0, len(d.Types))
		for _, t := range d.Types {
			if t < 0 || t > 65535 {
				return nil, fmt.Errorf("domains[%d]: types: invalid type %d", i, t)
			}
			types = append(types, uint16(t))
		}
		if d.EDNS0 < 0 || d.EDNS0 > 65535 {
			return nil, fmt.Errorf("domains[%d]: edns0: %d is not between 512 and 4096", i, d.EDNS0)
		}
		for _, name := range d.Names {
			checkTypes := types
			if len(checkTypes) == 0 {
				checkTypes = []uint16{TypeA, TypeCNAME, TypeTXT, TypeAAAA}
			}
			if _, err := NewDomain(name, lenLimit, labelLimit, checkTypes, uint16(d.EDNS0), d.Alphabet); err != nil {
				return nil, fmt.Errorf("domains[%d]: %w", i, err)
			}
			c.Domains = append(c.Domains, DomainConfig{
				Name:       name,
				LenLimit:   lenLimit,
				LabelLimit: labelLimit,
				Types:      types,
				EDNS0:      uint16(d.EDNS0),
				Alphabet:   d.Alphabet,
			})
		}
	}
	if len(c.Domains) == 0 {
		return nil, errors.New("domains are missing")
	}
	if len(c.Domains) > maxDomains {
		return nil, fmt.Errorf("domains: %d names, at most %d are allowed", len(c.Domains), maxDomains)
	}
	for i, r := range o.Resolvers {
		if len(r.Addrs) == 0 {
			return nil, fmt.Errorf("resolvers[%d]: addrs is empty", i)
		}
		for _, addr := range r.Addrs {
			resolver, err := ParseResolver(addr)
			if err != nil {
				return nil, fmt.Errorf("resolvers[%d]: %w", i, err)
			}
			c.Resolvers = append(c.Resolvers, resolver)
		}
	}
	if len(c.Resolvers) > maxResolvers {
		return nil, fmt.Errorf("resolvers: %d addresses, at most %d are allowed", len(c.Resolvers), maxResolvers)
	}
	if o.ExtraPoll < 0 || o.ExtraPoll > 3 {
		return nil, fmt.Errorf("extra-poll: %d is not between 0 and 3", o.ExtraPoll)
	}
	c.ExtraPoll = int32(o.ExtraPoll)
	return c, nil
}

// answer returns how much an answer of type qtype to the longest query of the
// zone carries, given that both sides allow edns0.
func (d DomainConfig) answer(qtype uint16) (int, error) {
	domain, err := NewDomain(d.Name, d.LenLimit, d.LabelLimit, []uint16{qtype}, d.EDNS0, d.Alphabet)
	if err != nil {
		return 0, err
	}
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: domain.Encode(make([]byte, domain.cap)),
		Type: dnsmessage.Type(qtype),
	}}}
	return NewResp(query, domain, d.EDNS0).cap, nil
}

// CheckClient refuses a config whose client would never get a QUIC packet
// back: it picks among its types at random, so each one has to hold it.
func (c *Config) CheckClient() error {
	if len(c.Resolvers) == 0 {
		return errors.New("xdns: resolvers are missing")
	}
	for _, d := range c.Domains {
		types := d.Types
		if len(types) == 0 {
			types = []uint16{TypeTXT}
		}
		for _, qtype := range types {
			if n, err := d.answer(qtype); err != nil {
				return fmt.Errorf("xdns: %w", err)
			} else if n < minAnswer {
				return tooSmall(d, qtype, n)
			}
		}
	}
	return nil
}

// CheckServer does the same for a listener, which answers what it is asked:
// one type that holds a QUIC packet is enough.
func (c *Config) CheckServer() error {
	if len(c.Resolvers) > 0 || c.ExtraPoll > 0 {
		return errors.New("xdns: resolvers and extra-poll belong to the client, a listener is the DNS server itself")
	}
	for _, d := range c.Domains {
		types := d.Types
		if len(types) == 0 {
			types = []uint16{TypeTXT}
		}
		best, bestType := -1, uint16(0)
		for _, qtype := range types {
			n, err := d.answer(qtype)
			if err != nil {
				return fmt.Errorf("xdns: %w", err)
			}
			if n > best {
				best, bestType = n, qtype
			}
		}
		if best < minAnswer {
			return tooSmall(d, bestType, best)
		}
	}
	return nil
}

func tooSmall(d DomainConfig, qtype uint16, n int) error {
	if qtype == TypeA {
		return fmt.Errorf("xdns: domain %s: types: an answer of type 1 (A) carries at most %d bytes and QUIC needs %d; use 16 (TXT), 5 (CNAME) or 28 (AAAA)", d.Name, n, minAnswer)
	}
	return fmt.Errorf("xdns: domain %s: edns0: with %d an answer of type %d carries %d bytes and QUIC needs %d; set edns0: 4096 on both sides", d.Name, d.EDNS0, qtype, n, minAnswer)
}

// ParseResolver reads a resolver address, see ResolverOption.
func ParseResolver(addr string) (ResolverConfig, error) {
	var u *url.URL
	var err error
	if !strings.Contains(addr, "://") {
		u, err = url.Parse("udp://" + addr)
	} else {
		u, err = url.Parse(addr)
	}
	if err != nil {
		return ResolverConfig{}, fmt.Errorf("resolver %q: %w", addr, err)
	}
	switch u.Scheme {
	case "tcp", "udp":
	case "http", "https", "h3":
		return ResolverConfig{}, fmt.Errorf("resolver %q: DNS over HTTPS is not supported, want udp or tcp", addr)
	default:
		return ResolverConfig{}, fmt.Errorf("resolver %q: unknown scheme %q, want udp or tcp", addr, u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return ResolverConfig{}, fmt.Errorf("resolver %q: want udp://host:port or tcp://host:port", addr)
	}
	host, port := u.Hostname(), u.Port()
	// An address without a host, like ":53", reaches the resolver on this
	// machine; one with neither host nor port names nothing.
	if host == "" && port == "" {
		return ResolverConfig{}, fmt.Errorf("resolver address %q is empty", addr)
	}
	if port == "" {
		port = "53"
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return ResolverConfig{}, fmt.Errorf("resolver address %q has no valid port", addr)
	}
	return ResolverConfig{Type: u.Scheme, Addr: net.JoinHostPort(host, port)}, nil
}

// HandleDial marks XDNS as a mask that reaches the network only through its
// own resolvers, so the chain does not open a base socket for it.
func (c *Config) HandleDial() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, _ *finalmask.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return NewClient(ctx, c, dialer)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error) {
	return NewServer(c, conn)
}
