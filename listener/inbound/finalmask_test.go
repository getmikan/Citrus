package inbound_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/listener/internal/porttest"
	"github.com/metacubex/mihomo/transport/finalmask/option"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func finalMask(t *testing.T, doc string) option.Option {
	t.Helper()
	var o option.Option
	require.NoError(t, yaml.Unmarshal([]byte(doc), &o))
	return o
}

// finalMaskTCP are chains both sides of a connection run.
var finalMaskTCP = map[string]string{
	"fragment": `{tcp: [{type: fragment, packets: 1-3, length: 50-100}]}`,
	"header-custom": `{tcp: [{type: header-custom,
		clients: [[{packet: "GET / HTTP/1.1\r\n\r\n", type: str}, {rand: 8, capture: id}]],
		servers: [[{packet: "HTTP/1.1 101\r\n\r\n", type: str}, {reuse: id}]]}]}`,
	"sudoku": `{tcp: [{type: sudoku, password: p, padding-max: 10}]}`,
	"chain": `{tcp: [{type: header-custom, clients: [[{rand: 8}]], servers: [[{rand: 8}]]},
		{type: sudoku, password: p, custom-tables: [xpxvvpvv, vxpvxvvp]}, {type: fragment, length: 500-1000}]}`,
}

func TestInboundFinalMask_TCP(t *testing.T) {
	tlsIn := inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey}
	tlsOut := outbound.VlessOption{TLS: true, Fingerprint: tlsFingerprint}
	for name, doc := range finalMaskTCP {
		masks := finalMask(t, doc)
		vless := func(name string, in inbound.VlessOption, out outbound.VlessOption) {
			t.Run(name, func(t *testing.T) {
				in.FinalMask, out.FinalMask = masks, masks
				testInboundVless(t, in, out)
			})
		}
		t.Run(name, func(t *testing.T) {
			vless := func(sub string, in inbound.VlessOption, out outbound.VlessOption) {
				vless(name+" "+sub, in, out)
			}
			vless("TLS", tlsIn, tlsOut)
			vision := tlsOut
			vision.Flow = "xtls-rprx-vision"
			vless("Vision", tlsIn, vision)
			vless("REALITY Vision", inbound.VlessOption{RealityConfig: inbound.RealityConfig{
				Dest:        net.JoinHostPort(realityDest, "443"),
				PrivateKey:  realityPrivateKey,
				ShortID:     []string{realityShortid},
				ServerNames: []string{realityDest},
			}}, outbound.VlessOption{
				TLS:               true,
				ServerName:        realityDest,
				RealityOpts:       outbound.RealityOptions{PublicKey: realityPublickey, ShortID: realityShortid},
				ClientFingerprint: "chrome",
				Flow:              "xtls-rprx-vision",
			})
			ws, wsOut := tlsIn, tlsOut
			ws.WsPath = "/ws"
			wsOut.Network, wsOut.WSOpts = "ws", outbound.WSOptions{Path: "/ws"}
			vless("ws", ws, wsOut)
			grpc, grpcOut := tlsIn, tlsOut
			grpc.GrpcServiceName = "GunService"
			grpcOut.Network, grpcOut.GrpcOpts = "grpc", outbound.GrpcOptions{GrpcServiceName: "GunService"}
			vless("grpc", grpc, grpcOut)
			xhttp, xhttpOut := tlsIn, tlsOut
			xhttp.XHTTPConfig = inbound.XHTTPConfig{Path: "/x"}
			xhttpOut.Network, xhttpOut.ALPN, xhttpOut.XHTTPOpts = "xhttp", []string{"h2"}, outbound.XHTTPOptions{Path: "/x"}
			vless("xhttp", xhttp, xhttpOut)
			t.Run("Trojan", func(t *testing.T) {
				testInboundTrojan(t,
					inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, FinalMask: masks},
					outbound.TrojanOption{Fingerprint: tlsFingerprint, FinalMask: masks})
			})
		})
	}
	t.Run("tlshello on the client alone", func(t *testing.T) {
		out := tlsOut
		out.FinalMask = finalMask(t, `{tcp: [{type: fragment, packets: tlshello, length: 30-60}]}`)
		testInboundVless(t, tlsIn, out)
	})
}

// finalMaskUDP are the chains of a listener and of its clients; PORT is the
// port of the listener.
var finalMaskUDP = map[string]struct {
	server string
	client func(port string) string
}{
	"noise": {
		server: `{udp: [{type: noise, noise: [{rand: 10-20}]}]}`,
		client: func(string) string { return `{udp: [{type: noise, reset: 1-2, noise: [{rand: 10-20, delay: 1}]}]}` },
	},
	"header-custom prefix": {
		server: `{udp: [{type: header-custom, client: [{packet: [1, 2]}, {rand: 4}], server: [{packet: "0a0b", type: hex}]}]}`,
		client: func(string) string {
			return `{udp: [{type: header-custom, client: [{packet: [1, 2]}, {rand: 4}], server: [{packet: "0a0b", type: hex}]}]}`
		},
	},
	"header-custom standalone": {
		server: `{udp: [{type: header-custom, mode: standalone, client: [{rand: 12, capture: id}], server: [{packet: [1]}, {reuse: id}]}]}`,
		client: func(string) string {
			return `{udp: [{type: header-custom, mode: standalone, client: [{rand: 12, capture: id}], server: [{packet: [1]}, {reuse: id}]}]}`
		},
	},
	"sudoku and noise": {
		server: `{udp: [{type: noise, noise: [{rand: 10}]}, {type: sudoku, password: p}]}`,
		client: func(string) string { return `{udp: [{type: noise, noise: [{rand: 10}]}, {type: sudoku, password: p}]}` },
	},
	"udphop": {
		client: func(port string) string {
			return `{udp: [{type: udphop, mode: "intervalLocal,intervalRemote", remote-ports: ` + port + `}]}`
		},
	},
	"xdns": {
		server: `{udp: [{type: xdns, domains: [{names: [t.example.com], edns0: 4096}]}]}`,
		client: func(port string) string {
			return `{udp: [{type: xdns, domains: [{names: [t.example.com], edns0: 4096}], resolvers: [{addrs: ["127.0.0.1:` + port + `"]}], extra-poll: 2}]}`
		},
	},
}

func listenFinalMaskH3(t *testing.T, tunnel *TestTunnel, port string, masks option.Option) (*inbound.Vless, netip.AddrPort) {
	t.Helper()
	var in *inbound.Vless
	listen := func(port string) error {
		options, _ := xhttpH3Config("auto", []string{"h3"})()
		options.BaseOption = inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: port}
		options.Users = []inbound.VlessUser{{Username: "test", UUID: userUUID}}
		options.FinalMask = masks
		var err error
		in, err = inbound.NewVless(&options)
		require.NoError(t, err)
		return in.Listen(tunnel)
	}
	if port == "" {
		porttest.ListenOnFreePort(t, listen)
	} else {
		require.NoError(t, listen(port))
	}
	addr, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)
	return in, addr
}

func newFinalMaskH3(t *testing.T, tunnel *TestTunnel, addr netip.AddrPort, masks option.Option) *outbound.Vless {
	t.Helper()
	_, options := xhttpH3Config("auto", nil)()
	options.Name = "vless_outbound"
	options.Server, options.Port = addr.Addr().String(), int(addr.Port())
	options.UUID = userUUID
	options.DialerForAPI, options.TunnelForAPI = tunnel.NewDialer(), tunnel
	options.FinalMask = masks
	out, err := outbound.NewVless(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = out.Close() })
	return out
}

// XHTTP over HTTP/3 through the UDP masks, then the listener closes and takes
// its port again, as a reload does: a mask must not keep QUIC from closing.
func TestInboundFinalMask_UDP(t *testing.T) {
	for name, masks := range finalMaskUDP {
		t.Run(name, func(t *testing.T) {
			tunnel := NewHttpTestTunnel()
			defer tunnel.Close()
			var server option.Option
			if masks.server != "" {
				server = finalMask(t, masks.server)
			}
			in, addr := listenFinalMaskH3(t, tunnel, "", server)
			_, port, _ := net.SplitHostPort(addr.String())
			for i := 0; i < 2; i++ {
				out := newFinalMaskH3(t, tunnel, addr, finalMask(t, masks.client(port)))
				tunnel.DoSequentialTest(t, out)
				closed := make(chan error, 2)
				go func() { closed <- in.Close() }()
				go func() { closed <- out.Close() }()
				for j := 0; j < 2; j++ {
					select {
					case <-closed:
					case <-time.After(20 * time.Second):
						t.Fatal("Close hangs")
					}
				}
				if i == 0 {
					in, _ = listenFinalMaskH3(t, tunnel, port, server)
				}
			}
		})
	}
}

// A block that cannot work is an error when the listener is made or started,
// which names what is wrong.
func TestInboundFinalMask_Refuses(t *testing.T) {
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	h3 := func(o *inbound.VlessOption) {
		*o, _ = xhttpH3Config("auto", []string{"h3"})()
	}
	for doc, c := range map[string]struct {
		change func(*inbound.VlessOption)
		want   string
	}{
		`{tcp: [{type: sudoku, pasword: x}]}`:                        {nil, `unknown option "pasword"`},
		`{udp: [{type: sudoku}]}`:                                    {nil, "needs xhttp over HTTP/3"},
		`{tcp: [{type: sudoku}]}`:                                    {h3, "does nothing with alpn: [h3]"},
		`{udp: [{type: udphop, mode: intervalLocal}]}`:               {h3, "client only"},
		`{udp: [{type: xdns, domains: [{names: [t.example.com]}]}]}`: {h3, "edns0"},

		`{udp: [{type: xdns, domains: [{names: [t.example.com]}], resolvers: [{addrs: [":1"]}]}]}`: {h3, "belong to the client"},
	} {
		options := inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey}
		if c.change != nil {
			c.change(&options)
		}
		options.BaseOption = inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: "0"}
		options.FinalMask = finalMask(t, doc)
		in, err := inbound.NewVless(&options)
		if err == nil {
			if err = in.Listen(tunnel); err == nil {
				_ = in.Close()
			}
		}
		require.ErrorContains(t, err, c.want, doc)
	}

	in, err := inbound.NewTrojan(&inbound.TrojanOption{
		BaseOption:  inbound.BaseOption{NameStr: "trojan_inbound", Listen: "127.0.0.1", Port: "0"},
		Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
		FinalMask: finalMask(t, `{udp: [{type: sudoku}]}`),
	})
	require.NoError(t, err)
	require.ErrorContains(t, in.Listen(tunnel), "use finalmask.tcp")
}

// Without the mask a client does not get through.
func TestInboundFinalMask_Mismatch(t *testing.T) {
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	in, addr := listenFinalMaskH3(t, tunnel, "", finalMask(t, `{udp: [{type: sudoku, password: a}]}`))
	defer in.Close()
	for _, doc := range []string{`{}`, `{udp: [{type: sudoku, password: b}]}`} {
		out := newFinalMaskH3(t, tunnel, addr, finalMask(t, doc))
		require.False(t, reaches(t, tunnel, out, 4*time.Second), doc)
	}
	tunnel.DoSequentialTest(t, newFinalMaskH3(t, tunnel, addr, finalMask(t, `{udp: [{type: sudoku, password: a}]}`)))
}

// reaches reports whether a request through out gets an answer in time.
func reaches(t *testing.T, tunnel *TestTunnel, out C.ProxyAdapter, timeout time.Duration) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err = conn.Write([]byte("GET / HTTP/1.0\r\n\r\n")); err != nil {
		return false
	}
	n, _ := conn.Read(make([]byte, 1))
	return n > 0
}
