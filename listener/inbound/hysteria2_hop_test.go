package inbound_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/listener/internal/porttest"

	"github.com/stretchr/testify/require"
)

// TestInboundHysteria2_PortHopping keeps one connection busy while the client
// hops between the ports of the range: the QUIC connection must survive every
// hop, which needs one QUIC server for the whole range.
func TestInboundHysteria2_PortHopping(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the client to hop")
	}
	t.Parallel()
	for _, obfs := range []string{"", "salamander", "gecko"} {
		name := obfs
		if name == "" {
			name = "plain"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testInboundHysteria2PortHopping(t, obfs)
		})
	}
}

func testInboundHysteria2PortHopping(t *testing.T, obfs string) {
	const ports = 10
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	var in *inbound.Hysteria2
	spec := porttest.ListenOnFreeUDPRange(t, ports, func(portRange string) error {
		var err error
		in, err = inbound.NewHysteria2(&inbound.Hysteria2Option{
			BaseOption:   inbound.BaseOption{NameStr: "hysteria2_hop", Listen: "127.0.0.1", Port: portRange},
			Users:        map[string]string{"test": userUUID},
			Certificate:  tlsCertificate,
			PrivateKey:   tlsPrivateKey,
			Obfs:         obfs,
			ObfsPassword: userUUID,
		})
		require.NoError(t, err)
		return in.Listen(tunnel)
	})
	defer in.Close()

	outboundOptions := outbound.Hysteria2Option{
		Name:         "hysteria2_hop_out",
		Server:       "127.0.0.1",
		Ports:        spec,
		HopInterval:  "5",
		Password:     userUUID,
		Fingerprint:  tlsFingerprint,
		Obfs:         obfs,
		ObfsPassword: userUUID,
	}
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel
	out, err := outbound.NewHysteria2(outboundOptions)
	require.NoError(t, err)
	defer out.Close()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := out.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
	require.NoError(t, err)
	defer conn.Close()
	reader := bufio.NewReader(conn)

	// the client hops every 5 seconds: three hops, each to a random port of
	// the ten (so a hop to another port is all but certain)
	const size = 1024
	start := time.Now()
	for i := 0; time.Since(start) < 17*time.Second; i++ {
		require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
		req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s%s?size=%d", remoteAddr, httpPath, size), bytes.NewReader(httpData[:16]))
		require.NoError(t, err)
		require.NoError(t, req.Write(conn), "request %d at %s", i, time.Since(start).Round(time.Second))
		resp, err := http.ReadResponse(reader, req)
		require.NoError(t, err, "response %d at %s", i, time.Since(start).Round(time.Second))
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.NoError(t, err, "body %d at %s", i, time.Since(start).Round(time.Second))
		require.Equal(t, httpData[:size], body)
		time.Sleep(time.Second)
	}
}
