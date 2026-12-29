package outbound

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func finalMaskOf(t *testing.T, doc string) FinalMaskOption {
	t.Helper()
	var o FinalMaskOption
	require.NoError(t, yaml.Unmarshal([]byte(doc), &o))
	return o
}

func finalMaskVless(change func(*VlessOption)) VlessOption {
	o := VlessOption{Name: "v", Server: "127.0.0.1", Port: 443, UUID: "b831381d-6324-4d53-ad4f-8cda48b30811", TLS: true, ServerName: "example.com"}
	if change != nil {
		change(&o)
	}
	return o
}

func finalMaskH3(o *VlessOption) {
	o.Network, o.ALPN, o.XHTTPOpts = "xhttp", []string{"h3"}, XHTTPOptions{Path: "/x"}
}

// A mask that would do nothing on the proxy is an error, with the way out.
func TestFinalMaskRefusesWhatDoesNothing(t *testing.T) {
	const tcp, udp = `{tcp: [{type: sudoku}]}`, `{udp: [{type: sudoku}]}`
	for _, c := range []struct {
		doc    string
		change func(*VlessOption)
		want   string
	}{
		{`{tcp: [{type: sudokku}]}`, nil, `"sudokku" is not a tcp mask`},
		{udp, nil, "finalmask.udp needs xhttp over HTTP/3"},
		{udp, func(o *VlessOption) { finalMaskH3(o); o.ALPN = []string{"h2"} }, "finalmask.udp needs xhttp over HTTP/3"},
		{tcp, finalMaskH3, "finalmask.tcp does nothing"},
		{tcp, func(o *VlessOption) { o.FragmentOpts.Packets, o.FragmentOpts.Length = "tlshello", "10-20" }, "fragment-opts cannot be combined"},
		{tcp, func(o *VlessOption) {
			finalMaskH3(o)
			o.ALPN = []string{"h2"}
			o.XHTTPOpts.DownloadSettings = &XHTTPDownloadSettings{}
		}, "download-settings"},
		{`{tcp: [{type: fragment, packets: tlshello, length: 10}]}`, func(o *VlessOption) { o.TLS = false }, "needs tls: true"},
		{`{udp: [{type: xdns, domains: [{names: [t.example.com], edns0: 4096}]}]}`, finalMaskH3, "resolvers are missing"},
		{`{udp: [{type: xdns, domains: [{names: [t.example.com]}], resolvers: [{addrs: [1.1.1.1]}]}]}`, finalMaskH3, "set edns0: 4096"},
	} {
		o := finalMaskVless(c.change)
		o.FinalMask = finalMaskOf(t, c.doc)
		_, err := NewVless(o)
		require.ErrorContains(t, err, c.want, c.doc)
	}

	_, err := NewTrojan(TrojanOption{Name: "t", Server: "127.0.0.1", Port: 443, Password: "p", FinalMask: finalMaskOf(t, udp)})
	require.ErrorContains(t, err, "this trojan proxy runs over TCP")
}

// Without a finalmask block, or with an empty one, the dialer is untouched.
func TestFinalMaskIsOptIn(t *testing.T) {
	for _, doc := range []string{"", "{}", "{tcp: []}"} {
		o := finalMaskVless(nil)
		o.FinalMask = finalMaskOf(t, doc)
		v, err := NewVless(o)
		require.NoError(t, err)
		require.NotNil(t, v.dialer)
		_, masked := v.dialer.(*finalMaskDialer)
		require.False(t, masked)
	}
	o := finalMaskVless(finalMaskH3)
	o.FinalMask = finalMaskOf(t, `{udp: [{type: sudoku}]}`)
	v, err := NewVless(o)
	require.NoError(t, err)
	require.IsType(t, &finalMaskDialer{}, v.dialer)
}
