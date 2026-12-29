package option

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func parse(t *testing.T, doc string) (bool, bool, error) {
	t.Helper()
	var o Option
	require.NoError(t, yaml.Unmarshal([]byte(doc), &o), doc)
	fm, err := o.Parse()
	return fm.HasTCP(), fm.HasUDP(), err
}

func TestParse(t *testing.T) {
	for _, doc := range []string{"", "{}", "tcp: []", "{tcp: , udp: }"} {
		tcp, udp, err := parse(t, doc)
		require.NoError(t, err, doc)
		require.False(t, tcp || udp, doc)
	}

	tcp, udp, err := parse(t, `
tcp:
  - {type: fragment, packets: tlshello, length: 100-200, delay: 10-20}
  - {type: header-custom, clients: [[{packet: "GET / HTTP/1.1\r\n", type: str}]]}
  - {type: sudoku, password: p, custom-tables: [xpxvvpvv], padding-min: 10, padding-max: 30}
udp:
  - {type: noise, noise: [{type: exp, packet: "<b 0d0a> <r 16>"}, {rand: 10-20, delay: 5}]}
  - {type: header-custom, mode: standalone, client: [{rand: 4, capture: txid}], server: [{reuse: txid}]}
  - {type: udphop, mode: "intervalLocal,intervalRemote", interval: 10-20, remote-ports: "443,20000-30000"}
`)
	require.NoError(t, err)
	require.True(t, tcp && udp)
}

// A finalmask block copied from an Xray config reads as it is: camelCase
// keys, the options under settings, JSON numbers.
func TestXraySpelling(t *testing.T) {
	const doc = `{
  "tcp": [
    {"type": "fragment", "settings": {"packets": "1-3", "lengths": ["3-5", 10], "delays": [10, "0-5"], "maxSplit": "3-6"}},
    {"type": "header-custom", "settings": {
      "clients": [[{"packet": [22, 3], "randRange": null}, {"rand": 4, "randRange": "0-255", "capture": "n", "delay": 5}]],
      "servers": [[{"transform": {"op": "be16", "args": [{"transform": {"op": "xor16", "args": [{"u64": 4660}, {"metadata": "src_port_u16"}]}}]}}]]}},
    {"type": "sudoku", "settings": {"password": "p", "customTables": ["xpxvvpvv"], "paddingMin": 1, "paddingMax": 2}}
  ],
  "udp": [
    {"type": "noise", "settings": {"reset": "60-120", "noise": [{"rand": "10-20", "randRange": "48-57", "delay": "1-2"}]}},
    {"type": "xdns", "settings": {
      "domains": [{"names": ["t.example.com"], "lenLimit": 200, "labelLimit": 60, "types": [16, 28], "edns0": 4096}],
      "resolvers": [{"addrs": ["udp://1.1.1.1:53", "tcp://8.8.8.8"]}], "extraPoll": 1}}
  ]
}`
	var o Option
	require.NoError(t, json.Unmarshal([]byte(doc), &o))
	fm, err := o.Parse()
	require.NoError(t, err)
	require.True(t, fm.HasTCP() && fm.HasUDP())
	require.NoError(t, fm.CheckClient())

	o = nil
	require.NoError(t, json.Unmarshal([]byte(`{"udp": [{"type": "udphop", "settings": {"mode": "perConnRemote", "remoteIPs": ["10.0.0.0/24"], "remotePorts": 443}}]}`), &o))
	_, err = o.Parse()
	require.NoError(t, err)
}

// Nothing is skipped in silence: every error names what it is about.
func TestRefuses(t *testing.T) {
	for doc, want := range map[string]string{
		`{tpc: []}`:                             `unknown option "tpc"`,
		`{quicParams: {congestion: bbr}}`:       "quic-params is not supported",
		`{tcp: {type: sudoku}}`:                 "finalmask.tcp: want a list",
		`{tcp: [sudoku]}`:                       "finalmask.tcp[0]: want a map",
		`{tcp: [{packets: tlshello}]}`:          "finalmask.tcp[0]: type is missing",
		`{tcp: [{type: sudoku}, {type: nope}]}`: `finalmask.tcp[1] (nope): "nope" is not a tcp mask`,
		`{tcp: [{type: noise}]}`:                `"noise" is not a tcp mask`,
		`{udp: [{type: fragment}]}`:             `"fragment" is not a udp mask`,

		`{tcp: [{type: fragment, length: 10, max-splits: 3}]}`:                                          `finalmask.tcp[0] (fragment): unknown option "max-splits"`,
		`{tcp: [{type: fragment, settings: {length: 10, delai: 3}}]}`:                                   `unknown option "delai"`,
		`{tcp: [{type: fragment, length: 10, settings: {}}]}`:                                           "not both",
		`{tcp: [{type: fragment, settings: x}]}`:                                                        "settings: want a map",
		`{tcp: [{type: fragment, length: [1]}]}`:                                                        "fragment).length: want a number or a range",
		`{tcp: [{type: fragment, length: 10, lengths: 5}]}`:                                             "lengths: want a list",
		`{tcp: [{type: fragment, packets: 0-1, length: 1}]}`:                                            "packets",
		`{tcp: [{type: fragment, maxSplit: 1, max-split: 2, length: 1}]}`:                               `"max-split" is set twice`,
		`{tcp: [{type: header-custom, clients: [[{rand: 1, captur: x}]]}]}`:                             `clients[0][0]: unknown option "captur"`,
		`{tcp: [{type: header-custom, clients: [[{transform: {op: be16, arg: []}}]]}]}`:                 `transform: unknown option "arg"`,
		`{tcp: [{type: sudoku, custom-table: abc}]}`:                                                    "finalmask.tcp[0] (sudoku)",
		`{udp: [{type: noise, script: x.lua}]}`:                                                         `unknown option "script"`,
		`{udp: [{type: udphop, mode: intervalLocal, interval: 1}]}`:                                     "finalmask.udp[0] (udphop): interval",
		`{udp: [{type: udphop, mode: intervalRemote, remote-ports: 1-70000}]}`:                          "invalid port range",
		`{udp: [{type: xdns, domains: [{name: t.example.com}]}]}`:                                       `domains[0]: unknown option "name"`,
		`{udp: [{type: xdns, domains: [{names: [a.b]}], resolvers: [{addrs: [1.1.1.1], worker: 2}]}]}`:  `resolvers[0]: unknown option "worker"`,
		`{udp: [{type: xdns, resolvers: ["t.example.com:txt+udp://1.1.1.1:53"]}]}`:                      "the compact form",
		`{udp: [{type: xdns, settings: {domain: t.example.com}}]}`:                                      "the compact form",
		`{udp: [{type: xdns, domains: [{names: [t.example.com]}]}, {type: noise, noise: [{rand: 1}]}]}`: "finalmask.udp[0]: this mask opens the network itself",
		`{udp: [{type: sudoku}, {type: udphop, mode: intervalLocal}]}`:                                  "finalmask.udp[0]: this mask makes a QUIC packet longer",
		`{tcp: [{type: sudoku}, {type: fragment, packets: tlshello, length: 10}]}`:                      "must be the first entry",
		`{udp: [{type: mkcp-legacy}]}`:                                                                  "mKCP",
		`{udp: [{type: salamander, password: x}]}`:                                                      "obfs: salamander",
		`{udp: [{type: xicmp, ips: [10.0.0.1]}]}`:                                                       "ICMP sockets",
		`{udp: [{type: realm}]}`:                                                                        "not supported",
		`{udp: [{type: turn}]}`:                                                                         "not supported",
		`{tcp: [{type: xmc, password: p}]}`:                                                             "not supported",
	} {
		_, _, err := parse(t, doc)
		require.ErrorContains(t, err, want, doc)
	}

	o := Option{"tcp": make([]any, maxMasks+1)}
	_, err := o.Parse()
	require.ErrorContains(t, err, "at most 16")
}
