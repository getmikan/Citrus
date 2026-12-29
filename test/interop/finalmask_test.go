//go:build interop

package interop

import (
	"encoding/json"
	"strconv"
	"testing"
)

// --- finalmask between Citrus and Xray, both directions ---
//
// Citrus reads the block as Xray writes it, so both sides of a case get the
// same JSON. Xray calls it streamSettings.finalmask.

var finalMaskTCP = map[string]string{
	"fragment-tlshello": `{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "20-60", "delay": "0-1"}}]}`,
	"fragment-segments": `{"tcp": [{"type": "fragment", "settings": {"packets": "1-3", "lengths": ["5-10", "100-200"], "delays": ["1-2", "0"], "maxSplit": "5-10"}}]}`,
	"header-custom": `{"tcp": [{"type": "header-custom", "settings": {
		"clients": [[{"type": "str", "packet": "GET /api HTTP/1.1\r\nX-Nonce: "}, {"rand": 8, "randRange": "97-122", "capture": "nonce"}, {"type": "str", "packet": "\r\n\r\n"}]],
		"servers": [[{"type": "str", "packet": "HTTP/1.1 101 Switching Protocols\r\nX-Nonce: "}, {"reuse": "nonce"},
			{"transform": {"op": "slice", "args": [{"reuse": "nonce"}, {"u64": 1}, {"u64": 2}]}},
			{"transform": {"op": "be16", "args": [{"transform": {"op": "xor16", "args": [{"u64": 4660}, {"u64": 65535}]}}]}}]],
		"errors": [[{"type": "str", "packet": "HTTP/1.1 404 Not Found\r\n\r\n"}]]}}]}`,
	"sudoku-entropy": `{"tcp": [{"type": "sudoku", "settings": {"password": "p", "customTables": ["xpxvvpvv", "vxpvxvvp"], "paddingMin": 10, "paddingMax": 30}}]}`,
	"sudoku-ascii":   `{"tcp": [{"type": "sudoku", "settings": {"password": "p", "ascii": "prefer_ascii"}}]}`,
	"chain":          finalMaskChain,
}

const finalMaskChain = `{"tcp": [
	{"type": "header-custom", "settings": {"clients": [[{"rand": 8}]], "servers": [[{"rand": 8}]]}},
	{"type": "sudoku", "settings": {"password": "chain"}},
	{"type": "fragment", "settings": {"packets": "1-2", "length": "10-20"}}]}`

var finalMaskUDP = map[string]string{
	"noise": `{"udp": [{"type": "noise", "settings": {"reset": "30", "noise": [
		{"type": "exp", "packet": "<b 0d0a0d0a> <t> <r 24>", "delay": "1-2"}, {"rand": "40-60"}]}}]}`,
	"header-custom-prefix": `{"udp": [{"type": "header-custom", "settings": {
		"client": [{"type": "hex", "packet": "c0"}, {"rand": 3}], "server": [{"type": "hex", "packet": "c1"}, {"rand": 1}]}}]}`,
	"header-custom-standalone": `{"udp": [{"type": "header-custom", "settings": {"mode": "standalone",
		"client": [{"packet": [0, 1, 0, 0]}, {"rand": 12, "capture": "txid"}], "server": [{"packet": [1, 1, 0, 0]}, {"reuse": "txid"}]}}]}`,
	"sudoku": `{"udp": [{"type": "sudoku", "settings": {"password": "p", "paddingMin": 10, "paddingMax": 30}}]}`,
	"chain": `{"udp": [{"type": "noise", "settings": {"noise": [{"rand": "10-20"}]}},
		{"type": "header-custom", "settings": {"client": [{"rand": 4}], "server": [{"rand": 4}]}},
		{"type": "sudoku", "settings": {"password": "p"}}]}`,
	"xdns-txt": `{"udp": [{"type": "xdns", "settings": {"domains": [{"names": ["t.interop.test"], "types": [16], "edns0": 4096}]}}]}`,
	"xdns-mixed": `{"udp": [{"type": "header-custom", "settings": {"client": [{"rand": 4}], "server": [{"rand": 4}]}}, {"type": "xdns", "settings": {"domains": [
		{"names": ["a.interop.test", "b.interop.test"], "types": [5, 28, 16], "edns0": 4096}]}}]}`,
}

func finalMaskBlock(t *testing.T, block string) obj {
	t.Helper()
	var o obj
	if err := json.Unmarshal([]byte(block), &o); err != nil {
		t.Fatalf("%v\n%s", err, block)
	}
	return o
}

// finalMaskClient is block as the client writes it: xdns needs the address of
// the DNS server, here the masked server itself.
func finalMaskClient(t *testing.T, block, server string) obj {
	t.Helper()
	o := finalMaskBlock(t, block)
	masks, _ := o["udp"].([]any)
	for _, m := range masks {
		if m := m.(obj); m["type"] == "xdns" {
			settings := m["settings"].(obj)
			settings["resolvers"], settings["extraPoll"] = []obj{{"addrs": []string{"udp://" + server}}}, 1
		}
	}
	return o
}

// finalMaskTransport is one way to run a connection under the masks, written
// for all four ends.
type finalMaskTransport struct {
	name       string
	udp        bool
	xrayStream obj // both ends of Xray, without security
	listener   obj // Citrus
	proxy      obj // Citrus
	alpn       []string
	flow       string
	reality    bool
	trojan     bool
}

var finalMaskTransports = []finalMaskTransport{
	{name: "raw", xrayStream: obj{"network": "raw"}, proxy: obj{"network": "tcp"}},
	{name: "vision", xrayStream: obj{"network": "raw"}, proxy: obj{"network": "tcp"}, flow: "xtls-rprx-vision"},
	{name: "ws", xrayStream: obj{"network": "ws", "wsSettings": obj{"path": "/ws"}}, listener: obj{"ws-path": "/ws"},
		proxy: obj{"network": "ws", "ws-opts": obj{"path": "/ws"}}},
	{name: "grpc", xrayStream: obj{"network": "grpc", "grpcSettings": obj{"serviceName": "g"}}, listener: obj{"grpc-service-name": "g"},
		proxy: obj{"network": "grpc", "grpc-opts": obj{"grpc-service-name": "g"}}, alpn: []string{"h2"}},
	{name: "xhttp", xrayStream: obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xh"}}, listener: obj{"xhttp-config": obj{"path": "/xh"}},
		proxy: obj{"network": "xhttp", "xhttp-opts": obj{"path": "/xh"}}, alpn: []string{"h2"}},
	{name: "trojan", xrayStream: obj{"network": "raw"}, proxy: obj{"network": "tcp"}, trojan: true},
	{name: "reality", xrayStream: obj{"network": "raw"}, proxy: obj{"network": "tcp"}, flow: "xtls-rprx-vision", reality: true},
}

var finalMaskH3 = finalMaskTransport{name: "h3", udp: true, alpn: []string{"h3"},
	xrayStream: obj{"network": "xhttp", "xhttpSettings": obj{"path": "/xh"}},
	listener:   obj{"xhttp-config": obj{"path": "/xh"}, "alpn": []string{"h3"}},
	proxy:      obj{"network": "xhttp", "xhttp-opts": obj{"path": "/xh"}}}

type finalMaskCase struct {
	finalMaskTransport
	id   string
	keys x25519Keys
}

func newFinalMaskCase(t *testing.T, tr finalMaskTransport) finalMaskCase {
	c := finalMaskCase{finalMaskTransport: tr, id: genUUID(t)}
	if tr.reality {
		c.keys = genX25519(t)
	}
	return c
}

// xrayServer starts Xray with the masks of block, nil for none.
func (c finalMaskCase) xrayServer(t *testing.T, block obj) int {
	port := freePort(t)
	stream := merge(c.xrayStream)
	if c.reality {
		stream["security"], stream["realitySettings"] = "reality", obj{
			"target": targetAddr, "serverNames": []string{realitySNI},
			"privateKey": c.keys.priv, "shortIds": []string{shortID},
		}
	} else {
		dir := caseDir(t, "xray-server")
		tls := obj{"certificates": []obj{{"certificateFile": writeFile(t, dir, "cert.pem", tlsCertPEM), "keyFile": writeFile(t, dir, "key.pem", tlsKeyPEM)}}}
		if c.alpn != nil {
			tls["alpn"] = c.alpn
		}
		stream["security"], stream["tlsSettings"] = "tls", tls
	}
	if block != nil {
		stream["finalmask"] = block
	}
	in := obj{"listen": "127.0.0.1", "port": port, "protocol": "vless", "streamSettings": stream,
		"settings": obj{"clients": []obj{{"id": c.id, "flow": c.flow}}, "decryption": "none"}}
	if c.trojan {
		in["protocol"], in["settings"] = "trojan", obj{"clients": []obj{{"password": c.id}}}
	}
	cfg := obj{"log": xrayLog(), "inbounds": []obj{in}, "outbounds": []obj{xrayFreedom()}}
	if c.udp {
		startXrayUDP(t, "xray-server", cfg, port)
	} else {
		startXray(t, "xray-server", cfg, port)
	}
	return port
}

func (c finalMaskCase) xrayClient(t *testing.T, server int, block obj) int {
	port := freePort(t)
	stream := merge(c.xrayStream)
	if c.reality {
		stream["security"], stream["realitySettings"] = "reality", obj{
			"fingerprint": "chrome", "serverName": realitySNI, "password": c.keys.pub, "shortId": shortID,
		}
	} else {
		tls := obj{"serverName": realitySNI, "pinnedPeerCertSha256": tlsCertSHA256}
		if c.alpn != nil {
			tls["alpn"] = c.alpn
		}
		stream["security"], stream["tlsSettings"] = "tls", tls
	}
	if block != nil {
		stream["finalmask"] = block
	}
	// the flat form: Xray v26.12.22 no longer reads vnext and servers
	out := obj{"protocol": "vless", "streamSettings": stream, "settings": obj{"address": "127.0.0.1", "port": server,
		"id": c.id, "encryption": "none", "flow": c.flow}}
	if c.trojan {
		out["protocol"], out["settings"] = "trojan", obj{"address": "127.0.0.1", "port": server, "password": c.id}
	}
	startXray(t, "xray-client", obj{"log": xrayLog(), "inbounds": []obj{xraySocksIn(port)}, "outbounds": []obj{out}}, port)
	return port
}

func (c finalMaskCase) citrusServer(t *testing.T, block obj) int {
	port := freePort(t)
	listener := merge(c.listener, obj{"name": "in", "type": "vless", "listen": "127.0.0.1", "port": port,
		"users": []obj{{"username": "u", "uuid": c.id, "flow": c.flow}}})
	if c.trojan {
		listener["type"], listener["users"] = "trojan", []obj{{"username": "u", "password": c.id}}
	}
	if c.reality {
		listener["reality-config"] = obj{"dest": targetAddr, "private-key": c.keys.priv, "short-id": []string{shortID}, "server-names": []string{realitySNI}}
	} else {
		listener["certificate"], listener["private-key"] = string(tlsCertPEM), string(tlsKeyPEM)
	}
	if block != nil {
		listener["finalmask"] = block
	}
	if c.udp {
		startCitrusUDP(t, "citrus-server", citrusServer(listener), port)
	} else {
		startCitrus(t, "citrus-server", citrusServer(listener), port)
	}
	return port
}

func (c finalMaskCase) citrusClient(t *testing.T, server int, block obj) int {
	port := freePort(t)
	proxy := merge(c.proxy, obj{"type": "vless", "server": "127.0.0.1", "port": server, "uuid": c.id, "udp": false,
		"tls": true, "servername": realitySNI, "flow": c.flow})
	if c.trojan {
		proxy = merge(c.proxy, obj{"type": "trojan", "server": "127.0.0.1", "port": server, "password": c.id, "sni": realitySNI})
	}
	if c.reality {
		proxy["client-fingerprint"] = "chrome"
		proxy["reality-opts"] = obj{"public-key": c.keys.pub, "short-id": shortID}
	} else {
		proxy["fingerprint"] = tlsCertSHA256
	}
	if c.alpn != nil {
		proxy["alpn"] = c.alpn
	}
	if block != nil {
		proxy["finalmask"] = block
	}
	startCitrus(t, "citrus-client", citrusClient(port, proxy), port)
	return port
}

// eachFinalMask runs every TCP block over plain TLS, the chain over every
// transport, and every UDP block over HTTP/3.
func eachFinalMask(t *testing.T, run func(t *testing.T, c finalMaskCase, block string)) {
	needXray(t)
	for name, block := range finalMaskTCP {
		t.Run("raw/"+name, func(t *testing.T) { run(t, newFinalMaskCase(t, finalMaskTransports[0]), block) })
	}
	for _, tr := range finalMaskTransports[1:] {
		t.Run(tr.name+"/chain", func(t *testing.T) { run(t, newFinalMaskCase(t, tr), finalMaskChain) })
	}
	for name, block := range finalMaskUDP {
		t.Run("h3/"+name, func(t *testing.T) { run(t, newFinalMaskCase(t, finalMaskH3), block) })
	}
}

func TestCitrusClientXrayServerFinalMask(t *testing.T) {
	eachFinalMask(t, func(t *testing.T, c finalMaskCase, block string) {
		if c.reality {
			// Xray v26.12.22 panics on a REALITY inbound whose innermost or
			// outermost mask has no CloseWrite: fragment and header-custom.
			block = finalMaskTCP["sudoku-entropy"]
		}
		server := c.xrayServer(t, finalMaskBlock(t, block))
		checkTraffic(t, c.citrusClient(t, server, finalMaskClient(t, block, loopback(server))))
	})
	t.Run("mismatch", func(t *testing.T) {
		c := newFinalMaskCase(t, finalMaskTransports[0])
		checkBlocked(t, c.citrusClient(t, c.xrayServer(t, finalMaskBlock(t, finalMaskTCP["sudoku-ascii"])), nil))
	})
	t.Run("h3/udphop", func(t *testing.T) {
		c := newFinalMaskCase(t, finalMaskH3)
		server := c.xrayServer(t, nil)
		checkTraffic(t, c.citrusClient(t, server, obj{"udp": []obj{{"type": "udphop", "mode": "intervalLocal,intervalRemote", "remote-ports": server}}}))
	})
}

func TestXrayClientCitrusServerFinalMask(t *testing.T) {
	eachFinalMask(t, func(t *testing.T, c finalMaskCase, block string) {
		server := c.citrusServer(t, finalMaskBlock(t, block))
		checkTraffic(t, c.xrayClient(t, server, finalMaskClient(t, block, loopback(server))))
	})
	t.Run("mismatch", func(t *testing.T) {
		c := newFinalMaskCase(t, finalMaskTransports[0])
		checkBlocked(t, c.xrayClient(t, c.citrusServer(t, finalMaskBlock(t, finalMaskTCP["sudoku-ascii"])), nil))
	})
}

func loopback(port int) string { return "127.0.0.1:" + strconv.Itoa(port) }
