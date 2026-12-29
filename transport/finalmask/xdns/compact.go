package xdns

import "errors"

// ErrCompact is the answer to the first spelling of xdns, a list of strings
// such as "t.example.com:txt+udp://1.1.1.1:53" (Xray-core v26.1.31 to
// v26.9.9). It is another protocol on the wire: a datagram has to fit into
// one query, at most 223 bytes. That was made for mKCP; a QUIC handshake
// starts with 1200 bytes, so here nothing could ever go through it.
var ErrCompact = errors.New(`the compact form "domain:method+udp://server" is the xdns of Xray before v26.9.30, whose packets of at most 223 bytes cannot carry QUIC; write domains: [{names: [t.example.com], edns0: 4096}] and resolvers: [{addrs: ["udp://1.1.1.1:53"]}], and use a current xdns on the server`)

// IsCompact reports whether the settings are written in that form.
func IsCompact(settings map[string]any) bool {
	if _, ok := settings["domain"].(string); ok {
		return true
	}
	for _, key := range []string{"domains", "resolvers"} {
		switch list := settings[key].(type) {
		case string:
			return true
		case []any:
			for _, entry := range list {
				if _, ok := entry.(string); ok {
					return true
				}
			}
		}
	}
	return false
}
