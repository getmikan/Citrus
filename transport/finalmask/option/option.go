// Package option reads the finalmask block of a proxy or a listener into its
// chains of masks.
package option

import (
	"encoding"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/transport/finalmask"
	"github.com/metacubex/mihomo/transport/finalmask/custom"
	"github.com/metacubex/mihomo/transport/finalmask/fragment"
	"github.com/metacubex/mihomo/transport/finalmask/noise"
	"github.com/metacubex/mihomo/transport/finalmask/sudoku"
	"github.com/metacubex/mihomo/transport/finalmask/udphop"
	"github.com/metacubex/mihomo/transport/finalmask/xdns"
)

// maxMasks is the most masks one chain takes.
const maxMasks = 16

// Option is the finalmask block of a vless or trojan proxy or listener, as
// streamSettings.finalmask of Xray-core: tcp masks wrap the stream under
// TLS, udp masks the QUIC packets of xhttp over HTTP/3. An entry has a type
// and the settings of the mask, beside it or, as in Xray, under settings. The
// first entry is the outermost mask, the last one is what the network sees.
//
// It is the block as written, not a struct: the decoders of proxies and
// listeners skip keys they do not know, and a mask that is left out in
// silence is worse than an error. Parse reads it and names what it does not
// know.
type Option map[string]any

// refused are the masks and keys of Xray that Citrus knows and has no use
// for, with the reason.
var refused = map[string]string{
	"mkcp-legacy":    "it is the header and seed of mKCP, which Citrus does not have; header-custom writes headers of any kind",
	"salamander":     "for hysteria2 use obfs: salamander",
	"realm":          "it is not supported",
	"turn":           "it is not supported",
	"xicmp":          "it is not supported: its ICMP sockets would go past interface-name, routing-mark and the TUN",
	"xmc":            "it is not supported",
	"filter":         "filter the sources with rules",
	"proxy-protocol": "use proxy-protocol of the listener",
}

var decoder = structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})

// normalize writes maps as map[string]any and their keys, at every depth, the
// way the options are tagged: the lowerCamelCase of Xray's JSON (maxSplit)
// and its older custom_table in kebab case. So a block copied from an Xray
// config reads as it is.
func normalize(path string, v any) (any, error) {
	add := func(out map[string]any, k string, item any) error {
		key := kebab(k)
		if _, twice := out[key]; twice {
			return fmt.Errorf("%s: %q is set twice", path, key)
		}
		item, err := normalize(path+"."+key, item)
		out[key] = item
		return err
	}
	switch v := v.(type) {
	case Option:
		return normalize(path, map[string]any(v))
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if err := add(out, k, item); err != nil {
				return nil, err
			}
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if err := add(out, fmt.Sprint(k), item); err != nil {
				return nil, err
			}
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			var err error
			if out[i], err = normalize(fmt.Sprintf("%s[%d]", path, i), item); err != nil {
				return nil, err
			}
		}
		return out, nil
	case float64:
		// a whole number out of JSON
		if n := int64(v); float64(n) == v {
			return n, nil
		}
	}
	return v, nil
}

func kebab(k string) string {
	var b strings.Builder
	for i, r := range k {
		switch {
		case r == '_':
			b.WriteByte('-')
		case r >= 'A' && r <= 'Z':
			if i > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r + 'a' - 'A')
		default:
			b.WriteRune(r)
		}
	}
	// IPs in Xray's remoteIPs is one word.
	return strings.ReplaceAll(b.String(), "-i-ps", "-ips")
}

var textUnmarshaler = reflect.TypeOf((*encoding.TextUnmarshaler)(nil)).Elem()

// checkKeys refuses the keys of v that decoding it into a t would skip.
func checkKeys(path string, v any, t reflect.Type) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(textUnmarshaler) {
		switch v.(type) {
		case map[string]any, []any:
			return fmt.Errorf("%s: want a number or a range such as 10-20", path)
		}
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			if v == nil {
				return nil
			}
			return fmt.Errorf("%s: want a map, got %T", path, v)
		}
		fields := make(map[string]reflect.Type, t.NumField())
		names := make([]string, 0, t.NumField())
		for i := 0; i < t.NumField(); i++ {
			name, _, _ := strings.Cut(t.Field(i).Tag.Get("proxy"), ",")
			fields[name] = t.Field(i).Type
			names = append(names, name)
		}
		for _, key := range sortedKeys(m) {
			field, known := fields[key]
			if !known {
				return fmt.Errorf("%s: unknown option %q, want one of %s", path, key, strings.Join(names, ", "))
			}
			if err := checkKeys(path+"."+key, m[key], field); err != nil {
				return err
			}
		}
	case reflect.Slice:
		list, ok := v.([]any)
		if !ok {
			if v == nil {
				return nil
			}
			return fmt.Errorf("%s: want a list, got %T", path, v)
		}
		for i := range list {
			if err := checkKeys(fmt.Sprintf("%s[%d]", path, i), list[i], t.Elem()); err != nil {
				return err
			}
		}
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// entry splits an entry of a chain into its type and settings.
func entry(path string, v any) (string, map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return "", nil, fmt.Errorf("%s: want a map with a type, got %T", path, v)
	}
	typ, _ := m["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		return "", nil, fmt.Errorf("%s: type is missing", path)
	}
	settings := make(map[string]any, len(m))
	for k, item := range m {
		if k != "type" {
			settings[k] = item
		}
	}
	if nested, ok := settings["settings"]; ok {
		if len(settings) > 1 {
			return "", nil, fmt.Errorf("%s: write the options of %s under settings or beside type, not both", path, typ)
		}
		switch nested := nested.(type) {
		case map[string]any:
			settings = nested
		case nil:
			settings = nil
		default:
			return "", nil, fmt.Errorf("%s.settings: want a map, got %T", path, nested)
		}
	}
	return typ, settings, nil
}

// build decodes settings into an O and builds the mask from it.
func build[O any, M any](path string, settings map[string]any, create func(O) (M, error)) (M, error) {
	var o O
	var none M
	if err := checkKeys(path, settings, reflect.TypeOf(o)); err != nil {
		return none, err
	}
	if len(settings) > 0 {
		if err := decoder.Decode(settings, &o); err != nil {
			return none, fmt.Errorf("%s: %w", path, err)
		}
	}
	mask, err := create(o)
	if err != nil {
		return none, fmt.Errorf("%s: %w", path, err)
	}
	return mask, nil
}

func unknown(path, kind, typ, want string) error {
	if reason, ok := refused[typ]; ok {
		return fmt.Errorf("%s: mask %q: %s", path, typ, reason)
	}
	return fmt.Errorf("%s: %q is not a %s mask, want one of %s", path, typ, kind, want)
}

func tcpMask(path string, v any) (finalmask.TCPMask, error) {
	typ, settings, err := entry(path, v)
	if err != nil {
		return nil, err
	}
	path += " (" + typ + ")"
	switch typ {
	case "fragment":
		return build(path, settings, func(o fragment.Option) (finalmask.TCPMask, error) { return wrap[finalmask.TCPMask](fragment.New(o)) })
	case "header-custom":
		return build(path, settings, func(o custom.TCPOption) (finalmask.TCPMask, error) { return wrap[finalmask.TCPMask](custom.NewTCP(o)) })
	case "sudoku":
		return build(path, settings, func(o sudoku.Config) (finalmask.TCPMask, error) { return wrap[finalmask.TCPMask](sudoku.New(o)) })
	}
	return nil, unknown(path, "tcp", typ, "fragment, header-custom, sudoku")
}

func udpMask(path string, v any) (finalmask.UDPMask, error) {
	typ, settings, err := entry(path, v)
	if err != nil {
		return nil, err
	}
	path += " (" + typ + ")"
	switch typ {
	case "noise":
		return build(path, settings, func(o noise.Option) (finalmask.UDPMask, error) { return wrap[finalmask.UDPMask](noise.New(o)) })
	case "header-custom":
		return build(path, settings, custom.NewUDP)
	case "sudoku":
		return build(path, settings, func(o sudoku.Config) (finalmask.UDPMask, error) { return wrap[finalmask.UDPMask](sudoku.New(o)) })
	case "udphop":
		return build(path, settings, func(o udphop.Option) (finalmask.UDPMask, error) { return wrap[finalmask.UDPMask](udphop.New(o)) })
	case "xdns":
		if xdns.IsCompact(settings) {
			return nil, fmt.Errorf("%s: %w", path, xdns.ErrCompact)
		}
		return build(path, settings, func(o xdns.Option) (finalmask.UDPMask, error) { return wrap[finalmask.UDPMask](xdns.New(o)) })
	}
	return nil, unknown(path, "udp", typ, "noise, header-custom, sudoku, udphop, xdns")
}

// wrap keeps a nil *T out of the interface when err is set.
func wrap[M any](mask any, err error) (M, error) {
	if err != nil {
		var none M
		return none, err
	}
	return mask.(M), nil
}

func chain[M any](path string, v any, mask func(string, any) (M, error)) ([]M, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s: want a list of masks, got %T", path, v)
	}
	if len(list) > maxMasks {
		return nil, fmt.Errorf("%s: %d masks, at most %d are allowed", path, len(list), maxMasks)
	}
	out := make([]M, 0, len(list))
	for i := range list {
		m, err := mask(fmt.Sprintf("%s[%d]", path, i), list[i])
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// Parse builds the chains; nil without an error when the block is absent or
// empty.
func (o Option) Parse() (*finalmask.FinalMask, error) {
	if len(o) == 0 {
		return nil, nil
	}
	v, err := normalize("finalmask", o)
	if err != nil {
		return nil, err
	}
	block := v.(map[string]any)
	for _, key := range sortedKeys(block) {
		switch key {
		case "tcp", "udp":
		case "quic-params":
			return nil, errors.New("finalmask.quic-params is not supported")
		default:
			return nil, fmt.Errorf("finalmask: unknown option %q, want tcp or udp", key)
		}
	}
	tcp, err := chain("finalmask.tcp", block["tcp"], tcpMask)
	if err != nil {
		return nil, err
	}
	udp, err := chain("finalmask.udp", block["udp"], udpMask)
	if err != nil {
		return nil, err
	}
	if len(tcp) == 0 && len(udp) == 0 {
		return nil, nil
	}
	return finalmask.New(tcp, udp)
}
