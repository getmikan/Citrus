package custom

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	maxValue     = 1 << 16 // bytes of one item, variable or intermediate value
	maxTCPBytes  = 1 << 20 // bytes of one TCP sequence
	maxUDPHeader = 2048    // bytes of a UDP header; a QUIC packet has to fit beside it
	maxItems     = 256     // items of a sequence, arguments of a transform
	maxSequences = 64
	maxDepth     = 16 // transforms in transforms
)

// checker finds, when the config is read, what would otherwise fail in the
// middle of a connection: unknown operations, variables and metadata,
// arguments of the wrong kind, sizes out of bounds. It walks the items in the
// order they run and knows the size of every variable captured so far.
type checker struct {
	sizes    map[string]int
	metadata bool // the last expression read metadata
	dynamic  bool // the last expression read metadata or a variable
}

func newChecker() *checker { return &checker{sizes: make(map[string]int)} }

var metadataNames = map[string]bool{
	"local_port": true, "remote_port": true, "src_port_u16": true, "dst_port_u16": true,
	"local_ip4_u32": true, "remote_ip4_u32": true, "src_ip4_u32": true, "dst_ip4_u32": true,
}

type valueKind byte

const (
	bytesValue valueKind = iota
	numberValue
)

func (k valueKind) String() string {
	if k == numberValue {
		return "a number"
	}
	return "bytes"
}

// signature is what an operation takes and gives; size is its fixed length
// when it gives bytes.
type signature struct {
	args   []valueKind
	result valueKind
	size   int
}

var (
	twoNumbers = []valueKind{numberValue, numberValue}
	oneNumber  = []valueKind{numberValue}
	operations = map[string]signature{
		"concat":   {},
		"slice":    {args: []valueKind{bytesValue, numberValue, numberValue}},
		"truncate": {args: []valueKind{bytesValue, numberValue}},
		"pad":      {args: []valueKind{bytesValue, numberValue, bytesValue}},
		"be16":     {args: oneNumber, size: 2},
		"be32":     {args: oneNumber, size: 4},
		"le16":     {args: oneNumber, size: 2},
		"le32":     {args: oneNumber, size: 4},
		"le64":     {args: oneNumber, size: 8},
		"xor16":    {args: twoNumbers, result: numberValue},
		"xor32":    {args: twoNumbers, result: numberValue},
		"add":      {args: twoNumbers, result: numberValue},
		"sub":      {args: twoNumbers, result: numberValue},
		"and":      {args: twoNumbers, result: numberValue},
		"or":       {args: twoNumbers, result: numberValue},
		"shl":      {args: twoNumbers, result: numberValue},
		"shr":      {args: twoNumbers, result: numberValue},
	}
)

func names[V any](m map[string]V) string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func (c *checker) variable(name string) (int, error) {
	size, ok := c.sizes[name]
	if !ok {
		return 0, fmt.Errorf("reuse: nothing was captured as %q before it", name)
	}
	c.dynamic = true
	return size, nil
}

func (c *checker) arg(arg *ExprArg, depth int) (valueKind, int, error) {
	switch {
	case arg.Bytes != nil:
		return bytesValue, len(arg.Bytes), nil
	case arg.U64 != nil:
		return numberValue, 0, nil
	case arg.Var != "":
		size, err := c.variable(arg.Var)
		return bytesValue, size, err
	case arg.Metadata != "":
		if !metadataNames[arg.Metadata] {
			return 0, 0, fmt.Errorf("unknown metadata %q, want one of %s", arg.Metadata, names(metadataNames))
		}
		c.metadata, c.dynamic = true, true
		return numberValue, 0, nil
	default:
		return c.expr(arg.Expr, depth+1)
	}
}

func (c *checker) expr(expr *Expr, depth int) (valueKind, int, error) {
	fail := func(format string, args ...any) (valueKind, int, error) {
		return 0, 0, fmt.Errorf("transform "+expr.Op+": "+format, args...)
	}
	op, ok := operations[expr.Op]
	if !ok {
		return 0, 0, fmt.Errorf("unknown transform op %q, want one of %s", expr.Op, names(operations))
	}
	if depth > maxDepth {
		return fail("transforms are nested deeper than %d", maxDepth)
	}
	if len(expr.Args) > maxItems {
		return fail("%d args, at most %d are allowed", len(expr.Args), maxItems)
	}
	if op.args != nil && len(expr.Args) != len(op.args) {
		return fail("want %d args, got %d", len(op.args), len(expr.Args))
	}
	total := 0
	argSizes := make([]int, len(expr.Args))
	for i, arg := range expr.Args {
		kind, size, err := c.arg(arg, depth)
		if err != nil {
			return 0, 0, err
		}
		want := bytesValue
		if op.args != nil {
			want = op.args[i]
		}
		if kind != want {
			return fail("arg %d must be %s, got %s", i, want, kind)
		}
		argSizes[i] = size
		total += size
	}

	size := op.size
	// The length of these is part of the config, never computed: the peer has
	// to know how much to read.
	length := func(i int) (int, error) {
		n := expr.Args[i].U64
		if n == nil {
			return 0, fmt.Errorf("transform %s: arg %d must be a literal u64", expr.Op, i)
		}
		if *n > maxValue {
			return 0, fmt.Errorf("transform %s: length %d is more than %d", expr.Op, *n, maxValue)
		}
		return int(*n), nil
	}
	var err error
	switch expr.Op {
	case "concat":
		size = total
	case "slice":
		if size, err = length(2); err != nil {
			return 0, 0, err
		}
		if size > argSizes[0] {
			return fail("%d bytes of a value of %d", size, argSizes[0])
		}
	case "truncate":
		if size, err = length(1); err != nil {
			return 0, 0, err
		}
		if size > argSizes[0] {
			return fail("%d bytes of a value of %d", size, argSizes[0])
		}
	case "pad":
		if size, err = length(1); err != nil {
			return 0, 0, err
		}
		if size < argSizes[0] {
			return fail("target %d is shorter than the value of %d bytes", size, argSizes[0])
		}
		if argSizes[2] == 0 {
			return fail("fill must not be empty")
		}
	}
	if size > maxValue {
		return fail("gives %d bytes, at most %d are allowed", size, maxValue)
	}
	return op.result, size, nil
}

// item returns the size of an item and remembers what it captures.
func (c *checker) item(item *UDPItem) (int, error) {
	size := 0
	switch {
	case item.Rand < 0 || item.Rand > maxValue:
		return 0, fmt.Errorf("rand: %d is not between 1 and %d", item.Rand, maxValue)
	case item.Rand > 0:
		size = int(item.Rand)
	case len(item.Packet) > maxValue:
		return 0, fmt.Errorf("packet: %d bytes, at most %d are allowed", len(item.Packet), maxValue)
	case len(item.Packet) > 0:
		size = len(item.Packet)
	case item.Var != "":
		var err error
		if size, err = c.variable(item.Var); err != nil {
			return 0, err
		}
	case item.Expr != nil:
		c.dynamic = false
		kind, exprSize, err := c.expr(item.Expr, 1)
		if err != nil {
			return 0, err
		}
		if kind != bytesValue {
			return 0, fmt.Errorf("transform %s gives a number, wrap it in be16, be32, le16, le32 or le64", item.Expr.Op)
		}
		if !c.dynamic {
			// Nothing in it changes, so an overflow now is one forever.
			if _, err = evaluateExpr(item.Expr, newEvalContext()); err != nil {
				return 0, fmt.Errorf("transform %s: %w", item.Expr.Op, err)
			}
		}
		size = exprSize
	}
	if item.Save != "" {
		c.sizes[item.Save] = size
	}
	return size, nil
}

func (c *checker) tcp(name string, i int, sequence *TCPSequence) error {
	if len(sequence.Sequence) > maxItems {
		return fmt.Errorf("%s[%d]: %d items, at most %d are allowed", name, i, len(sequence.Sequence), maxItems)
	}
	total := 0
	for j, item := range sequence.Sequence {
		size, err := c.item(&UDPItem{Rand: item.Rand, Packet: item.Packet, Save: item.Save, Var: item.Var, Expr: item.Expr})
		if err != nil {
			return fmt.Errorf("%s[%d][%d]: %w", name, i, j, err)
		}
		total += size
	}
	if total > maxTCPBytes {
		return fmt.Errorf("%s[%d]: %d bytes, at most %d are allowed", name, i, total, maxTCPBytes)
	}
	return nil
}

// check follows the exchange: clients[0], servers[0], clients[1], ...
func (c *TCPConfig) check() error {
	if len(c.Clients) == 0 && len(c.Servers) == 0 {
		return errors.New("clients and servers are both empty")
	}
	for _, list := range [][]*TCPSequence{c.Clients, c.Servers} {
		if len(list) > maxSequences {
			return fmt.Errorf("%d sequences, at most %d are allowed", len(list), maxSequences)
		}
	}
	if len(c.Errors) > len(c.Clients) {
		return fmt.Errorf("errors: %d sequences for %d clients, errors[i] answers a wrong clients[i]", len(c.Errors), len(c.Clients))
	}
	vars := newChecker()
	for i := 0; i < len(c.Clients) || i < len(c.Servers); i++ {
		if i < len(c.Clients) {
			if err := vars.tcp("clients", i, c.Clients[i]); err != nil {
				return err
			}
		}
		if i < len(c.Errors) {
			// What an error captures is gone with the connection.
			branch := newChecker()
			for name, size := range vars.sizes {
				branch.sizes[name] = size
			}
			if err := branch.tcp("errors", i, c.Errors[i]); err != nil {
				return err
			}
		}
		if i < len(c.Servers) {
			if err := vars.tcp("servers", i, c.Servers[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

// udpSizes is what check learned about the two headers of a UDP mask.
type udpSizes struct {
	client, server     int
	clientMeta, srvMet bool // the header reads metadata
}

// checkUDP measures the headers. The server header may reuse what the client
// one captured.
func checkUDP(client, server []*UDPItem) (sizes udpSizes, err error) {
	vars := newChecker()
	measure := func(name string, items []*UDPItem) (int, bool, error) {
		vars.metadata = false
		if len(items) > maxItems {
			return 0, false, fmt.Errorf("%s: %d items, at most %d are allowed", name, len(items), maxItems)
		}
		total := 0
		for i, item := range items {
			size, err := vars.item(item)
			if err != nil {
				return 0, false, fmt.Errorf("%s[%d]: %w", name, i, err)
			}
			total += size
		}
		if total > maxUDPHeader {
			return 0, false, fmt.Errorf("%s: %d bytes, at most %d are allowed", name, total, maxUDPHeader)
		}
		return total, vars.metadata, nil
	}
	if sizes.client, sizes.clientMeta, err = measure("client", client); err != nil {
		return
	}
	sizes.server, sizes.srvMet, err = measure("server", server)
	return
}

// The receiver of a header compares it without knowing the addresses its
// sender saw, so a transform of metadata there never matches: Xray drops
// every such packet, here it is an error.
func (s udpSizes) checkSide(isClient bool) error {
	const advice = "%s: metadata belongs to the side that sends the header; here expect the bytes with rand"
	if isClient && s.srvMet {
		return fmt.Errorf(advice, "server")
	}
	if !isClient && s.clientMeta {
		return fmt.Errorf(advice, "client")
	}
	return nil
}

func checkUDPSide(client, server []*UDPItem, isClient bool) error {
	sizes, err := checkUDP(client, server)
	if err != nil {
		return err
	}
	return sizes.checkSide(isClient)
}

func (c *UDPConfig) CheckClient() error { return checkUDPSide(c.Client, c.Server, true) }

func (c *UDPConfig) CheckServer() error { return checkUDPSide(c.Client, c.Server, false) }

func (c *UDPStandaloneConfig) CheckClient() error { return checkUDPSide(c.Client, c.Server, true) }

func (c *UDPStandaloneConfig) CheckServer() error { return checkUDPSide(c.Client, c.Server, false) }
