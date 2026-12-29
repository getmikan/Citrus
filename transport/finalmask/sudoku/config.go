// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

// Package sudoku is the "sudoku" finalmask of Xray-core: a pure appearance
// transform of the bytes on the wire, with no handshake of its own. On TCP
// the client's writes use the classic encoding and the server's the packed
// one; UDP datagrams use the classic one.
package sudoku

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/metacubex/mihomo/transport/finalmask"
)

// Config is the mask's settings, as written in the config.
type Config struct {
	Password string `proxy:"password,omitempty"`
	// ASCII: "prefer_entropy" (the default, also "entropy") or
	// "prefer_ascii" ("ascii").
	ASCII string `proxy:"ascii,omitempty"`
	// CustomTable is a bit layout of 8 letters: 2 x, 2 p, 4 v (entropy mode
	// only); CustomTables rotates several.
	CustomTable  string   `proxy:"custom-table,omitempty"`
	CustomTables []string `proxy:"custom-tables,omitempty"`
	// PaddingMin..PaddingMax is the chance in percent of a padding byte.
	PaddingMin int `proxy:"padding-min,omitempty"`
	PaddingMax int `proxy:"padding-max,omitempty"`
}

// maxTables bounds the memory of the rotation: a table takes some megabytes.
const maxTables = 64

// New checks the config by building its tables.
func New(c Config) (*Config, error) {
	if c.PaddingMin < 0 || c.PaddingMin > 100 {
		return nil, fmt.Errorf("padding-min: %d is not between 0 and 100", c.PaddingMin)
	}
	if c.PaddingMax < 0 || c.PaddingMax > 100 {
		return nil, fmt.Errorf("padding-max: %d is not between 0 and 100", c.PaddingMax)
	}
	if len(c.CustomTables) > maxTables {
		return nil, fmt.Errorf("custom-tables: %d tables, at most %d are allowed", len(c.CustomTables), maxTables)
	}
	if c.CustomTable != "" && len(c.CustomTables) > 0 {
		return nil, errors.New("custom-table and custom-tables are exclusive")
	}
	if mode, err := normalizeASCII(c.ASCII); err != nil {
		return nil, err
	} else if mode == "prefer_ascii" && (c.CustomTable != "" || len(c.CustomTables) > 0) {
		return nil, errors.New("custom-table and custom-tables have no effect with ascii: prefer_ascii")
	}
	if _, err := getTables(&c); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, _ *finalmask.Destination, _ *finalmask.Dialer) (net.Conn, error) {
	return newPackedDirectionalConn(conn, c, true)
}

func (c *Config) WrapConnServer(conn net.Conn) (net.Conn, error) {
	return newPackedDirectionalConn(conn, c, false)
}

func newPackedDirectionalConn(raw net.Conn, config *Config, readPacked bool) (net.Conn, error) {
	pureReader, pureWriter, err := newPureReaderWriter(raw, config)
	if err != nil {
		return nil, err
	}
	packedReader, packedWriter, err := newPackedReaderWriter(raw, config)
	if err != nil {
		return nil, err
	}

	reader, writer := pureReader, pureWriter
	if readPacked {
		reader = packedReader
	} else {
		writer = packedWriter
	}

	return newWrappedConn(raw, reader, writer), nil
}

// GrowsUDP: the classic encoding sends four bytes for one, and padding.
func (c *Config) GrowsUDP() {}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *finalmask.Destination, _ *finalmask.Dialer) (net.PacketConn, error) {
	return NewUDPConn(conn, c)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn) (net.PacketConn, error) {
	return NewUDPConn(conn, c)
}
