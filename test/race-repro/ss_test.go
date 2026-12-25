package ssrace

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

func env(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

type handler struct{}

// discards the first part through io.Discard and bufio (the path of the hit), then echoes the second part
func (handler) NewConnection(ctx context.Context, conn net.Conn, _ M.Metadata) error {
	br := bufio.NewReader(conn)
	for {
		var h [8]byte
		if _, err := io.ReadFull(br, h[:]); err != nil {
			return nil
		}
		if _, err := io.Copy(io.Discard, io.LimitReader(br, int64(binary.BigEndian.Uint32(h[:])))); err != nil {
			return err
		}
		b := make([]byte, binary.BigEndian.Uint32(h[4:]))
		if _, err := io.ReadFull(br, b); err != nil {
			return err
		}
		if _, err := conn.Write(b); err != nil {
			return err
		}
	}
}
func (handler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error { return nil }
func (handler) NewError(context.Context, error)                                        {}

func TestSS2022(t *testing.T) {
	var conns, bytes, bad, fail atomic.Int64
	end := time.Now().Add(time.Duration(env("SECS", 60)) * time.Second)
	var all sync.WaitGroup
	for _, m := range []struct {
		name string
		key  int
	}{{"2022-blake3-aes-128-ccm", 16}, {"2022-blake3-aes-256-ccm", 32}, {"2022-blake3-aes-256-gcm", 32}} {
		k := make([]byte, m.key)
		rand.Read(k)
		pw := base64.StdEncoding.EncodeToString(k)
		svc, err := shadowaead_2022.NewServiceWithPassword(m.name, pw, 60, handler{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		cli, err := shadowaead_2022.NewWithPassword(m.name, pw, nil)
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); svc.NewConnection(context.Background(), c, M.Metadata{}) }()
			}
		}()
		for w := 0; w < env("CLIENTS", 64); w++ {
			all.Add(1)
			go func() {
				defer all.Done()
				for time.Now().Before(end) {
					raw, err := net.Dial("tcp", l.Addr().String())
					if err != nil {
						fail.Add(1)
						time.Sleep(10 * time.Millisecond)
						continue
					}
					raw.(*net.TCPConn).SetLinger(0)
					c := cli.DialEarlyConn(raw, M.ParseSocksaddrHostPort("example.org", 80))
					for i := 0; i < 8; i++ {
						d, e := 30000+i*9000, 1000+i*7000
						msg := make([]byte, 8+d+e)
						rand.Read(msg)
						binary.BigEndian.PutUint32(msg, uint32(d))
						binary.BigEndian.PutUint32(msg[4:], uint32(e))
						want := sha256.Sum256(msg[8+d:])
						if _, err := c.Write(msg); err != nil {
							fail.Add(1)
							break
						}
						got := make([]byte, e)
						if _, err := io.ReadFull(c, got); err != nil {
							fail.Add(1)
							break
						}
						if sha256.Sum256(got) != want {
							bad.Add(1)
						}
						bytes.Add(int64(len(msg) + e))
					}
					conns.Add(1)
					c.Close()
				}
			}()
		}
	}
	all.Wait()
	println("ISO conns", conns.Load(), "MB", bytes.Load()>>20, "bad", bad.Load(), "failed", fail.Load())
	if bad.Load() > 0 {
		t.Fatal("corrupted payload")
	}
}
