// Package porttest has the helpers of the listener tests that need free
// ports: one port for the TCP and the UDP listener of an inbound, a range of
// UDP ports, and the checks that a failed listener gives its ports back.
package porttest

import (
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	// The helpers pick ports from firstPort to lastPort, below the ephemeral
	// ranges (32768 and up on Linux, 49152 and up on Windows and macOS), so the
	// ":0" sockets of the tests running in parallel do not take them. Windows
	// also hands ephemeral ports out in order and reserves them for one
	// protocol in blocks of 100, so a run of ":0" ports can all be refused for
	// the other protocol; those blocks sit in its ephemeral range.
	firstPort = 20000
	lastPort  = 32767

	// listenAttempts bounds the ports or ranges ListenOnFreePort and
	// ListenOnFreeUDPRange try: a test of this or another package running at
	// the same time can take a port between the check and the listen.
	listenAttempts = 10
)

// FreeAddr returns a loopback address whose port was free a moment ago, for
// TCP and UDP. A BusyAddr port is always higher.
func FreeAddr(t *testing.T) string {
	t.Helper()
	return loopback(freePort(t))
}

// ListenOnFreePort calls listen with ports that were free for TCP and UDP a
// moment ago until one works, for listeners whose UDP side binds the port of
// their TCP side.
func ListenOnFreePort(t *testing.T, listen func(port string) error) {
	t.Helper()
	var err error
	for range listenAttempts {
		if err = listen(strconv.Itoa(freePort(t))); err == nil {
			return
		}
	}
	require.NoError(t, err, "no free port took the listener")
}

// ListenOnFreeUDPRange calls listen with ranges ("first-last") of n
// consecutive UDP ports that were free a moment ago until one works, and
// returns that range.
func ListenOnFreeUDPRange(t *testing.T, n int, listen func(portRange string) error) string {
	t.Helper()
	var err error
	for range listenAttempts {
		first := freeUDPRange(t, n)
		portRange := fmt.Sprintf("%d-%d", first, first+n-1)
		if err = listen(portRange); err == nil {
			return portRange
		}
	}
	require.NoError(t, err, "no free range of %d UDP ports took the listener", n)
	return ""
}

// BusyAddr returns a loopback address held on network until the test ends.
func BusyAddr(t *testing.T, network string) string {
	t.Helper()
	addr, closeFn := listen(t, network, "127.0.0.1:0")
	t.Cleanup(func() { _ = closeFn() })
	return addr
}

// RequireFree fails the test unless addr can be listened on again. It waits a
// little: on Windows a closed socket keeps its port until the goroutine
// blocked in its accept or read has returned.
func RequireFree(t *testing.T, network, addr string) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var closeFn func() error
		if _, closeFn, err = tryListen(network, addr); err == nil {
			_ = closeFn()
			return
		}
		if time.Now().After(deadline) {
			break
		}
	}
	require.NoError(t, err, "the failed listener keeps %s/%s", addr, network)
}

func freePort(t *testing.T) int {
	t.Helper()
	for range 100 {
		port := firstPort + rand.IntN(lastPort-firstPort+1)
		if free(loopback(port), "tcp") && free(loopback(port), "udp") {
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// freeUDPRange returns the first of n consecutive UDP ports that were free a
// moment ago.
func freeUDPRange(t *testing.T, n int) int {
	t.Helper()
	for range 50 {
		first := firstPort + rand.IntN(lastPort-firstPort+2-n)
		if udpRangeFree(first, n) {
			return first
		}
	}
	t.Fatal("no free range of UDP ports")
	return 0
}

func udpRangeFree(first, n int) bool {
	var closers []func() error
	defer func() {
		for _, closeFn := range closers {
			_ = closeFn()
		}
	}()
	for port := first; port < first+n; port++ {
		_, closeFn, err := tryListen("udp", loopback(port))
		if err != nil {
			return false
		}
		closers = append(closers, closeFn)
	}
	return true
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func free(addr, network string) bool {
	_, closeFn, err := tryListen(network, addr)
	if err != nil {
		return false
	}
	_ = closeFn()
	return true
}

func listen(t *testing.T, network, addr string) (string, func() error) {
	t.Helper()
	addr, closeFn, err := tryListen(network, addr)
	require.NoError(t, err)
	return addr, closeFn
}

func tryListen(network, addr string) (string, func() error, error) {
	if network == "udp" {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return "", nil, err
		}
		return pc.LocalAddr().String(), pc.Close, nil
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	return l.Addr().String(), l.Close, nil
}
