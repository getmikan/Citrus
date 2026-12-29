// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

package xdns

import (
	"container/list"
	"sync"
	"time"
)

const (
	fragTTL   = 4 * time.Second
	fragSize  = 4096
	fragCount = 4096
)

// FragKey identifies one fragmented packet. The one-byte fragment ID repeats
// every 256 packets, well within fragTTL on a busy client, so the key also
// carries the 3-byte nonce the client draws once per packet and repeats in
// each of its fragments; without it a later packet completes an earlier one
// that lost a fragment.
type FragKey struct {
	clientID ClientID
	nonce    [3]byte
	fragID   byte
}

type FragEntry struct {
	data     [][]byte
	size     int
	len      int
	total    byte
	deadline time.Time
	elem     *list.Element // its place in FragManager.order
}

// FragManager reassembles the upload packets a client split over several
// queries.
type FragManager struct {
	m map[FragKey]*FragEntry
	// order holds the keys by deadline, the latest first.
	order *list.List
	ch    chan struct{}
	mu    sync.Mutex
}

func NewFragManager() *FragManager {
	m := &FragManager{
		m:     make(map[FragKey]*FragEntry),
		order: list.New(),
		ch:    make(chan struct{}),
	}
	go m.gc()
	return m
}

func (m *FragManager) closed() bool {
	select {
	case <-m.ch:
		return true
	default:
		return false
	}
}

func (m *FragManager) remove(key FragKey) {
	if entry := m.m[key]; entry != nil {
		m.order.Remove(entry.elem)
		delete(m.m, key)
	}
}

func (m *FragManager) tryRemove() {
	if len(m.m) < fragCount {
		return
	}
	m.remove(m.order.Back().Value.(FragKey))
}

func (m *FragManager) gc() {
	ticker := time.NewTicker(fragTTL / 2)
	defer ticker.Stop()
	for {
		select {
		case <-m.ch:
			return
		case now := <-ticker.C:
			m.mu.Lock()
			for k, e := range m.m {
				if now.After(e.deadline) {
					m.remove(k)
				}
			}
			m.mu.Unlock()
		}
	}
}

// Feed adds a fragment and, when it completes its packet, writes the packet
// into out and returns its length.
func (m *FragManager) Feed(out []byte, key FragKey, fragIdx, fragN byte, data []byte) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed() {
		return 0
	}

	if fragN < 2 || fragIdx >= fragN {
		return 0
	}

	now := time.Now()
	entry := m.m[key]
	if entry == nil || now.After(entry.deadline) {
		if entry == nil {
			m.tryRemove()
		} else {
			m.remove(key)
		}
		entry = &FragEntry{
			data:     make([][]byte, fragN),
			total:    fragN,
			deadline: now.Add(fragTTL),
		}
		entry.elem = m.order.PushFront(key)
		m.m[key] = entry
	}

	if fragN != entry.total {
		return 0
	}
	if entry.data[fragIdx] != nil {
		return 0
	}
	if entry.size+len(data) > fragSize {
		return 0
	}

	cp := make([]byte, len(data))
	copy(cp, data)

	entry.data[fragIdx] = cp
	entry.size += len(data)
	entry.len++
	entry.deadline = now.Add(fragTTL)
	m.order.MoveToFront(entry.elem)

	if entry.len < int(entry.total) {
		return 0
	}

	out = out[:0]
	for i := range entry.data {
		out = append(out, entry.data[i]...)
	}
	m.remove(key)
	return len(out)
}

func (m *FragManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed() {
		return
	}
	close(m.ch)
	for k := range m.m {
		m.remove(k)
	}
}
