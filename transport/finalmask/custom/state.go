// Adapted from XTLS/Xray-core v26.12.22; SPDX-License-Identifier: MPL-2.0

package custom

import (
	"github.com/metacubex/mihomo/common/lru"
)

// maxPeers is how many peers a UDP mask remembers. The address of a datagram
// is whatever its sender wrote, so without a bound a stranger could grow the
// memory of a server.
const maxPeers = 4096

// stateStore keeps the captured variables of a peer for a while, so a later
// datagram can reuse what an earlier one captured.
type stateStore struct {
	entries *lru.LruCache[string, map[string][]byte]
}

// newStateStore keeps an entry for ttl seconds.
func newStateStore(ttl int64) *stateStore {
	return &stateStore{entries: lru.New(
		lru.WithSize[string, map[string][]byte](maxPeers),
		lru.WithAge[string, map[string][]byte](ttl),
	)}
}

func (s *stateStore) get(key string) (map[string][]byte, bool) {
	vars, ok := s.entries.Get(key)
	if !ok {
		return nil, false
	}
	return cloneVars(vars), true
}

func (s *stateStore) set(key string, vars map[string][]byte) {
	s.entries.Set(key, cloneVars(vars))
}

func cloneVars(vars map[string][]byte) map[string][]byte {
	cloned := make(map[string][]byte, len(vars))
	for key, value := range vars {
		cloned[key] = append([]byte(nil), value...)
	}
	return cloned
}
