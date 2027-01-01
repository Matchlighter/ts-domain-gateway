package domain

import (
	"log"
	"net/netip"
	"sync"
	"time"
)

// NameLimit caps the live names each client has caused this node to create.
// It counts only new mappings, lives in memory (it resets on restart) and is
// per DNS node.
type NameLimit struct {
	Max  int
	Logf func(string, ...any)

	mu      sync.Mutex
	names   map[netip.Addr]map[string]time.Time
	refused map[netip.Addr]time.Time
}

// DefaultMaxNamesPerClient is the cap when none is configured.
const DefaultMaxNamesPerClient = 5000

// Allow reports whether source may create one more name. Names older than
// lease no longer count.
func (n *NameLimit) Allow(source netip.Addr, gateway, name string, now time.Time, lease time.Duration) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	names := n.names[source]
	for key, at := range names {
		if now.Sub(at) >= lease {
			delete(names, key)
		}
	}
	if len(names) < n.Max {
		return true
	}
	if n.refused == nil {
		n.refused = map[netip.Addr]time.Time{}
	}
	if last, ok := n.refused[source]; !ok || now.Sub(last) >= time.Hour {
		n.refused[source] = now
		logf := n.Logf
		if logf == nil {
			logf = log.Printf
		}
		logf("domain-gateway: client %s reached max_names_per_client (%d); refusing new names such as %q", source, n.Max, name)
	}
	return false
}

// Record counts a name the client created.
func (n *NameLimit) Record(source netip.Addr, gateway, name string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.names == nil {
		n.names = map[netip.Addr]map[string]time.Time{}
	}
	if n.names[source] == nil {
		n.names[source] = map[string]time.Time{}
	}
	n.names[source][sliceKey(gateway, name)] = now
}
