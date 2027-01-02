package domain

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// GatewayRanges maps a gateway name, the tag its egress nodes carry, to its
// synthetic ranges.
type GatewayRanges map[string][]netip.Prefix

// ResolveGrants fills in the ranges of grants that name a gateway. A grant
// naming a gateway with no known ranges keeps none: DNS cannot allocate for
// it, while egress still matches it by name.
func ResolveGrants(grants []Grant, gateways GatewayRanges) []Grant {
	resolved := make([]Grant, len(grants))
	for i, grant := range grants {
		if grant.Gateway != "" {
			grant.Ranges = gateways[grant.Gateway]
		}
		resolved[i] = grant
	}
	return resolved
}

// DiscoverRoutes groups the subnet routes that tagged nodes are primary for
// by tag. HA members of one gateway share a tag, so their routes merge. Only
// IPv4 routes narrower than a default route count, and each tag's ranges
// are sorted so the same set always gives the same allocation key.
func DiscoverRoutes(nodes []TaggedNode) GatewayRanges {
	result := GatewayRanges{}
	for _, node := range nodes {
		for tag := range node.Tags {
			for _, route := range node.PrimaryRoutes {
				if !route.Addr().Is4() || route.Bits() == 0 || route != route.Masked() {
					continue
				}
				duplicate := false
				for _, prior := range result[tag] {
					duplicate = duplicate || prior == route
				}
				if !duplicate {
					result[tag] = append(result[tag], route)
				}
			}
		}
	}
	for _, routes := range result {
		sort.Slice(routes, func(i, j int) bool { return routes[i].Addr().Less(routes[j].Addr()) })
	}
	return result
}

// RouteDiscovery is DNS's view of each gateway's ranges: the routes its
// tag's nodes advertise, read from the tailnet at most every CacheFor
// (default 5s). A tag keeps its last-seen ranges while none of its nodes is
// primary, so a failover or a short outage does not stop new allocations,
// and a failed read keeps the last view.
//
// The control plane only shows this node another node's routes if policy
// lets this node reach them, so the DNS tag needs a grant to the synthetic
// ranges.
type RouteDiscovery struct {
	Nodes    TaggedNodeSource
	CacheFor time.Duration
	Logf     func(string, ...any)
	Now      func() time.Time

	mu       sync.Mutex
	read     time.Time
	lastSeen GatewayRanges
	failing  bool
}

func (d *RouteDiscovery) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Ranges returns each gateway tag's ranges. The map is shared; callers must
// not modify it.
func (d *RouteDiscovery) Ranges(ctx context.Context) GatewayRanges {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.read.IsZero() && d.now().Sub(d.read) < durationOr(d.CacheFor, 5*time.Second) {
		return d.lastSeen
	}
	d.read = d.now()
	nodes, err := d.Nodes.TaggedNodes(ctx)
	if err != nil {
		if !d.failing && d.Logf != nil {
			d.Logf("domain-gateway: reading gateway routes failed, keeping the last view: %v", err)
		}
		d.failing = true
		return d.lastSeen
	}
	d.failing = false
	next := GatewayRanges{}
	for tag, routes := range d.lastSeen {
		next[tag] = routes
	}
	for tag, routes := range DiscoverRoutes(nodes) {
		if prior, ok := next[tag]; ok && !samePrefixSlice(prior, routes) && d.Logf != nil {
			d.Logf("domain-gateway: gateway %s now routes %v (was %v)", tag, routes, prior)
		}
		next[tag] = routes
	}
	d.lastSeen = next
	return d.lastSeen
}
