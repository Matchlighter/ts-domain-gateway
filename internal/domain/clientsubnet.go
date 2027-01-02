package domain

import (
	"context"
	"net/netip"
)

// NodeRouteSource reports the subnet routes that the tailnet node using an
// address is the primary router for.
type NodeRouteSource interface {
	NodeRoutes(context.Context, netip.Addr) ([]netip.Prefix, error)
}

// ClientSubnetTrust decides whose mappings a per-identity PTR query reads.
//
// A query may name another client with EDNS Client Subnet only if it comes
// from an egress for the queried address: by default a node that is the
// primary router for a route holding that address, so no configuration is
// needed and trust follows failover. EgressTags, when set, replaces the route
// check with "carries one of these tags", for routes advertised by something
// other than dgw. Anyone else can only read their own mappings.
type ClientSubnetTrust struct {
	Routes     NodeRouteSource
	Tags       NodeTagSource
	EgressTags []string
}

// PTRClient returns the identity a PTR query for queried reads: the client
// named by subnet when source is trusted to name one, no identity when an
// untrusted source names one, and source itself otherwise.
func (t ClientSubnetTrust) PTRClient(ctx context.Context, source, queried netip.Addr, subnet netip.Prefix) netip.Addr {
	if !subnet.IsValid() {
		return source
	}
	// Only a single address names a client.
	if subnet.Bits() == subnet.Addr().BitLen() && t.trusted(ctx, source, queried) {
		return subnet.Addr()
	}
	return netip.Addr{}
}

func (t ClientSubnetTrust) trusted(ctx context.Context, source, queried netip.Addr) bool {
	if len(t.EgressTags) > 0 {
		if t.Tags == nil {
			return false
		}
		tags, err := t.Tags.NodeTags(ctx, source)
		if err != nil {
			return false
		}
		for _, tag := range tags {
			for _, want := range t.EgressTags {
				if tag == want {
					return true
				}
			}
		}
		return false
	}
	if t.Routes == nil {
		return false
	}
	routes, err := t.Routes.NodeRoutes(ctx, source)
	if err != nil {
		return false
	}
	for _, route := range routes {
		// A default route (an exit node) covers every address; it says
		// nothing about being an egress for this range.
		if route.Bits() > 0 && route.Contains(queried) {
			return true
		}
	}
	return false
}
