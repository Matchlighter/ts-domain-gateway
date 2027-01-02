package domain

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func routeNode(address string, routes []string, tags ...string) TaggedNode {
	set := map[string]struct{}{}
	for _, tag := range tags {
		set[tag] = struct{}{}
	}
	var prefixes []netip.Prefix
	for _, route := range routes {
		prefixes = append(prefixes, netip.MustParsePrefix(route))
	}
	return TaggedNode{Address: address, Tags: set, Online: true, PrimaryRoutes: prefixes}
}

func TestDiscoverRoutesGroupsByTag(t *testing.T) {
	got := DiscoverRoutes([]TaggedNode{
		routeNode("100.64.0.10", []string{"198.18.64.0/18"}, "tag:dgw-egress-1"),
		routeNode("100.64.0.11", []string{"198.18.0.0/18", "198.18.64.0/18"}, "tag:dgw-egress-1"),
		routeNode("100.64.0.12", []string{"198.18.128.0/17"}, "tag:dgw-egress-2"),
		routeNode("100.64.0.13", []string{"0.0.0.0/0", "fd00::/64"}, "tag:exit"),
		routeNode("100.64.0.2", nil, "tag:client"),
	})
	one := got["tag:dgw-egress-1"]
	if len(one) != 2 || one[0] != netip.MustParsePrefix("198.18.0.0/18") || one[1] != netip.MustParsePrefix("198.18.64.0/18") {
		t.Fatalf("HA pair routes = %v, want both, sorted", one)
	}
	if len(got["tag:dgw-egress-2"]) != 1 || got["tag:exit"] != nil || got["tag:client"] != nil {
		t.Fatalf("routes = %v", got)
	}
}

type stepNodes struct {
	results [][]TaggedNode
	errs    []error
	calls   int
}

func (s *stepNodes) TaggedNodes(context.Context) ([]TaggedNode, error) {
	i := min(s.calls, len(s.results)-1)
	s.calls++
	return s.results[i], s.errs[i]
}

func TestRouteDiscoveryKeepsLastSeenRanges(t *testing.T) {
	primary := routeNode("100.64.0.10", []string{"198.18.0.0/17"}, "tag:dgw-egress-1")
	source := &stepNodes{
		results: [][]TaggedNode{{primary}, {routeNode("100.64.0.10", nil, "tag:dgw-egress-1")}, nil, {routeNode("100.64.0.11", []string{"198.18.0.0/18"}, "tag:dgw-egress-1")}},
		errs:    []error{nil, nil, errors.New("status unavailable"), nil},
	}
	now := time.Unix(0, 0)
	discovery := &RouteDiscovery{Nodes: source, Now: func() time.Time { return now }}
	step := func() []netip.Prefix {
		now = now.Add(10 * time.Second)
		return discovery.Ranges(context.Background())["tag:dgw-egress-1"]
	}
	want := netip.MustParsePrefix("198.18.0.0/17")
	if got := discovery.Ranges(context.Background())["tag:dgw-egress-1"]; len(got) != 1 || got[0] != want {
		t.Fatalf("first read %v", got)
	}
	if discovery.Ranges(context.Background()); source.calls != 1 {
		t.Fatal("read again within CacheFor")
	}
	if got := step(); len(got) != 1 || got[0] != want {
		t.Fatalf("no primary for a while: %v, want last seen", got)
	}
	if got := step(); len(got) != 1 || got[0] != want {
		t.Fatalf("failed read: %v, want last seen", got)
	}
	if got := step(); len(got) != 1 || got[0] != netip.MustParsePrefix("198.18.0.0/18") {
		t.Fatalf("changed routes: %v", got)
	}
}

func TestDNSAllocatesFromANamedGatewaysRoutes(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"gateway":"tag:dgw-egress-1","resources":[{"domain":"app.example.com"},{"domain":"other.example.com"}]}]`)}
	nodes := &stepNodes{results: [][]TaggedNode{{routeNode("100.64.0.10", []string{"10.254.0.0/29"}, "tag:dgw-egress-1")}}, errs: []error{nil}}
	service := &Service{
		Identity:      fakeIdentity{source: caps},
		Gateways:      map[string]Gateway{},
		Allocations:   NewAllocator(),
		GatewayRanges: (&RouteDiscovery{Nodes: nodes}).Ranges,
	}
	if got, outcome := service.DNSAnswer(context.Background(), source, "app.example.com"); outcome != DNSSynthesized || !netip.MustParsePrefix("10.254.0.0/29").Contains(got) {
		t.Fatalf("named gateway = %s/%v", got, outcome)
	}
	service.GatewayRanges = (&RouteDiscovery{Nodes: &stepNodes{results: [][]TaggedNode{nil}, errs: []error{nil}}}).Ranges
	if _, outcome := service.DNSAnswer(context.Background(), source, "other.example.com"); outcome != DNSPassthrough {
		t.Fatalf("gateway with no visible routes = %v, want passthrough", outcome)
	}
}
