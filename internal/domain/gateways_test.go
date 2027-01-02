package domain

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestSelfGatewaysCombinesTheNodesOwnTags(t *testing.T) {
	gateways := GatewayRanges{
		"tag:dgw-egress-2": {netip.MustParsePrefix("198.18.128.0/17")},
		"tag:dgw-egress-1": {netip.MustParsePrefix("198.18.0.0/17")},
		"tag:elsewhere":    {netip.MustParsePrefix("198.19.0.0/17")},
	}
	names, ranges := SelfGateways(gateways, []string{"tag:server", "tag:dgw-egress-2", "tag:dgw-egress-1"})
	if len(names) != 2 || names[0] != "tag:dgw-egress-1" || len(ranges) != 2 || ranges[0] != netip.MustParsePrefix("198.18.0.0/17") {
		t.Fatalf("names %v ranges %v", names, ranges)
	}
	if names, ranges := SelfGateways(gateways, []string{"tag:server"}); names != nil || ranges != nil {
		t.Fatalf("untagged node got %v %v", names, ranges)
	}
}

type stepConfigs struct {
	configs []NodeConfig
	errs    []error
	calls   int
}

func (s *stepConfigs) NodeConfig(context.Context) (NodeConfig, error) {
	i := s.calls
	if i >= len(s.configs) {
		i = len(s.configs) - 1
	}
	s.calls++
	return s.configs[i], s.errs[i]
}

func TestGatewayCacheKeepsTheLastGoodMap(t *testing.T) {
	good := GatewayRanges{"tag:dgw-egress-1": {netip.MustParsePrefix("198.18.0.0/17")}}
	source := &stepConfigs{
		configs: []NodeConfig{{Gateways: good}, {GatewaysErr: errors.New("bad edit")}, {}, {}},
		errs:    []error{nil, nil, errors.New("status unavailable"), nil},
	}
	now := time.Unix(0, 0)
	cache := &GatewayCache{Source: source, Now: func() time.Time { return now }}
	step := func() GatewayRanges { now = now.Add(10 * time.Second); return cache.Ranges(context.Background()) }
	if got := cache.Ranges(context.Background()); len(got) != 1 {
		t.Fatalf("first read %v", got)
	}
	if got := cache.Ranges(context.Background()); source.calls != 1 || len(got) != 1 {
		t.Fatal("read again within CacheFor")
	}
	if got := step(); len(got) != 1 {
		t.Fatal("an invalid gateways map replaced the good one")
	}
	if got := step(); len(got) != 1 {
		t.Fatal("a failed read replaced the good map")
	}
	if got := step(); len(got) != 0 {
		t.Fatal("a valid policy without gateways kept the old map")
	}
}

func TestDNSAllocatesFromANamedGateway(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"gateway":"tag:dgw-egress-1","resources":[{"domain":"app.example.com"}]}]`)}
	allocator := NewAllocator()
	gateways := GatewayRanges{"tag:dgw-egress-1": {netip.MustParsePrefix("10.254.0.0/29")}}
	service := &Service{
		Identity:      fakeIdentity{source: caps},
		Gateways:      map[string]Gateway{},
		Allocations:   allocator,
		GatewayRanges: func(context.Context) GatewayRanges { return gateways },
	}
	if got, outcome := service.DNSAnswer(context.Background(), source, "app.example.com"); outcome != DNSSynthesized || !netip.MustParsePrefix("10.254.0.0/29").Contains(got) {
		t.Fatalf("named gateway = %s/%v", got, outcome)
	}
	gateways = nil
	if _, outcome := service.DNSAnswer(context.Background(), source, "other.example.com"); outcome != DNSPassthrough {
		t.Fatalf("unknown gateway = %v, want passthrough", outcome)
	}
}
