package domain

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
)

func TestNodeAttrGatewayRanges(t *testing.T) {
	got, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: json.RawMessage(`[
		{"upstreamDNS":"192.0.2.53"},
		{"gateways":{"tag:home":{"range":["10.254.0.0/30"]}}},
		{"gateways":{"tag:work":{"range":["10.254.1.0/24","10.254.2.0/24"]},"tag:home":{"range":["10.254.0.0/30"]}}}
	]`)})
	if !ok || got.GatewaysErr != nil || got.UpstreamDNS != "192.0.2.53:53" || len(got.Gateways) != 2 || len(got.Gateways["tag:work"]) != 2 {
		t.Fatalf("config = %#v, ok = %v", got, ok)
	}
	only, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: json.RawMessage(`[{"gateways":{"tag:home":{"range":["10.254.0.0/30"]}}}]`)})
	if !ok || only.UpstreamDNS != "system" || only.HasUpstreamDNS || len(only.Gateways) != 1 {
		t.Fatalf("gateways-only config = %#v, ok = %v", only, ok)
	}
}

func TestNodeAttrAllowsRouteDiscoveryWithoutGatewayOverride(t *testing.T) {
	got, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: json.RawMessage(`[{"upstreamDNS":"system"}]`)})
	if !ok || got.UpstreamDNS != "system" || !got.HasUpstreamDNS {
		t.Fatalf("config = %#v, ok = %v", got, ok)
	}
}

func TestNodeAttrDefaultsDNSPort(t *testing.T) {
	got, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: json.RawMessage(`[{"upstreamDNS":"192.0.2.53"}]`)})
	if !ok || got.UpstreamDNS != "192.0.2.53:53" {
		t.Fatalf("config = %#v, ok = %v", got, ok)
	}
}

func TestMissingNodeAttrUsesSystemResolverAndRouteDiscovery(t *testing.T) {
	got, ok := ConfigFromNodeAttrs(nil)
	if !ok || got.UpstreamDNS != "system" || got.HasUpstreamDNS {
		t.Fatalf("config = %#v, ok = %v", got, ok)
	}
}

func TestNodeAttrsRejectInvalidDuplicateAndOverlappingRanges(t *testing.T) {
	tests := []string{
		`[{"upstreamDNS":"system","gateways":{"tag:home":{"range":["10.254.0.0/24","10.254.0.0/24"]}}}]`,
		`[{"upstreamDNS":"system","gateways":{"tag:home":{"range":["10.254.0.0/24"]},"tag:work":{"range":["10.254.0.128/25"]}}}]`,
		`[{"upstreamDNS":"system","gateways":{"tag:home":{"range":["not-a-prefix"]}}}]`,
	}
	tests = append(tests,
		`[{"gateways":{"home":{"range":["10.254.0.0/24"]}}}]`,
		`[{"gateways":{"tag:home":{"range":["10.254.0.0/24"]}}},{"gateways":{"tag:home":{"range":["10.254.1.0/24"]}}}]`,
		`[{"gateways":{"tag:home":{"range":[]}}}]`,
	)
	for _, raw := range tests {
		got, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: json.RawMessage(raw)})
		// A bad gateways map is dropped but keeps the resolver.
		if !ok || got.GatewaysErr == nil || got.Gateways != nil || got.UpstreamDNS != "system" {
			t.Fatalf("ambiguous gateway configuration %s = %#v, %v", raw, got, ok)
		}
	}
}

func TestDNSAllocatesFromCapabilityRangeWithoutTopology(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["10.254.0.0/29"],"resources":[{"domain":"app.example.com"}]}]`)}
	allocator := NewAllocator()
	service := &Service{
		Identity:    fakeIdentity{source: caps},
		Gateways:    map[string]Gateway{},
		Allocations: allocator,
	}
	if got, outcome := service.DNSAnswer(context.Background(), source, "app.example.com"); outcome != DNSSynthesized || !netip.MustParsePrefix("10.254.0.0/29").Contains(got) {
		t.Fatalf("new protected name = %s/%v, want allocation from capability range", got, outcome)
	}
}

func TestServiceAllocatesAndAuthorizesAcrossGatewayRanges(t *testing.T) {
	gateways := map[string]Gateway{"tag:home": {Prefixes: []netip.Prefix{netip.MustParsePrefix("10.254.0.0/30"), netip.MustParsePrefix("10.254.1.0/30")}}}
	source := netip.MustParseAddr("100.64.0.2")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["10.254.0.0/30","10.254.1.0/30"],"resources":[{"domain":"one.example.com"},{"domain":"two.example.com"},{"domain":"three.example.com"},{"domain":"four.example.com"}]}]`)}
	service := &Service{Identity: fakeIdentity{source: caps}, Gateways: gateways, Allocations: NewAllocator()}
	for _, name := range []string{"one.example.com", "two.example.com", "three.example.com", "four.example.com"} {
		ip, ok := service.DNS(context.Background(), source, name)
		if !ok {
			t.Fatalf("DNS did not allocate %s", name)
		}
		if name == "four.example.com" {
			if !gateways["tag:home"].Prefixes[1].Contains(ip) {
				t.Fatalf("fourth allocation %s did not use second range", ip)
			}
			if mapping, _, ok := service.Flow(context.Background(), source, ip, "tcp", 443); !ok || mapping.Domain != name {
				t.Fatalf("second-range reverse mapping/flow = %#v, %v", mapping, ok)
			}
			if _, ok := service.FlowDomain(context.Background(), source, ip, name, "tcp", 443); !ok {
				t.Fatalf("second-range flow for %s was denied", ip)
			}
		}
	}
}

func TestCapabilityRangeAllocatesWithoutGatewayTopology(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	override := netip.MustParsePrefix("10.253.0.0/29")
	service := &Service{
		Identity: fakeIdentity{source: {Capability: json.RawMessage(`[
				{"range":["10.253.0.0/29"],"resources":[{"domain":"app.example.com"}]}
		]`)}},
		Gateways:    map[string]Gateway{},
		Allocations: NewAllocator(),
	}
	ip, outcome := service.DNSAnswer(context.Background(), source, "app.example.com")
	if outcome != DNSSynthesized || !override.Contains(ip) {
		t.Fatalf("DNSAnswer = %s/%v, want allocation from %s", ip, outcome, override)
	}
}

func TestConflictingCapabilityRangesFailClosed(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	service := &Service{
		Identity: fakeIdentity{source: {Capability: json.RawMessage(`[
				{"range":["10.253.0.0/29"],"resources":[{"domain":"app.example.com"}]},
				{"range":["10.252.0.0/29"],"resources":[{"domain":"app.example.com"}]}
		]`)}},
		Allocations: NewAllocator(),
	}
	if _, outcome := service.DNSAnswer(context.Background(), source, "app.example.com"); outcome != DNSPassthrough {
		t.Fatalf("conflicting ranges outcome = %v, want passthrough", outcome)
	}
}

func TestProxyUpstreamIsNodeAttrOnly(t *testing.T) {
	for upstream, want := range map[string]string{
		"proxy://192.0.2.53":        "proxy://192.0.2.53:53",
		"proxy://[2001:db8::1]:533": "proxy://[2001:db8::1]:533",
		"proxy://system":            "",
		"proxy://":                  "",
		"proxy://192.0.2.53:0":      "",
		"tls://192.0.2.53:853":      "",
	} {
		raw := json.RawMessage(`[{"upstreamDNS":"` + upstream + `"}]`)
		got, ok := ConfigFromNodeAttrs(map[string]json.RawMessage{NodeConfigCapability: raw})
		if ok != (want != "") || got.UpstreamDNS != want {
			t.Errorf("NodeAttr %q = %q, %v; want %q", upstream, got.UpstreamDNS, ok, want)
		}
	}
	for _, raw := range []string{
		`[{"range":["10.254.0.0/29"],"upstreamDNS":"proxy://192.0.2.53","resources":[{"domain":"app.example.com"}]}]`,
		`[{"range":["10.254.0.0/29"],"resources":[{"domain":"app.example.com","upstreamDNS":"proxy://192.0.2.53"}]}]`,
	} {
		if grants := Parse(map[string]json.RawMessage{Capability: json.RawMessage(raw)}); len(grants) != 0 {
			t.Errorf("accepted proxied grant resolver: %s", raw)
		}
	}
}

func TestNodeAttrGatewayStringAttrs(t *testing.T) {
	caps := map[string]json.RawMessage{
		GatewayAttrPrefix + "tag:dgw-egress-1=10.254.0.0/18,10.254.64.0/18": nil,
		GatewayAttrPrefix + "tag:dgw-egress-2=10.254.128.0/18":              nil,
	}
	got, ok := ConfigFromNodeAttrs(caps)
	first := got.Gateways["tag:dgw-egress-1"]
	if !ok || got.GatewaysErr != nil || got.UpstreamDNS != "system" || len(got.Gateways) != 2 || len(first) != 2 || first[1] != netip.MustParsePrefix("10.254.64.0/18") {
		t.Fatalf("string attrs = %#v, %v", got, ok)
	}
	// Both forms together merge, and must agree.
	caps[NodeConfigCapability] = json.RawMessage(`[{"upstreamDNS":"192.0.2.53","gateways":{"tag:dgw-egress-2":{"range":["10.254.128.0/18"]}}}]`)
	if got, ok := ConfigFromNodeAttrs(caps); !ok || got.GatewaysErr != nil || len(got.Gateways) != 2 || got.UpstreamDNS != "192.0.2.53:53" {
		t.Fatalf("both forms = %#v, %v", got, ok)
	}
	for _, bad := range []string{"tag:dgw-egress-1", "tag:dgw-egress-1=", "tag:dgw-egress-1=10.254.0.1/18", "dgw-egress-1=10.254.0.0/18", "tag:dgw-egress-3=10.254.0.0/19"} {
		caps := map[string]json.RawMessage{
			GatewayAttrPrefix + "tag:dgw-egress-1=10.254.0.0/18": nil,
			GatewayAttrPrefix + bad:                              nil,
		}
		if bad == "tag:dgw-egress-1" || bad == "tag:dgw-egress-1=" || bad == "tag:dgw-egress-1=10.254.0.1/18" {
			caps = map[string]json.RawMessage{GatewayAttrPrefix + bad: nil}
		}
		if got, _ := ConfigFromNodeAttrs(caps); got.GatewaysErr == nil {
			t.Fatalf("accepted gateway attr %q: %#v", bad, got)
		}
	}
}
