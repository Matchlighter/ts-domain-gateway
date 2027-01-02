package domain

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

type Identity interface {
	Capabilities(context.Context, netip.Addr, netip.Addr) (map[string]json.RawMessage, error)
}
type GatewaySource interface {
	IsGateway(context.Context, netip.Addr, map[string]Gateway) (bool, error)
}

// ResolverDial reaches the DNS resolver selected for an egress flow. Overlay
// dataplanes that run in userspace use it to send resolver traffic through
// the overlay; with nil, the host network is used.
type ResolverDial func(context.Context, string, string) (net.Conn, error)
type Service struct {
	Identity    Identity
	Gateways    map[string]Gateway
	Allocations *Allocator
	// AllocationStore is owned only by the DNS role. Gateways are deliberately
	// stateless and recover mappings through DNS PTR records.
	AllocationStore AllocationStore
	StatePath       string
	Lifecycle       *AllocationLifecycle
	// PTRLookup resolves synthetic addresses through the DNS authority. It is
	// overridden by tsnet gateways so lookup stays on the tailnet DNS path.
	PTRLookup    func(context.Context, netip.Addr) ([]string, error)
	ResolverDial ResolverDial
	// SystemResolver returns the host's safe resolver endpoint for a policy
	// upstreamDNS value of "system".
	SystemResolver func(context.Context) (string, error)
	Synthesized    atomic.Uint64
	Passthrough    atomic.Uint64
	Allowed        atomic.Uint64
	Denied         atomic.Uint64
	Lease          time.Duration
	Now            func() time.Time
	// BackendDial connects to a backend; nil uses the host network. Tests
	// replace it.
	BackendDial func(context.Context, string, string) (net.Conn, error)
	// PerIdentity gives each client identity (its tailnet address) its own
	// address space: the same synthetic IP can mean different names for
	// different clients. Egress then has to send the client with its PTR
	// query.
	PerIdentity bool
	// PTRLookupFrom, when set, recovers a name for one client and
	// destination. Egress uses it with per-identity DNS nodes.
	PTRLookupFrom func(ctx context.Context, client, ip netip.Addr) ([]string, error)
	// GatewayRanges returns each gateway tag's ranges (learned from its
	// routes), so grants can name a gateway instead of listing ranges. Nil
	// means none.
	GatewayRanges func(context.Context) GatewayRanges
	// NameLimit caps how many live names one client may create. A wildcard
	// grant would otherwise let a client create endless names.
	NameLimit *NameLimit
}

type DNSOutcome uint8

const (
	DNSPassthrough DNSOutcome = iota
	DNSSynthesized
	DNSUnavailable
)

func (s *Service) DNS(ctx context.Context, source netip.Addr, name string) (netip.Addr, bool) {
	ip, outcome := s.DNSAnswer(ctx, source, name)
	return ip, outcome == DNSSynthesized
}

func (s *Service) lifecycle() AllocationLifecycle {
	if s.Lifecycle != nil {
		return *s.Lifecycle
	}
	return AllocationLifecycle{Allocator: s.Allocations, Store: s.AllocationStore, StatePath: s.StatePath, Lease: s.Lease, Now: s.Now}
}

// protectedRanges returns the synthetic ranges for a name this source is
// granted, or false for a name that should pass through.
func (s *Service) protectedRanges(ctx context.Context, source netip.Addr, name string) (string, []netip.Prefix, bool) {
	if checker, ok := s.Identity.(GatewaySource); ok {
		if gateway, err := checker.IsGateway(ctx, source, s.Gateways); err != nil || gateway {
			return "", nil, false
		}
	}
	name, ok := NormalName(name)
	if !ok {
		return "", nil, false
	}
	caps, err := s.Identity.Capabilities(ctx, source, netip.Addr{})
	if err != nil {
		return "", nil, false
	}
	ranges, authorized := RangesForName(s.grants(ctx, caps), name)
	if !authorized {
		return "", nil, false
	}
	return name, ranges, true
}

// IsProtected reports whether a name would get a synthetic answer for this
// source, without allocating. Other record types for such a name (AAAA and
// the rest) are answered with no data.
func (s *Service) IsProtected(ctx context.Context, source netip.Addr, name string) bool {
	_, _, ok := s.protectedRanges(ctx, source, name)
	return ok
}

// DNSAnswer distinguishes an ordinary passthrough name from an authorized
// protected name whose route topology is unavailable.
func (s *Service) DNSAnswer(ctx context.Context, source netip.Addr, name string) (netip.Addr, DNSOutcome) {
	name, ranges, ok := s.protectedRanges(ctx, source, name)
	if !ok {
		s.Passthrough.Add(1)
		return netip.Addr{}, DNSPassthrough
	}
	gateway := rangeKey(ranges)
	if s.PerIdentity {
		gateway = ScopedGateway(source.Unmap().String(), gateway)
	}
	lifecycle := s.lifecycle()
	limited := s.NameLimit != nil && !lifecycle.Known(ctx, gateway, name)
	if limited && !s.NameLimit.Allow(source, gateway, name, lifecycle.now(), lifecycle.lease()) {
		s.Passthrough.Add(1)
		return netip.Addr{}, DNSUnavailable
	}
	ip, err := lifecycle.Allocate(ctx, gateway, ranges, name)
	if err != nil {
		s.Passthrough.Add(1)
		return netip.Addr{}, DNSUnavailable
	}
	if limited {
		s.NameLimit.Record(source, gateway, name, lifecycle.now())
	}
	s.Synthesized.Add(1)
	return ip, DNSSynthesized
}

// PTRMapping resolves a synthetic address locally first, then through the
// shared allocation authority so any DNS replica can answer a peer's PTR.
func (s *Service) PTRMapping(ctx context.Context, ip netip.Addr) (Mapping, bool) {
	return s.lifecycle().Lookup(ctx, ip)
}

// ScopedLookup is a store that can answer PTR within an identity scope.
type ScopedLookup interface {
	LookupScoped(ctx context.Context, scope string, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error)
}

// PTRMappingFor resolves ip as client sees it. Without PerIdentity it is
// PTRMapping. The returned mapping's Gateway is the plain range key.
func (s *Service) PTRMappingFor(ctx context.Context, client, ip netip.Addr) (Mapping, bool) {
	if !s.PerIdentity {
		return s.PTRMapping(ctx, ip)
	}
	lifecycle := s.lifecycle()
	scoped, ok := lifecycle.Store.(ScopedLookup)
	if !ok || !client.IsValid() {
		return Mapping{}, false
	}
	mapping, found, err := scoped.LookupScoped(ctx, client.Unmap().String(), ip, lifecycle.now(), lifecycle.lease())
	if err != nil || !found {
		return Mapping{}, false
	}
	mapping.Gateway = rangesOf(mapping.Gateway)
	return mapping, true
}
func (s *Service) Flow(ctx context.Context, source, destination netip.Addr, proto string, port uint16) (Mapping, Gateway, bool) {
	m, ok := s.PTRMapping(ctx, destination)
	if !ok {
		s.Denied.Add(1)
		return Mapping{}, Gateway{}, false
	}
	caps, err := s.Identity.Capabilities(ctx, source, destination)
	if err != nil {
		s.Denied.Add(1)
		return Mapping{}, Gateway{}, false
	}
	gateway, ok := s.gatewayForDestination(destination)
	if ok {
		gateway, ok = GatewayFor(s.grants(ctx, caps), gateway, m.Domain, proto, port)
	}
	if !ok {
		s.Denied.Add(1)
		return Mapping{}, Gateway{}, false
	}
	s.Allowed.Add(1)
	return m, gateway, true
}

// FlowDomain is for stateless gateway instances. DNS is the allocation authority:
// the gateway obtains domain from a PTR lookup and derives its segment from the IP prefix.
func (s *Service) FlowDomain(ctx context.Context, source, destination netip.Addr, name, proto string, port uint16) (Gateway, bool) {
	name, ok := NormalName(name)
	if !ok {
		s.Denied.Add(1)
		return Gateway{}, false
	}
	gateway, ok := s.gatewayForDestination(destination)
	if !ok {
		s.Denied.Add(1)
		return Gateway{}, false
	}
	caps, err := s.Identity.Capabilities(ctx, source, destination)
	if err != nil {
		s.Denied.Add(1)
		return Gateway{}, false
	}
	gateway, ok = GatewayFor(s.grants(ctx, caps), gateway, name, proto, port)
	if !ok {
		s.Denied.Add(1)
		return Gateway{}, false
	}
	s.Allowed.Add(1)
	return gateway, true
}

// grants parses a client's grants and resolves those that name a gateway.
func (s *Service) grants(ctx context.Context, caps map[string]json.RawMessage) []Grant {
	var gateways GatewayRanges
	if s.GatewayRanges != nil {
		gateways = s.GatewayRanges(ctx)
	}
	return ResolveGrants(Parse(caps), gateways)
}

func (s *Service) gatewayForDestination(destination netip.Addr) (Gateway, bool) {
	var selected Gateway
	for _, gateway := range s.Gateways {
		if !containsPrefix(gateway.Prefixes, destination) {
			continue
		}
		if selected.Prefixes != nil {
			return Gateway{}, false
		}
		selected = gateway
	}
	return selected, selected.Prefixes != nil
}

func containsPrefix(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}
