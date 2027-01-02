package domain

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers PTR queries on loopback. reply returns the name to answer
// with ("" for NXDOMAIN), how long to wait first, and whether to drop the
// query instead.
type fakeDNS struct {
	conn    net.PacketConn
	queries atomic.Int32
	reply   func(n int32) (name string, delay time.Duration, drop bool)
}

func newFakeDNS(t *testing.T, reply func(n int32) (string, time.Duration, bool)) *fakeDNS {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{conn: conn, reply: reply}
	t.Cleanup(func() { conn.Close() })
	go f.serve()
	return f
}

func (f *fakeDNS) addr() string { return f.conn.LocalAddr().String() }

func (f *fakeDNS) serve() {
	buffer := make([]byte, 1500)
	for {
		n, from, err := f.conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		var query dnsmessage.Message
		if err := query.Unpack(buffer[:n]); err != nil {
			continue
		}
		name, delay, drop := f.reply(f.queries.Add(1))
		if drop {
			continue
		}
		response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: query.Questions}
		if name == "servfail" {
			response.RCode = dnsmessage.RCodeServerFailure
		} else if name != "" {
			response.RCode = dnsmessage.RCodeSuccess
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)},
			}}
		}
		packed, err := response.Pack()
		if err != nil {
			continue
		}
		go func() {
			time.Sleep(delay)
			_, _ = f.conn.WriteTo(packed, from)
		}()
	}
}

func answer(name string, delay time.Duration) func(int32) (string, time.Duration, bool) {
	return func(int32) (string, time.Duration, bool) { return name, delay, false }
}

func silent(int32) (string, time.Duration, bool) { return "", 0, true }

func testPTRResolver(servers ...*fakeDNS) *PTRResolver {
	addresses := make([]string, len(servers))
	for i, server := range servers {
		addresses[i] = server.addr()
	}
	return testPTRResolverFor(addresses...)
}

func testPTRResolverFor(addresses ...string) *PTRResolver {
	endpoints := make([]PTREndpoint, len(addresses))
	for i, address := range addresses {
		endpoints[i] = PTREndpoint{Address: address}
	}
	dialer := net.Dialer{}
	return &PTRResolver{
		Endpoints: func(context.Context, string) ([]PTREndpoint, error) { return endpoints, nil },
		Dial: func(ctx context.Context, network string, endpoint PTREndpoint) (net.Conn, error) {
			return dialer.DialContext(ctx, network, endpoint.Address)
		},
		Logf: func(string, ...any) {},
	}
}

var syntheticIP = netip.MustParseAddr("198.18.0.7")

func TestPTRResolverDeadNodeAddsNoDelay(t *testing.T) {
	dead := newFakeDNS(t, silent)
	live := newFakeDNS(t, answer("app.example.com.", 0))
	r := testPTRResolver(dead, live)
	start := time.Now()
	names, err := r.Lookup(context.Background(), syntheticIP)
	if err != nil || len(names) != 1 || names[0] != "app.example.com." {
		t.Fatalf("Lookup = %v, %v", names, err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("a dead node delayed the lookup by %s", elapsed)
	}
}

func TestPTRResolverRetransmitsOnce(t *testing.T) {
	lossy := newFakeDNS(t, func(n int32) (string, time.Duration, bool) { return "app.example.com.", 0, n == 1 })
	names, err := testPTRResolver(lossy).Lookup(context.Background(), syntheticIP)
	if err != nil || len(names) != 1 {
		t.Fatalf("Lookup after a lost query = %v, %v", names, err)
	}
	if got := lossy.queries.Load(); got != 2 {
		t.Fatalf("queries = %d, want 2", got)
	}
}

func TestPTRResolverEmptyAnswerIsNotFinalWhileOthersPending(t *testing.T) {
	empty := newFakeDNS(t, answer("", 0))
	failing := newFakeDNS(t, answer("servfail", 0))
	slow := newFakeDNS(t, answer("app.example.com.", 100*time.Millisecond))
	names, err := testPTRResolver(empty, failing, slow).Lookup(context.Background(), syntheticIP)
	if err != nil || len(names) != 1 || names[0] != "app.example.com." {
		t.Fatalf("Lookup = %v, %v", names, err)
	}
}

func TestPTRResolverDeadlineAndNotFound(t *testing.T) {
	dead := newFakeDNS(t, silent)
	r := testPTRResolver(dead)
	start := time.Now()
	if _, err := r.Lookup(context.Background(), syntheticIP); err == nil || errors.Is(err, ErrPTRNotFound) {
		t.Fatalf("unreachable node gave err = %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("lookup took %s, want about 1s", elapsed)
	}
	empty := newFakeDNS(t, answer("", 0))
	if _, err := testPTRResolver(empty).Lookup(context.Background(), syntheticIP); !errors.Is(err, ErrPTRNotFound) {
		t.Fatalf("NXDOMAIN gave err = %v, want ErrPTRNotFound", err)
	}
}

func TestPTRResolverDisagreementIsCountedAndUncached(t *testing.T) {
	first := newFakeDNS(t, answer("app.example.com.", 0))
	second := newFakeDNS(t, answer("other.example.com.", 50*time.Millisecond))
	r := testPTRResolver(first, second)
	var mu sync.Mutex
	var logged []string
	r.Logf = func(format string, args ...any) {
		mu.Lock()
		logged = append(logged, format)
		mu.Unlock()
	}
	if names, err := r.Lookup(context.Background(), syntheticIP); err != nil || names[0] != "app.example.com." {
		t.Fatalf("Lookup = %v, %v", names, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for r.Disagreements.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := r.Disagreements.Load(); got != 1 {
		t.Fatalf("disagreements = %d, want 1", got)
	}
	if _, ok := r.cached(ptrCacheKey{ip: syntheticIP}); ok {
		t.Fatal("a disputed answer stayed cached")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) == 0 || !strings.Contains(logged[0], "disagree") {
		t.Fatalf("logged %q", logged)
	}
}

func TestPTRResolverCachesPositiveAnswersOnly(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var name atomic.Value
	name.Store("")
	server := newFakeDNS(t, func(int32) (string, time.Duration, bool) { return name.Load().(string), 0, false })
	r := testPTRResolver(server)
	r.Now = func() time.Time { return clock }
	if _, err := r.Lookup(context.Background(), syntheticIP); !errors.Is(err, ErrPTRNotFound) {
		t.Fatalf("first lookup err = %v", err)
	}
	name.Store("app.example.com.")
	if names, err := r.Lookup(context.Background(), syntheticIP); err != nil || names[0] != "app.example.com." {
		t.Fatalf("a miss was cached: %v, %v", names, err)
	}
	before := server.queries.Load()
	clock = clock.Add(59 * time.Second)
	if _, err := r.Lookup(context.Background(), syntheticIP); err != nil || server.queries.Load() != before {
		t.Fatalf("positive answer was not cached: err = %v, queries %d -> %d", err, before, server.queries.Load())
	}
	clock = clock.Add(2 * time.Second)
	if _, err := r.Lookup(context.Background(), syntheticIP); err != nil || server.queries.Load() == before {
		t.Fatalf("cache outlived 60s: err = %v", err)
	}
}

func TestPTRResolverServesStaleOnlyWhileUnreachable(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	var mode atomic.Value
	mode.Store("answer")
	server := newFakeDNS(t, func(int32) (string, time.Duration, bool) {
		switch mode.Load().(string) {
		case "answer":
			return "app.example.com.", 0, false
		case "nxdomain":
			return "", 0, false
		}
		return "", 0, true
	})
	r := testPTRResolver(server)
	r.Timeout = 200 * time.Millisecond
	r.Retransmit = 50 * time.Millisecond
	r.Now = func() time.Time { return clock }
	if _, err := r.Lookup(context.Background(), syntheticIP); err != nil {
		t.Fatal(err)
	}
	mode.Store("down")
	clock = clock.Add(30 * time.Minute)
	if names, err := r.Lookup(context.Background(), syntheticIP); err != nil || names[0] != "app.example.com." {
		t.Fatalf("stale lookup = %v, %v", names, err)
	}
	clock = clock.Add(31 * time.Minute)
	if _, err := r.Lookup(context.Background(), syntheticIP); err == nil {
		t.Fatal("stale answer outlived its bound")
	}
	// A reachable node that no longer knows the name is final.
	clock = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	mode.Store("answer")
	if _, err := r.Lookup(context.Background(), syntheticIP); err != nil {
		t.Fatal(err)
	}
	mode.Store("nxdomain")
	clock = clock.Add(5 * time.Minute)
	if _, err := r.Lookup(context.Background(), syntheticIP); !errors.Is(err, ErrPTRNotFound) {
		t.Fatalf("stale answer used despite a definitive miss: %v", err)
	}
}

type fakeNodes struct {
	mu    sync.Mutex
	nodes []TaggedNode
	calls int
}

func (f *fakeNodes) TaggedNodes(context.Context) ([]TaggedNode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.nodes, nil
}

func node(address string, online bool, tags ...string) TaggedNode {
	set := map[string]struct{}{}
	for _, tag := range tags {
		set[tag] = struct{}{}
	}
	return TaggedNode{Address: address, Tags: set, Online: online}
}

func endpointAddresses(endpoints []PTREndpoint) string {
	parts := make([]string, len(endpoints))
	for i, endpoint := range endpoints {
		parts[i] = endpoint.Address
	}
	return strings.Join(parts, ",")
}

func TestPTREndpointsFollowTagMembership(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	nodes := &fakeNodes{nodes: []TaggedNode{
		node("100.64.0.1", true, "tag:dgw-dns"),
		node("100.64.0.2", false, "tag:dgw-dns"),
		node("100.64.0.3", true, "tag:dgw-egress"),
	}}
	e := &PTREndpoints{Targets: []PTRTarget{{Kind: PTRTargetTag, Value: "tag:dgw-dns"}, {Kind: PTRTargetAddress, Value: "192.0.2.53:53"}}, Nodes: nodes, Now: func() time.Time { return clock }}
	endpoints, err := e.Resolve(context.Background(), "7.0.18.198.in-addr.arpa.")
	if err != nil || endpointAddresses(endpoints) != "100.64.0.1:53,192.0.2.53:53" || !endpoints[0].Tailnet || endpoints[1].Tailnet {
		t.Fatalf("endpoints = %+v, %v", endpoints, err)
	}
	// Membership changes are picked up without a restart once the short
	// cache expires.
	nodes.mu.Lock()
	nodes.nodes = []TaggedNode{node("100.64.0.4", true, "tag:dgw-dns")}
	nodes.mu.Unlock()
	if endpoints, _ := e.Resolve(context.Background(), ""); endpointAddresses(endpoints) != "100.64.0.1:53,192.0.2.53:53" {
		t.Fatalf("inventory was not cached: %+v", endpoints)
	}
	clock = clock.Add(6 * time.Second)
	if endpoints, _ := e.Resolve(context.Background(), ""); endpointAddresses(endpoints) != "100.64.0.4:53,192.0.2.53:53" {
		t.Fatalf("membership change ignored: %+v", endpoints)
	}
}

func TestTagMembersFallsBackToOfflineNodes(t *testing.T) {
	nodes := []TaggedNode{node("100.64.0.1", false, "tag:dgw-dns"), node("100.64.0.2", false, "tag:dgw-dns")}
	if got := strings.Join(TagMembers(nodes, "tag:dgw-dns"), ","); got != "100.64.0.1,100.64.0.2" {
		t.Fatalf("all-offline tag = %q", got)
	}
	if got := TagMembers(nodes, "tag:other"); len(got) != 0 {
		t.Fatalf("unmatched tag = %v", got)
	}
}

func TestPTREndpointsReportEmptyTag(t *testing.T) {
	e := &PTREndpoints{Targets: []PTRTarget{{Kind: PTRTargetTag, Value: "tag:dgw-dns"}}, Nodes: &fakeNodes{}}
	if _, err := e.Resolve(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "tag:dgw-dns") {
		t.Fatalf("empty tag err = %v", err)
	}
}

type fakeDNSConfig struct {
	config *TailnetDNS
	calls  int
}

func (f *fakeDNSConfig) DNSConfig(context.Context) (*TailnetDNS, error) {
	f.calls++
	return f.config, nil
}

func resolvers(addrs ...string) []string { return addrs }

func TestTailnetDNSResolversFollowsTailscaleSelection(t *testing.T) {
	config := &TailnetDNS{
		Resolvers:         resolvers("100.64.0.1", "https://dns.example.test/dns-query", "100.64.0.2:5353"),
		FallbackResolvers: resolvers("192.0.2.1"),
		Routes: map[string][]string{
			"in-addr.arpa":            resolvers("192.0.2.9"),
			"18.198.in-addr.arpa.":    resolvers("100.64.0.5"),
			"64.100.in-addr.arpa.":    nil, // answered inside Tailscale
			"0.18.198.in-addr.arpa.":  resolvers("https://doh.example.test"),
			"corp.example.com.":       resolvers("192.0.2.10"),
			"7.0.18.198.in-addr.arpa": resolvers(),
		},
	}
	for _, test := range []struct{ qname, want string }{
		{"7.0.18.198.in-addr.arpa.", "100.64.0.5:53"},
		{"1.0.64.100.in-addr.arpa.", "192.0.2.9:53"},
		{"app.example.com.", "100.64.0.1:53,100.64.0.2:5353"},
	} {
		if got := strings.Join(TailnetDNSResolvers(config, test.qname), ","); got != test.want {
			t.Fatalf("TailnetDNSResolvers(%q) = %q, want %q", test.qname, got, test.want)
		}
	}
	if got := strings.Join(TailnetDNSResolvers(&TailnetDNS{FallbackResolvers: resolvers("192.0.2.1")}, "x."), ","); got != "192.0.2.1:53" {
		t.Fatalf("fallback = %q", got)
	}
}

func TestPTREndpointsAutoRereadsTailnetDNS(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	source := &fakeDNSConfig{config: &TailnetDNS{Resolvers: resolvers("100.64.0.1")}}
	e := &PTREndpoints{Targets: []PTRTarget{{Kind: PTRTargetAuto}}, DNS: source, Now: func() time.Time { return clock }}
	if endpoints, err := e.Resolve(context.Background(), "7.0.18.198.in-addr.arpa."); err != nil || endpointAddresses(endpoints) != "100.64.0.1:53" || endpoints[0].Tailnet {
		t.Fatalf("auto endpoints = %+v, %v", endpoints, err)
	}
	source.config = &TailnetDNS{Resolvers: resolvers("100.64.0.2")}
	clock = clock.Add(6 * time.Second)
	if endpoints, _ := e.Resolve(context.Background(), "7.0.18.198.in-addr.arpa."); endpointAddresses(endpoints) != "100.64.0.2:53" {
		t.Fatalf("auto did not pick up changed DNS settings: %+v", endpoints)
	}
	source.config = &TailnetDNS{}
	clock = clock.Add(6 * time.Second)
	if _, err := e.Resolve(context.Background(), "7.0.18.198.in-addr.arpa."); err == nil {
		t.Fatal("auto with no resolvers gave no error")
	}
}

func TestReverseName(t *testing.T) {
	if got := reverseName(netip.MustParseAddr("198.18.0.7")); got != "7.0.18.198.in-addr.arpa." {
		t.Fatalf("v4 = %q", got)
	}
	if got := reverseName(netip.MustParseAddr("2001:db8::1")); got != "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." {
		t.Fatalf("v6 = %q", got)
	}
}

type syncMutex = sync.Mutex

// newFakeDNSWithQuery answers each PTR query with the name reply returns
// for the raw query.
func newFakeDNSWithQuery(t *testing.T, reply func([]byte) string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if err := query.Unpack(buffer[:n]); err != nil {
				continue
			}
			name := reply(append([]byte(nil), buffer[:n]...))
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions, Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(name)},
			}}}
			packed, _ := response.Pack()
			conn.WriteTo(packed, from)
		}
	}()
	return conn.LocalAddr().String()
}

// clientSubnetOf returns a query's EDNS Client Subnet as a prefix string.
func clientSubnetOf(query []byte) string {
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil {
		return ""
	}
	for _, additional := range message.Additionals {
		opt, ok := additional.Body.(*dnsmessage.OPTResource)
		if !ok {
			continue
		}
		for _, option := range opt.Options {
			if option.Code == 8 && len(option.Data) >= 4 {
				addr, ok := netip.AddrFromSlice(option.Data[4:])
				if !ok {
					return ""
				}
				return netip.PrefixFrom(addr.Unmap(), int(option.Data[2])).String()
			}
		}
	}
	return ""
}
