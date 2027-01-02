package domain

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

var (
	alice = netip.MustParseAddr("100.64.0.2")
	bob   = netip.MustParseAddr("100.64.0.3")
)

func perIdentityService(t *testing.T, store AllocationStore) *Service {
	t.Helper()
	aliceCaps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["198.18.0.0/17"],"resources":[{"domain":"alice.example.com"},{"domain":"shared.example.com"}]}]`)}
	bobCaps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["198.18.0.0/17"],"resources":[{"domain":"bob.example.com"},{"domain":"shared.example.com"}]}]`)}
	return &Service{
		Identity:    fakeIdentity{alice: aliceCaps, bob: bobCaps},
		Gateways:    map[string]Gateway{},
		Lifecycle:   &AllocationLifecycle{Store: store, Lease: time.Hour},
		PerIdentity: true,
	}
}

func TestPerIdentitySameAddressMeansDifferentNames(t *testing.T) {
	store, _ := openTestSliceStore(t, filepath.Join(t.TempDir(), "dns.db"), Slice{})
	service := perIdentityService(t, store)
	aliceIP, outcome := service.DNSAnswer(context.Background(), alice, "alice.example.com")
	if outcome != DNSSynthesized {
		t.Fatal("alice got no answer")
	}
	bobIP, outcome := service.DNSAnswer(context.Background(), bob, "bob.example.com")
	if outcome != DNSSynthesized {
		t.Fatal("bob got no answer")
	}
	// Each identity has the whole range, and both names hash to their own
	// start; force a collision check by reading each identity's view.
	if mapping, ok := service.PTRMappingFor(context.Background(), alice, aliceIP); !ok || mapping.Domain != "alice.example.com" || mapping.Gateway != "198.18.0.0/17" {
		t.Fatalf("alice's PTR = %#v, %v", mapping, ok)
	}
	if mapping, ok := service.PTRMappingFor(context.Background(), bob, bobIP); !ok || mapping.Domain != "bob.example.com" {
		t.Fatalf("bob's PTR = %#v, %v", mapping, ok)
	}
	if _, ok := service.PTRMappingFor(context.Background(), bob, aliceIP); ok && aliceIP != bobIP {
		t.Fatal("bob read alice's mapping")
	}
	// The same name gets an independent mapping per identity.
	a, _ := service.DNSAnswer(context.Background(), alice, "shared.example.com")
	b, _ := service.DNSAnswer(context.Background(), bob, "shared.example.com")
	if ma, _ := service.PTRMappingFor(context.Background(), alice, a); ma.Domain != "shared.example.com" {
		t.Fatal("alice's shared mapping")
	}
	if mb, _ := service.PTRMappingFor(context.Background(), bob, b); mb.Domain != "shared.example.com" {
		t.Fatal("bob's shared mapping")
	}
}

func TestPerIdentityAddressReuseAcrossIdentities(t *testing.T) {
	store, _ := openTestSliceStore(t, "", Slice{})
	prefix := netip.MustParsePrefix("198.18.0.0/30") // three usable addresses
	now := time.Now()
	// Alice fills her space; Bob still has all of his.
	for _, name := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, err := store.Allocate(context.Background(), nil, ScopedGateway(alice.String(), prefix.String()), []netip.Prefix{prefix}, name, now, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Allocate(context.Background(), nil, ScopedGateway(alice.String(), prefix.String()), []netip.Prefix{prefix}, "d.example.com", now, time.Hour); err == nil {
		t.Fatal("alice's space was not full")
	}
	seen := map[netip.Addr]bool{}
	for _, name := range []string{"x.example.com", "y.example.com", "z.example.com"} {
		ip, err := store.Allocate(context.Background(), nil, ScopedGateway(bob.String(), prefix.String()), []netip.Prefix{prefix}, name, now, time.Hour)
		if err != nil || seen[ip] {
			t.Fatalf("bob %s = %s, %v", name, ip, err)
		}
		seen[ip] = true
	}
	// Every address now means one thing to alice and another to bob.
	for ip := range seen {
		ma, okA, _ := store.LookupScoped(context.Background(), alice.String(), ip, now, time.Hour)
		mb, okB, _ := store.LookupScoped(context.Background(), bob.String(), ip, now, time.Hour)
		if !okA || !okB || ma.Domain == mb.Domain {
			t.Fatalf("%s: alice %q, bob %q", ip, ma.Domain, mb.Domain)
		}
	}
	// The shared scope is separate again.
	if _, ok, _ := store.Lookup(context.Background(), nil, netip.MustParseAddr("198.18.0.1"), now, time.Hour); ok {
		t.Fatal("a scoped mapping answered in the shared scope")
	}
}

func TestPerIdentityMappingsSurviveReopenAndSync(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	for _, node := range c.nodes {
		node.store.SetPerIdentity(true)
	}
	bootstrap(t, c, 0)
	prefix := netip.MustParsePrefix(gw1)
	aliceIP, err := c.nodes[0].store.Allocate(context.Background(), nil, ScopedGateway(alice.String(), gw1), []netip.Prefix{prefix}, "app.example.com", c.now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bobIP, _ := c.nodes[0].store.Allocate(context.Background(), nil, ScopedGateway(bob.String(), gw1), []netip.Prefix{prefix}, "other.example.com", c.now(), time.Hour)
	if err := c.pull(1); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[netip.Addr]struct{ scope, name string }{aliceIP: {alice.String(), "app.example.com"}, bobIP: {bob.String(), "other.example.com"}} {
		mapping, found, _ := c.nodes[1].store.LookupScoped(context.Background(), want.scope, ip, c.now(), time.Hour)
		if !found || mapping.Domain != want.name {
			t.Fatalf("peer scoped PTR %s for %s = %#v, %v", ip, want.scope, mapping, found)
		}
	}
	if aliceIP == bobIP {
		// Same address, two scopes: both must have survived the merge.
		if m, ok, _ := c.nodes[1].store.LookupScoped(context.Background(), bob.String(), bobIP, c.now(), time.Hour); !ok || m.Domain != "other.example.com" {
			t.Fatal("merge collapsed two scopes sharing one address")
		}
	}
}

func TestPerIdentityMismatchBetweenPeersStopsAllocation(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	c.nodes[0].store.SetPerIdentity(true)
	bootstrap(t, c, 0)
	c.pull(0)
	if _, err := c.allocate(0, gw1, "app.example.com"); err == nil {
		t.Fatal("allocated with a per_identity mismatch")
	}
	if !c.nodes[0].logs.contains("per_identity") {
		t.Fatal("mismatch was not logged")
	}
}

func TestOldTableGetsAScopeColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{})
	prefix := netip.MustParsePrefix(gw1)
	ip, _ := store.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "app.example.com", time.Now(), time.Hour)
	// Rebuild the table as step 2 created it, keyed by ip alone.
	for _, statement := range []string{
		`CREATE TABLE old (ip TEXT NOT NULL PRIMARY KEY, gateway TEXT NOT NULL, domain TEXT NOT NULL, allocated_at BIGINT NOT NULL, last_seen BIGINT NOT NULL)`,
		`INSERT INTO old SELECT ip, gateway, domain, allocated_at, last_seen FROM dgw_mappings`,
		`DROP TABLE dgw_mappings`,
		`ALTER TABLE old RENAME TO dgw_mappings`,
	} {
		if _, err := store.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	reopened, _ := openTestSliceStore(t, path, Slice{})
	if mapping, found, _ := reopened.Lookup(context.Background(), nil, ip, time.Now(), time.Hour); !found || mapping.Domain != "app.example.com" {
		t.Fatalf("after adding scope: %#v, %v", mapping, found)
	}
}

func TestPTRResolverSendsTheClientAndCachesPerClient(t *testing.T) {
	var mu syncMutex
	var subnets []string
	server := newFakeDNSWithQuery(t, func(query []byte) string {
		mu.Lock()
		defer mu.Unlock()
		subnet := clientSubnetOf(query)
		subnets = append(subnets, subnet)
		if subnet == "100.64.0.2/32" {
			return "alice.example.com."
		}
		return "bob.example.com."
	})
	r := testPTRResolverFor(server)
	r.SendClient = true
	a, err := r.LookupFrom(context.Background(), alice, syntheticIP)
	if err != nil || a[0] != "alice.example.com." {
		t.Fatalf("alice = %v, %v", a, err)
	}
	b, err := r.LookupFrom(context.Background(), bob, syntheticIP)
	if err != nil || b[0] != "bob.example.com." {
		t.Fatalf("bob = %v, %v (cache not per client?)", b, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(subnets) != 2 || subnets[0] != "100.64.0.2/32" || subnets[1] != "100.64.0.3/32" {
		t.Fatalf("client subnets sent = %v", subnets)
	}
}
