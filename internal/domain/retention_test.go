package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

// tinyRange gives slice index 0 of 4 a /30: three usable addresses, since
// the range's own network address is never issued.
const tinyRange = "198.18.0.0/28"

func fillTiny(t *testing.T, c *syncCluster, node int) {
	t.Helper()
	for i := 0; i < 3; i++ {
		if _, err := c.allocate(node, tinyRange, fmt.Sprintf("h%d.example.com", i)); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	if _, err := c.allocate(node, tinyRange, "extra.example.com"); err == nil {
		t.Fatal("slice was not full")
	}
}

func TestExpiredAddressIsReusedOnlyAfterPullingEveryPeer(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4}, Slice{Index: 2, Count: 4})
	bootstrap(t, c, 0)
	fillTiny(t, c, 0)
	c.advance(2 * time.Hour) // past retention
	// No pull since the mappings expired: not reusable.
	if _, err := c.allocate(0, tinyRange, "new.example.com"); err == nil {
		t.Fatal("reused an address before pulling from any peer")
	}
	// One peer unreachable: still not reusable.
	c.stop(2)
	c.pull(0)
	if _, err := c.allocate(0, tinyRange, "new.example.com"); err == nil {
		t.Fatal("reused an address while a known peer was unreachable")
	}
	// Every known peer pulled after the expiry: reusable.
	c.setPeers(0, 1)
	if err := c.pull(0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.allocate(0, tinyRange, "new.example.com"); err != nil {
		t.Fatalf("expired address not reused after a full pull round: %v", err)
	}
}

func TestIsolatedNodeNeverReusesAddresses(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	fillTiny(t, c, 0)
	c.stop(1)
	c.advance(48 * time.Hour)
	c.pull(0)
	if _, err := c.allocate(0, tinyRange, "new.example.com"); err == nil {
		t.Fatal("an isolated node reused an address")
	}
}

func TestExpiredMappingIsNotResurrectedByAPeerThatWasOffline(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	ip, _ := c.allocate(0, gw1, "app.example.com")
	c.pull(1)
	c.stop(1)
	c.advance(2 * time.Hour)
	// Node 1 comes back still holding the mapping on disk.
	c.restart(1)
	c.pull(0)
	c.pull(1)
	if _, found := c.ptr(0, ip); found {
		t.Fatal("a peer that was offline brought back an expired mapping")
	}
	if _, found := c.ptr(1, ip); found {
		t.Fatal("the offline peer still answers an expired mapping")
	}
}

func TestPruneDeletesReusableMappings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{})
	prefix := netip.MustParsePrefix(gw1)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	store.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "old.example.com", now, time.Hour)
	keep, _ := store.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "new.example.com", now.Add(90*time.Minute), time.Hour)
	if pruned, err := store.Prune(context.Background(), now.Add(2*time.Hour), time.Hour); err != nil || pruned != 1 {
		t.Fatalf("pruned %d, %v", pruned, err)
	}
	store.Close()
	reopened, _ := openTestSliceStore(t, path, Slice{})
	records := reopened.Dump(now.Add(2*time.Hour), time.Hour).Records
	if len(records) != 1 || records[0].IP != keep.String() {
		t.Fatalf("after prune: %+v", records)
	}
}

func TestLastSeenIsWrittenAtMostHourly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Lease: DefaultRetention})
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix(gw1)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ip, _ := store.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "app.example.com", now, DefaultRetention)
	persisted := func() int64 {
		var lastSeen int64
		if err := store.db.QueryRow(`SELECT last_seen FROM dgw_mappings WHERE ip = ?`, ip.String()).Scan(&lastSeen); err != nil {
			t.Fatal(err)
		}
		return lastSeen
	}
	store.Lookup(context.Background(), nil, ip, now.Add(30*time.Minute), DefaultRetention)
	if got := persisted(); got != now.UnixNano() {
		t.Fatal("last_seen was written within the hour")
	}
	store.Lookup(context.Background(), nil, ip, now.Add(61*time.Minute), DefaultRetention)
	if got := persisted(); got != now.Add(61*time.Minute).UnixNano() {
		t.Fatal("last_seen was not written after an hour")
	}
	store.Close()
}

func TestNameLimitCapsNewNamesPerClient(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	other := netip.MustParseAddr("100.64.0.3")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["198.18.0.0/17"],"resources":[{"domain":"*.example.com"}]}]`)}
	store, _ := openTestSliceStore(t, "", Slice{})
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	service := &Service{
		Identity:  fakeIdentity{source: caps, other: caps},
		Gateways:  map[string]Gateway{},
		Lifecycle: &AllocationLifecycle{Store: store, Lease: time.Hour, Now: func() time.Time { return clock }},
		NameLimit: &NameLimit{Max: 2, Logf: func(string, ...any) {}},
	}
	for _, name := range []string{"a.example.com", "b.example.com"} {
		if _, outcome := service.DNSAnswer(context.Background(), source, name); outcome != DNSSynthesized {
			t.Fatalf("%s refused", name)
		}
	}
	if _, outcome := service.DNSAnswer(context.Background(), source, "c.example.com"); outcome != DNSUnavailable {
		t.Fatal("third new name was allowed")
	}
	if _, outcome := service.DNSAnswer(context.Background(), source, "a.example.com"); outcome != DNSSynthesized {
		t.Fatal("a known name was refused")
	}
	if _, outcome := service.DNSAnswer(context.Background(), other, "c.example.com"); outcome != DNSSynthesized {
		t.Fatal("another client was limited")
	}
	clock = clock.Add(2 * time.Hour)
	if _, outcome := service.DNSAnswer(context.Background(), source, "d.example.com"); outcome != DNSSynthesized {
		t.Fatal("old names still counted after the lease")
	}
}
