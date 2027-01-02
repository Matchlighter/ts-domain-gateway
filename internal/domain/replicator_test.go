package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func (c *syncCluster) replicator(i int) *Replicator {
	return &Replicator{Store: c.nodes[i].store, Syncer: c.nodes[i].syncer, Now: c.now}
}

func (c *syncCluster) heartbeat() {
	for _, node := range c.nodes {
		node.syncer.HeartbeatOnce(context.Background())
	}
}

func (c *syncCluster) query(r *Replicator, name string) (netip.Addr, time.Duration, error) {
	prefix := netip.MustParsePrefix(gw1)
	lifecycle := AllocationLifecycle{Store: r, Lease: time.Hour, Now: c.now}
	start := time.Now()
	ip, err := lifecycle.Allocate(context.Background(), gw1, []netip.Prefix{prefix}, name)
	return ip, time.Since(start), err
}

func readyCluster(t *testing.T, slices ...Slice) *syncCluster {
	t.Helper()
	c := newSyncCluster(t, slices...)
	bootstrap(t, c, 0)
	for i := 1; i < len(c.nodes); i++ {
		if err := c.pull(i); err != nil {
			t.Fatal(err)
		}
	}
	c.heartbeat()
	return c
}

func TestOneNewNameQueriedOnBothNodesGetsOneAddress(t *testing.T) {
	c := readyCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	r0, r1 := c.replicator(0), c.replicator(1)
	// The non-preferred node returns as soon as the push lands. A long
	// PreferredWait keeps a slow CI runner from turning a late push into a
	// second address, which the design allows but this test checks against.
	r0.PreferredWait, r1.PreferredWait = 2*time.Second, 2*time.Second
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("host%d.example.com", i)
		var wg sync.WaitGroup
		var ip0, ip1 netip.Addr
		var err0, err1 error
		wg.Add(2)
		go func() { defer wg.Done(); ip0, _, err0 = c.query(r0, name) }()
		go func() { defer wg.Done(); ip1, _, err1 = c.query(r1, name) }()
		wg.Wait()
		if err0 != nil || err1 != nil {
			t.Fatal(err0, err1)
		}
		if ip0 != ip1 {
			t.Fatalf("%s got %s and %s", name, ip0, ip1)
		}
	}
}

func TestNoAddressEverMeansTwoNames(t *testing.T) {
	c := readyCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	var wg sync.WaitGroup
	for n := 0; n < 2; n++ {
		r := c.replicator(n)
		for i := 0; i < 40; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				if _, _, err := c.query(r, fmt.Sprintf("host%d.example.com", i)); err != nil {
					t.Error(err)
				}
			}(i)
		}
	}
	wg.Wait()
	for n := range c.nodes {
		c.pull(n)
	}
	for n := range c.nodes {
		seen := map[string]string{}
		for _, record := range c.nodes[n].store.Dump(c.now(), time.Hour).Records {
			if prior, ok := seen[record.IP]; ok && prior != record.Name {
				t.Fatalf("node %d: %s means %s and %s", n, record.IP, prior, record.Name)
			}
			seen[record.IP] = record.Name
		}
	}
}

func TestPeerAnswersPTRRightAfterTheIssuerStops(t *testing.T) {
	c := readyCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	r0 := c.replicator(0)
	// Find a name node 0 is preferred for, so node 0 issues it.
	name := ""
	for i := 0; name == ""; i++ {
		candidate := fmt.Sprintf("host%d.example.com", i)
		if PreferredIndex(candidate, []int{0, 1}) == 0 {
			name = candidate
		}
	}
	ip, _, err := c.query(r0, name)
	if err != nil {
		t.Fatal(err)
	}
	c.stop(0)
	if got, found := c.ptr(1, ip); !found || got != name {
		t.Fatalf("PTR through the peer = %q, %v", got, found)
	}
}

func TestIsolatedNodeAnswersLateAndHealthyNodesWin(t *testing.T) {
	c := readyCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4}, Slice{Index: 2, Count: 4})
	// Cut node 2 off: it can reach nobody, and nobody reaches it.
	c.setPeers(2)
	c.setPeers(0, 1)
	c.setPeers(1, 0)
	c.advance(time.Minute) // older contacts no longer count
	c.heartbeat()
	if got := c.nodes[2].syncer.Reachable(); len(got) != 0 {
		t.Fatalf("isolated node sees peers %v", got)
	}
	healthy, fastTime, err := c.query(c.replicator(0), "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	isolated, slowTime, err := c.query(c.replicator(2), "app.example.com")
	if err != nil {
		t.Fatalf("isolated node alone gave no answer: %v", err)
	}
	if fastTime >= 200*time.Millisecond || slowTime < 250*time.Millisecond {
		t.Fatalf("healthy answered in %s, isolated in %s", fastTime, slowTime)
	}
	if slice, _ := (Slice{Index: 2, Count: 4}).Cut(netip.MustParsePrefix(gw1)); !slice.Contains(isolated) || healthy == isolated {
		t.Fatalf("isolated node answered %s, healthy %s", isolated, healthy)
	}
	// Still cut off, the unreplicated name keeps its delay.
	if _, again, _ := c.query(c.replicator(2), "app.example.com"); again < 250*time.Millisecond {
		t.Fatalf("unreplicated name answered in %s while isolated", again)
	}
	// Heal: once a peer has it, it answers at once.
	c.setPeers(2, 0, 1)
	c.setPeers(0, 1, 2)
	c.heartbeat()
	if err := c.pull(0); err != nil { // pulls node 2's mapping; node 2 is marked replicated by the pull-back or its own pull
		t.Fatal(err)
	}
	if err := c.pull(2); err != nil {
		t.Fatal(err)
	}
	if _, quick, _ := c.query(c.replicator(2), "app.example.com"); quick >= 200*time.Millisecond {
		t.Fatalf("replicated name still delayed: %s", quick)
	}
}

func TestConcurrentQueriesForOneNameAllocateOnce(t *testing.T) {
	c := readyCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	r := c.replicator(1)
	var wg sync.WaitGroup
	ips := make([]netip.Addr, 10)
	for i := range ips {
		wg.Add(1)
		go func(i int) { defer wg.Done(); ips[i], _, _ = c.query(r, "app.example.com") }(i)
	}
	wg.Wait()
	for _, ip := range ips {
		if ip != ips[0] {
			t.Fatalf("one name got %v", ips)
		}
	}
	if got := len(c.nodes[1].store.Dump(c.now(), time.Hour).Records); got != 1 {
		t.Fatalf("%d mappings for one name", got)
	}
}

func TestPreferredIndexIsStableAndSpread(t *testing.T) {
	counts := map[int]int{}
	for i := 0; i < 1000; i++ {
		name := fmt.Sprintf("host%d.example.com", i)
		p := PreferredIndex(name, []int{0, 1, 2})
		if p != PreferredIndex(name, []int{2, 1, 0}) {
			t.Fatal("preference depends on peer order")
		}
		counts[p]++
	}
	for index, n := range counts {
		if n < 200 {
			t.Fatalf("index %d preferred for only %d of 1000 names", index, n)
		}
	}
}

func TestIsProtectedDoesNotAllocate(t *testing.T) {
	source := netip.MustParseAddr("100.64.0.2")
	caps := map[string]json.RawMessage{Capability: json.RawMessage(`[{"range":["198.18.0.0/17"],"resources":[{"domain":"app.example.com"}]}]`)}
	store, _ := openTestSliceStore(t, "", Slice{})
	service := &Service{Identity: fakeIdentity{source: caps}, Gateways: map[string]Gateway{}, Lifecycle: &AllocationLifecycle{Store: store, Lease: time.Hour}}
	if !service.IsProtected(context.Background(), source, "app.example.com.") {
		t.Fatal("protected name not recognized")
	}
	if service.IsProtected(context.Background(), source, "other.example.com") {
		t.Fatal("unprotected name recognized")
	}
	if got := len(store.Dump(time.Now(), time.Hour).Records); got != 0 {
		t.Fatalf("IsProtected allocated %d mappings", got)
	}
}
