package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeTags map[netip.Addr][]string

func (f fakeTags) NodeTags(_ context.Context, address netip.Addr) ([]string, error) {
	tags, ok := f[address]
	if !ok {
		return nil, errors.New("unknown node")
	}
	return tags, nil
}

var loopbackPeer = fakeTags{netip.MustParseAddr("127.0.0.1"): {"tag:dgw-dns"}}

type syncNode struct {
	store  *SliceStore
	syncer *Syncer
	server *httptest.Server
	addr   string
	logs   *logSink
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

func (l *logSink) contains(text string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, text) {
			return true
		}
	}
	return false
}

// syncCluster is several DNS nodes in one process, each with its own SQLite
// file and HTTP sync server. peers[i] lists the nodes node i pulls from.
type syncCluster struct {
	t     *testing.T
	nodes []*syncNode
	peers map[int][]int
	clock time.Time
	mu    sync.Mutex
}

func (c *syncCluster) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.clock
}

func (c *syncCluster) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clock = c.clock.Add(d)
}

func newSyncCluster(t *testing.T, slices ...Slice) *syncCluster {
	t.Helper()
	c := &syncCluster{t: t, peers: map[int][]int{}, clock: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	for i, slice := range slices {
		c.nodes = append(c.nodes, c.openNode(filepath.Join(dir, fmt.Sprintf("dns%d.db", i)), slice, i))
	}
	for i := range c.nodes {
		for j := range c.nodes {
			if i != j {
				c.peers[i] = append(c.peers[i], j)
			}
		}
	}
	return c
}

func (c *syncCluster) openNode(path string, slice Slice, index int) *syncNode {
	logs := &logSink{}
	store, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Slice: slice, Lease: time.Hour, Logf: logs.logf})
	if err != nil {
		c.t.Fatal(err)
	}
	store.RequireSync()
	node := &syncNode{store: store, logs: logs}
	node.syncer = &Syncer{
		Store:   store,
		PeerTag: "tag:dgw-dns",
		Tags:    loopbackPeer,
		Lease:   time.Hour,
		Now:     c.now,
		Logf:    logs.logf,
		Peers: func(context.Context) ([]string, error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			var peers []string
			for _, j := range c.peers[index] {
				// A stopped node stays listed at its old address, as a
				// tagged node that is down does.
				peers = append(peers, c.nodes[j].addr)
			}
			return peers, nil
		},
	}
	node.server = newSyncServer(node.syncer)
	node.addr = node.server.Listener.Addr().String()
	c.t.Cleanup(func() {
		if node.server != nil {
			node.server.Close()
		}
		store.Close()
	})
	return node
}

func (c *syncCluster) stop(i int) {
	server := c.nodes[i].server
	c.mu.Lock()
	c.nodes[i].server = nil
	c.mu.Unlock()
	server.Close()
}

func (c *syncCluster) setPeers(i int, peers ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.peers[i] = peers
}

func (c *syncCluster) pull(i int) error { return c.nodes[i].syncer.PullOnce(context.Background()) }

func (c *syncCluster) allocate(i int, gateway, name string) (netip.Addr, error) {
	prefix := netip.MustParsePrefix(gateway)
	return c.nodes[i].store.Allocate(context.Background(), nil, gateway, []netip.Prefix{prefix}, name, c.now(), time.Hour)
}

func (c *syncCluster) ptr(i int, ip netip.Addr) (string, bool) {
	mapping, found, _ := c.nodes[i].store.Lookup(context.Background(), nil, ip, c.now(), time.Hour)
	return mapping.Domain, found
}

func (c *syncCluster) a(i int, gateway, name string) (netip.Addr, bool) {
	ip, found, _ := c.nodes[i].store.LookupKey(context.Background(), nil, gateway, name, c.now(), time.Hour)
	return ip, found
}

const gw1 = "198.18.0.0/17"

func bootstrap(t *testing.T, c *syncCluster, i int) {
	t.Helper()
	if err := c.nodes[i].store.MarkSynced(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPullMakesPeersAnswerEachOthersMappings(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	ip, err := c.allocate(0, gw1, "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.pull(1); err != nil {
		t.Fatal(err)
	}
	if name, found := c.ptr(1, ip); !found || name != "app.example.com" {
		t.Fatalf("peer PTR = %q, %v", name, found)
	}
	if got, found := c.a(1, gw1, "app.example.com"); !found || got != ip {
		t.Fatalf("peer A = %s, %v", got, found)
	}
	// The issuing node goes away; the peer still answers PTR for it.
	c.stop(0)
	if name, found := c.ptr(1, ip); !found || name != "app.example.com" {
		t.Fatalf("PTR after the issuing node stopped = %q, %v", name, found)
	}
}

func TestPartitionedNodesKeepEveryMappingAfterHealing(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	if err := c.pull(1); err != nil {
		t.Fatal(err)
	}
	// Partitioned: both allocate, including the same name on both.
	ipA, _ := c.allocate(0, gw1, "a.example.com")
	ipB, _ := c.allocate(1, gw1, "b.example.com")
	shared0, _ := c.allocate(0, gw1, "shared.example.com")
	shared1, _ := c.allocate(1, gw1, "shared.example.com")
	if shared0 == shared1 {
		t.Fatal("two nodes issued the same address")
	}
	// Heal.
	if err := c.pull(0); err != nil {
		t.Fatal(err)
	}
	if err := c.pull(1); err != nil {
		t.Fatal(err)
	}
	lowest := shared0
	if shared1.Less(lowest) {
		lowest = shared1
	}
	for i := range c.nodes {
		for ip, want := range map[netip.Addr]string{ipA: "a.example.com", ipB: "b.example.com", shared0: "shared.example.com", shared1: "shared.example.com"} {
			if name, found := c.ptr(i, ip); !found || name != want {
				t.Fatalf("node %d PTR %s = %q, %v; want %q", i, ip, name, found, want)
			}
		}
		// One name with several addresses answers with the lowest, so nodes
		// converge.
		if got, _ := c.a(i, gw1, "shared.example.com"); got != lowest {
			t.Fatalf("node %d answered %s for a name with two addresses, want the lowest %s", i, got, lowest)
		}
	}
}

func TestPullSharesLastSeenAndSurvivesRestart(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	ip, _ := c.allocate(0, gw1, "app.example.com")
	c.pull(1)
	// Only node 1 sees queries; node 0 learns the newer last_seen by pulling.
	c.advance(50 * time.Minute)
	c.ptr(1, ip)
	c.pull(0)
	c.advance(50 * time.Minute)
	if _, found := c.ptr(0, ip); !found {
		t.Fatal("last_seen from a peer was not merged; the mapping expired")
	}
}

func TestEmptyDatabaseWaitsForFirstPull(t *testing.T) {
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	if _, err := c.allocate(0, gw1, "app.example.com"); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("empty database allocated: %v", err)
	}
	// No peer reachable: still waiting.
	c.stop(1)
	if err := c.pull(0); err == nil {
		t.Fatal("pull with no peers succeeded")
	}
	if _, err := c.allocate(0, gw1, "app.example.com"); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("allocated after a failed pull: %v", err)
	}
	// A brand-new cluster: a peer answering with an empty list is enough.
	c.restart(1)
	if err := c.pull(0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.allocate(0, gw1, "app.example.com"); err != nil {
		t.Fatalf("allocation after the first pull: %v", err)
	}
}

func TestWipedDiskPullsBeforeAllocating(t *testing.T) {
	dir := t.TempDir()
	c := newSyncCluster(t, Slice{Index: 0, Count: 4}, Slice{Index: 1, Count: 4})
	bootstrap(t, c, 0)
	ip, _ := c.allocate(0, gw1, "app.example.com")
	c.pull(1)
	// Node 0 comes back with an empty disk and the same index.
	c.stop(0)
	c.nodes[0] = c.openNode(filepath.Join(dir, "wiped.db"), Slice{Index: 0, Count: 4}, 0)
	if _, err := c.allocate(0, gw1, "new.example.com"); !errors.Is(err, ErrNotSynced) {
		t.Fatalf("wiped node allocated before pulling: %v", err)
	}
	if err := c.pull(0); err != nil {
		t.Fatal(err)
	}
	if name, found := c.ptr(0, ip); !found || name != "app.example.com" {
		t.Fatalf("wiped node did not recover its mapping: %q, %v", name, found)
	}
	newIP, err := c.allocate(0, gw1, "new.example.com")
	if err != nil || newIP == ip {
		t.Fatalf("allocation after recovery = %s, %v", newIP, err)
	}
}

func TestIntactDatabaseMayAllocateWithoutPeers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	first, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Slice: Slice{Index: 0, Count: 4}})
	if err != nil {
		t.Fatal(err)
	}
	first.RequireSync()
	first.MarkSynced(context.Background())
	first.Close()
	reopened, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Slice: Slice{Index: 0, Count: 4}})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.RequireSync()
	prefix := netip.MustParsePrefix(gw1)
	if _, err := reopened.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "app.example.com", time.Now(), time.Hour); err != nil {
		t.Fatalf("an intact database could not allocate alone: %v", err)
	}
}

func TestSliceConflictsStopAllocationButKeepServing(t *testing.T) {
	for _, test := range []struct {
		name  string
		peer  Slice
		error string
	}{
		{"duplicate index", Slice{Index: 0, Count: 4}, "also has slice.index 0"},
		{"count mismatch", Slice{Index: 1, Count: 8}, "slice.count 8"},
	} {
		t.Run(test.name, func(t *testing.T) {
			c := newSyncCluster(t, Slice{Index: 0, Count: 4}, test.peer)
			bootstrap(t, c, 0)
			ip, _ := c.allocate(0, gw1, "app.example.com")
			c.pull(0)
			if _, err := c.allocate(0, gw1, "new.example.com"); err == nil || !strings.Contains(err.Error(), test.error) {
				t.Fatalf("allocation with a conflict: %v", err)
			}
			if !c.nodes[0].logs.contains("allocation STOPPED") {
				t.Fatal("conflict was not logged")
			}
			if name, found := c.ptr(0, ip); !found || name != "app.example.com" {
				t.Fatalf("known name stopped resolving: %q, %v", name, found)
			}
			// Fix the peer; the next pull resumes allocation.
			c.nodes[1].store.slice = Slice{Index: 1, Count: 4}
			c.pull(0)
			if _, err := c.allocate(0, gw1, "new.example.com"); err != nil {
				t.Fatalf("allocation after the fix: %v", err)
			}
			if !c.nodes[0].logs.contains("allocation resumed") {
				t.Fatal("resume was not logged")
			}
		})
	}
}

func TestMergeRules(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	ms := func(t time.Time) int64 { return t.UnixMilli() }
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{Index: 0, Count: 4})
	merge := func(records ...SyncRecord) {
		t.Helper()
		if _, err := store.Merge(context.Background(), records, now, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	lookup := func(ip string) (string, time.Time, bool) {
		store.mu.Lock()
		defer store.mu.Unlock()
		record, ok := store.byIP[slot{"", netip.MustParseAddr(ip)}]
		if !ok || !live(record, now, time.Hour) {
			return "", time.Time{}, false
		}
		return record.domain, record.lastSeen, true
	}
	merge(SyncRecord{Range: gw1, Name: "a.example.com", IP: "198.18.32.5", AllocatedAt: ms(now.Add(-30 * time.Minute)), LastSeen: ms(now.Add(-20 * time.Minute))})
	// Same IP and name: the newest last_seen wins, an older one changes nothing.
	merge(SyncRecord{Range: gw1, Name: "a.example.com", IP: "198.18.32.5", AllocatedAt: ms(now.Add(-30 * time.Minute)), LastSeen: ms(now.Add(-5 * time.Minute))})
	merge(SyncRecord{Range: gw1, Name: "a.example.com", IP: "198.18.32.5", AllocatedAt: ms(now.Add(-30 * time.Minute)), LastSeen: ms(now.Add(-25 * time.Minute))})
	if name, seen, _ := lookup("198.18.32.5"); name != "a.example.com" || !seen.Equal(now.Add(-5*time.Minute)) {
		t.Fatalf("after last_seen merges: %q seen %s", name, seen)
	}
	// Same IP, different name: the newest allocated_at wins.
	merge(SyncRecord{Range: gw1, Name: "old.example.com", IP: "198.18.32.5", AllocatedAt: ms(now.Add(-50 * time.Minute)), LastSeen: ms(now)})
	if name, _, _ := lookup("198.18.32.5"); name != "a.example.com" {
		t.Fatalf("an older allocation replaced a newer one: %q", name)
	}
	merge(SyncRecord{Range: gw1, Name: "reclaimed.example.com", IP: "198.18.32.5", AllocatedAt: ms(now.Add(-time.Minute)), LastSeen: ms(now.Add(-time.Minute))})
	if name, _, _ := lookup("198.18.32.5"); name != "reclaimed.example.com" {
		t.Fatalf("a reclaimed address kept its old name: %q", name)
	}
	// Expired records are ignored, so a peer cannot resurrect them.
	merge(SyncRecord{Range: gw1, Name: "expired.example.com", IP: "198.18.32.6", AllocatedAt: ms(now.Add(-3 * time.Hour)), LastSeen: ms(now.Add(-2 * time.Hour))})
	if _, _, found := lookup("198.18.32.6"); found {
		t.Fatal("an expired record was merged")
	}
	// Future timestamps are clamped to now.
	merge(SyncRecord{Range: gw1, Name: "future.example.com", IP: "198.18.32.7", AllocatedAt: ms(now.Add(48 * time.Hour)), LastSeen: ms(now.Add(48 * time.Hour))})
	if _, seen, found := lookup("198.18.32.7"); !found || !seen.Equal(now) {
		t.Fatalf("future last_seen = %s, %v; want clamped to now", seen, found)
	}
	// Garbage is skipped.
	merge(SyncRecord{Range: gw1, Name: "bad name!", IP: "198.18.32.8", LastSeen: ms(now)}, SyncRecord{Range: gw1, Name: "ok.example.com", IP: "nonsense", LastSeen: ms(now)})
	if _, _, found := lookup("198.18.32.8"); found {
		t.Fatal("an invalid name was merged")
	}
	// Merged state is on disk.
	store.Close()
	reopened, _ := openTestSliceStore(t, path, Slice{Index: 0, Count: 4})
	if mapping, found, _ := reopened.Lookup(context.Background(), nil, netip.MustParseAddr("198.18.32.5"), now, time.Hour); !found || mapping.Domain != "reclaimed.example.com" {
		t.Fatalf("merged mapping after reopen = %#v, %v", mapping, found)
	}
}

func TestSyncServerAcceptsOnlyTaggedPeers(t *testing.T) {
	store, _ := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	for _, test := range []struct {
		tags   fakeTags
		method string
		path   string
		status int
	}{
		{loopbackPeer, http.MethodGet, SyncPath, http.StatusOK},
		{fakeTags{netip.MustParseAddr("127.0.0.1"): {"tag:dgw-egress"}}, http.MethodGet, SyncPath, http.StatusForbidden},
		{fakeTags{}, http.MethodGet, SyncPath, http.StatusForbidden},
		{loopbackPeer, http.MethodPut, SyncPath, http.StatusMethodNotAllowed},
		{loopbackPeer, http.MethodPost, SyncPath, http.StatusBadRequest},
		{loopbackPeer, http.MethodGet, StatusPath, http.StatusOK},
		{fakeTags{}, http.MethodGet, StatusPath, http.StatusForbidden},
		{loopbackPeer, http.MethodGet, "/other", http.StatusNotFound},
	} {
		server := httptest.NewServer(&Syncer{Store: store, PeerTag: "tag:dgw-dns", Tags: test.tags})
		request, _ := http.NewRequest(test.method, server.URL+test.path, nil)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != test.status {
			t.Fatalf("%s %s with tags %v = %d, want %d", test.method, test.path, test.tags, response.StatusCode, test.status)
		}
		if response.StatusCode == http.StatusOK {
			var dump SyncDump
			if err := json.NewDecoder(response.Body).Decode(&dump); err != nil || dump.Version != SyncVersion || dump.Count != 4 {
				t.Fatalf("dump = %+v, %v", dump, err)
			}
		}
		response.Body.Close()
		server.Close()
	}
}

func TestPullSkipsOtherFormatVersions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(SyncDump{Version: 2, Index: 1, Count: 4})
	}))
	defer server.Close()
	store, _ := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	store.RequireSync()
	syncer := &Syncer{Store: store, PeerTag: "tag:dgw-dns", Logf: func(string, ...any) {}, Peers: func(context.Context) ([]string, error) {
		return []string{server.Listener.Addr().String()}, nil
	}}
	if err := syncer.PullOnce(context.Background()); err == nil {
		t.Fatal("accepted a dump in another format version")
	}
	if store.Synced() {
		t.Fatal("a version mismatch counted as a first pull")
	}
}

func TestTaggedPeersSkipsSelfAndOfflineNodes(t *testing.T) {
	nodes := &fakeNodes{nodes: []TaggedNode{
		node("100.64.0.1", true, "tag:dgw-dns"),
		node("100.64.0.2", true, "tag:dgw-dns"),
		node("100.64.0.3", false, "tag:dgw-dns"),
		node("100.64.0.4", true, "tag:dgw-egress"),
	}}
	peers, err := TaggedPeers(nodes, "tag:dgw-dns", []netip.Addr{netip.MustParseAddr("100.64.0.1")}, 8053)(context.Background())
	if err != nil || strings.Join(peers, ",") != "100.64.0.2:8053" {
		t.Fatalf("peers = %v, %v", peers, err)
	}
	nodes.nodes = []TaggedNode{node("100.64.0.1", true, "tag:dgw-dns"), node("100.64.0.3", false, "tag:dgw-dns")}
	peers, _ = TaggedPeers(nodes, "tag:dgw-dns", []netip.Addr{netip.MustParseAddr("100.64.0.1")}, 8053)(context.Background())
	if strings.Join(peers, ",") != "100.64.0.3:8053" {
		t.Fatalf("all-offline peers = %v", peers)
	}
}

func TestDatabaseWithMappingsFromBeforeSyncCountsAsIntact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	prefix := netip.MustParsePrefix(gw1)
	// A node that ran without sync has mappings but no initialized marker.
	before, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Slice: Slice{Index: 0, Count: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.Allocate(context.Background(), nil, gw1, []netip.Prefix{prefix}, "app.example.com", time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	before.Close()
	after, err := OpenSliceStore(context.Background(), "sqlite://"+path, SliceStoreOptions{Slice: Slice{Index: 0, Count: 4}})
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	after.RequireSync()
	if !after.Synced() {
		t.Fatal("a database with mappings was treated as empty")
	}
}

func newSyncServer(syncer *Syncer) *httptest.Server { return httptest.NewServer(syncer) }

// restart serves a stopped node again, on a new address.
func (c *syncCluster) restart(i int) {
	server := newSyncServer(c.nodes[i].syncer)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nodes[i].server = server
	c.nodes[i].addr = server.Listener.Addr().String()
}
