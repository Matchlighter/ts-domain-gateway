package domain

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSliceCutMatchesTheLayoutTable(t *testing.T) {
	for _, test := range []struct {
		prefix string
		index  int
		want   string
	}{
		{"198.18.0.0/17", 0, "198.18.0.0/19"},
		{"198.18.0.0/17", 1, "198.18.32.0/19"},
		{"198.18.128.0/17", 2, "198.18.192.0/19"},
		{"198.19.0.0/17", 1, "198.19.32.0/19"},
		{"198.19.128.0/17", 3, "198.19.224.0/19"},
	} {
		got, err := Slice{Index: test.index, Count: 4}.Cut(netip.MustParsePrefix(test.prefix))
		if err != nil || got.String() != test.want {
			t.Fatalf("Cut(%s, index %d) = %s, %v; want %s", test.prefix, test.index, got, err, test.want)
		}
	}
	if got, err := (Slice{}).Cut(netip.MustParsePrefix("10.254.0.0/18")); err != nil || got.String() != "10.254.0.0/18" {
		t.Fatalf("zero slice = %s, %v", got, err)
	}
	if _, err := (Slice{Index: 0, Count: 4}).Cut(netip.MustParsePrefix("10.0.0.0/29")); err == nil {
		t.Fatal("a /29 was cut into four 2-address slices")
	}
}

func TestSliceValidate(t *testing.T) {
	for _, bad := range []Slice{{Count: 3}, {Index: 4, Count: 4}, {Index: -1, Count: 4}, {Index: 1}} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("accepted slice %+v", bad)
		}
	}
	for _, good := range []Slice{{}, {Index: 0, Count: 1}, {Index: 3, Count: 4}} {
		if err := good.Validate(); err != nil {
			t.Fatalf("rejected slice %+v: %v", good, err)
		}
	}
}

func openTestSliceStore(t *testing.T, path string, slice Slice) (*SliceStore, *[]string) {
	t.Helper()
	var mu sync.Mutex
	logged := &[]string{}
	url := ""
	if path != "" {
		url = "sqlite://" + path
	}
	store, err := OpenSliceStore(context.Background(), url, SliceStoreOptions{Slice: slice, Lease: time.Hour, Logf: func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		*logged = append(*logged, fmt.Sprintf(format, args...))
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store, logged
}

func TestTwoNodesAllocateOnlyInTheirOwnSlices(t *testing.T) {
	dir := t.TempDir()
	dns1, _ := openTestSliceStore(t, filepath.Join(dir, "dns1.db"), Slice{Index: 0, Count: 4})
	dns2, _ := openTestSliceStore(t, filepath.Join(dir, "dns2.db"), Slice{Index: 1, Count: 4})
	gateways := []string{"198.18.0.0/17", "198.18.128.0/17"}
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	issued := map[netip.Addr]string{}
	for gi, gateway := range gateways {
		prefix := netip.MustParsePrefix(gateway)
		for ni, node := range []*SliceStore{dns1, dns2} {
			slice, _ := Slice{Index: ni, Count: 4}.Cut(prefix)
			for i := 0; i < 200; i++ {
				// Both nodes see the same names, as they do when Tailscale
				// queries every resolver at once.
				name := fmt.Sprintf("host%d.example.com", i)
				ip, err := node.Allocate(context.Background(), nil, gateway, []netip.Prefix{prefix}, name, now, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				if !slice.Contains(ip) {
					t.Fatalf("node %d issued %s for gateway %d, outside its slice %s", ni, ip, gi, slice)
				}
				key := fmt.Sprintf("%s %s node%d", gateway, name, ni)
				if prior, ok := issued[ip]; ok {
					t.Fatalf("%s issued to both %q and %q", ip, prior, key)
				}
				issued[ip] = key
			}
		}
	}
}

func TestSliceStoreStartsAtTheNameHash(t *testing.T) {
	prefix := netip.MustParsePrefix("198.18.0.0/17")
	a, _ := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	b, _ := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	now := time.Now()
	first, _ := a.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	second, _ := b.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	if first != second {
		t.Fatalf("one name started at %s and %s", first, second)
	}
	if first == netip.MustParseAddr("198.18.0.1") {
		t.Fatal("allocation started at the bottom of the slice")
	}
	other, _ := a.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "other.example.com", now, time.Hour)
	if other == first {
		t.Fatal("two names shared an address")
	}
}

func TestSliceStoreRefusesNestedRangesButKeepsServing(t *testing.T) {
	store, logged := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	now := time.Now()
	outer := netip.MustParsePrefix("198.18.0.0/17")
	ip, err := store.Allocate(context.Background(), nil, outer.String(), []netip.Prefix{outer}, "app.example.com", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	inner := netip.MustParsePrefix("198.18.0.0/18")
	if _, err := store.Allocate(context.Background(), nil, inner.String(), []netip.Prefix{inner}, "new.example.com", now, time.Hour); err == nil {
		t.Fatal("allocated from a range nested inside a known one")
	}
	if len(*logged) == 0 || !strings.Contains((*logged)[0], "overlaps") {
		t.Fatalf("nested range was not logged: %q", *logged)
	}
	if mapping, found, _ := store.Lookup(context.Background(), nil, ip, now, time.Hour); !found || mapping.Domain != "app.example.com" {
		t.Fatalf("known name stopped resolving: %#v, %v", mapping, found)
	}
	// Identical ranges under separate grants are fine.
	if _, err := store.Allocate(context.Background(), nil, outer.String(), []netip.Prefix{outer}, "more.example.com", now, time.Hour); err != nil {
		t.Fatal(err)
	}
	// Once the outer range has gone unused for a whole lease, the nested one
	// may be used.
	later := now.Add(2 * time.Hour)
	if _, err := store.Allocate(context.Background(), nil, inner.String(), []netip.Prefix{inner}, "new.example.com", later, time.Hour); err != nil {
		t.Fatalf("retired range still blocked a new one: %v", err)
	}
}

func TestSliceStoreRefusesRangesTooSmallToCut(t *testing.T) {
	store, logged := openTestSliceStore(t, "", Slice{Index: 0, Count: 4})
	small := netip.MustParsePrefix("198.18.0.0/29")
	if _, err := store.Allocate(context.Background(), nil, small.String(), []netip.Prefix{small}, "app.example.com", time.Now(), time.Hour); err == nil {
		t.Fatal("allocated from a range too small to cut")
	}
	if len(*logged) == 0 || !strings.Contains((*logged)[0], "too small") {
		t.Fatalf("logged %q", *logged)
	}
}

func TestSliceStoreFillsWarnsAndReusesExpiredAddresses(t *testing.T) {
	store, logged := openTestSliceStore(t, "", Slice{Index: 1, Count: 4})
	prefix := netip.MustParsePrefix("198.18.0.0/26") // index 1 owns 198.18.0.16/28: 16 addresses
	now := time.Now()
	for i := 0; i < 16; i++ {
		if _, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, fmt.Sprintf("h%d.example.com", i), now, time.Hour); err != nil {
			t.Fatalf("allocation %d: %v", i, err)
		}
	}
	if _, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "full.example.com", now, time.Hour); err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("full slice gave err = %v", err)
	}
	warned := false
	for _, line := range *logged {
		warned = warned || strings.Contains(line, "% full")
	}
	if !warned {
		t.Fatalf("no 80%% warning: %q", *logged)
	}
	if used, usable, _ := store.SliceUsage(prefix, now, time.Hour); used != 16 || usable != 16 {
		t.Fatalf("usage = %d of %d", used, usable)
	}
	if _, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "full.example.com", now.Add(2*time.Hour), time.Hour); err != nil {
		t.Fatalf("expired addresses were not reused: %v", err)
	}
}

func TestSliceStoreNeverIssuesTheRangeNetworkAddress(t *testing.T) {
	store, _ := openTestSliceStore(t, "", Slice{})
	prefix := netip.MustParsePrefix("198.18.0.0/30")
	seen := map[netip.Addr]bool{}
	for i := 0; i < 3; i++ {
		ip, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, fmt.Sprintf("h%d.example.com", i), time.Now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if ip == prefix.Addr() || seen[ip] {
			t.Fatalf("issued %s", ip)
		}
		seen[ip] = true
	}
	if _, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "h3.example.com", time.Now(), time.Hour); err == nil {
		t.Fatal("issued the network address")
	}
}

func TestSliceStoreUsesLaterRangesWhenTheFirstIsFull(t *testing.T) {
	store, _ := openTestSliceStore(t, "", Slice{})
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.254.0.0/30"), netip.MustParsePrefix("10.254.1.0/30")}
	var last netip.Addr
	for i := 0; i < 4; i++ {
		ip, err := store.Allocate(context.Background(), nil, "g", prefixes, fmt.Sprintf("h%d.example.com", i), time.Now(), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		last = ip
	}
	if !prefixes[1].Contains(last) {
		t.Fatalf("fourth name got %s, want the second range", last)
	}
}

func TestSliceStorePersistsAndAnswersOtherSlices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{Index: 2, Count: 4})
	prefix := netip.MustParsePrefix("198.18.0.0/17")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ip, err := store.Allocate(context.Background(), nil, prefix.String(), []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	// The same file reopened with a different index still answers for the
	// mapping: a node serves every mapping it knows, in any slice.
	reopened, _ := openTestSliceStore(t, path, Slice{Index: 0, Count: 4})
	if mapping, found, _ := reopened.Lookup(context.Background(), nil, ip, now.Add(time.Minute), time.Hour); !found || mapping.Domain != "app.example.com" {
		t.Fatalf("PTR after reopen = %#v, %v", mapping, found)
	}
	if got, found, _ := reopened.LookupKey(context.Background(), nil, prefix.String(), "app.example.com", now.Add(time.Minute), time.Hour); !found || got != ip {
		t.Fatalf("A after reopen = %s, %v", got, found)
	}
	if _, found, _ := reopened.Lookup(context.Background(), nil, ip, now.Add(2*time.Hour), time.Hour); found {
		t.Fatal("expired mapping resolved after reopen")
	}
}

func TestSliceStorePersistsLastSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{})
	prefix := netip.MustParsePrefix("198.18.0.0/17")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ip, _ := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	store.Lookup(context.Background(), nil, ip, now.Add(50*time.Minute), time.Hour)
	store.Close()
	reopened, _ := openTestSliceStore(t, path, Slice{})
	if _, found, _ := reopened.Lookup(context.Background(), nil, ip, now.Add(100*time.Minute), time.Hour); !found {
		t.Fatal("a renewed lease was not written to disk")
	}
}

func TestSliceStoreMigratesTheOldTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	old, err := OpenAllocationStore(context.Background(), "sqlite://"+path)
	if err != nil {
		t.Fatal(err)
	}
	prefix := netip.MustParsePrefix("10.254.0.0/18")
	now := time.Now()
	ip, err := old.Allocate(context.Background(), NewAllocator(), prefix.String(), []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expiredIP, err := old.Allocate(context.Background(), NewAllocator(), prefix.String(), []netip.Prefix{prefix}, "gone.example.com", now.Add(-2*time.Hour), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	store, logged := openTestSliceStore(t, path, Slice{Index: 1, Count: 4})
	if mapping, found, _ := store.Lookup(context.Background(), nil, ip, now, time.Hour); !found || mapping.Domain != "app.example.com" {
		t.Fatalf("migrated mapping = %#v, %v", mapping, found)
	}
	if _, found, _ := store.Lookup(context.Background(), nil, expiredIP, now, time.Hour); found {
		t.Fatal("an expired row was migrated")
	}
	if len(*logged) == 0 || !strings.Contains((*logged)[0], "migrated 1") {
		t.Fatalf("logged %q", *logged)
	}
	store.Close()
	// The migration runs once.
	again, logged := openTestSliceStore(t, path, Slice{Index: 1, Count: 4})
	if len(*logged) != 0 {
		t.Fatalf("migration ran twice: %q", *logged)
	}
	if _, found, _ := again.Lookup(context.Background(), nil, ip, now, time.Hour); !found {
		t.Fatal("migrated mapping lost on reopen")
	}
}

func TestSliceStoreDatabaseFailureKeepsKnownNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dns.db")
	store, _ := openTestSliceStore(t, path, Slice{})
	prefix := netip.MustParsePrefix("198.18.0.0/17")
	now := time.Now()
	ip, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "app.example.com", now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	later := now.Add(30 * time.Minute)
	if got, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "app.example.com", later, time.Hour); err != nil || got != ip {
		t.Fatalf("known name after database failure = %s, %v", got, err)
	}
	if _, found, _ := store.Lookup(context.Background(), nil, ip, later, time.Hour); !found {
		t.Fatal("PTR failed after database failure")
	}
	if _, err := store.Allocate(context.Background(), nil, "g", []netip.Prefix{prefix}, "new.example.com", later, time.Hour); err == nil {
		t.Fatal("a new mapping succeeded without a database")
	}
}

func TestOpenSliceStoreRejectsOtherDatabases(t *testing.T) {
	if _, err := OpenSliceStore(context.Background(), "postgres://db/x", SliceStoreOptions{}); err == nil {
		t.Fatal("accepted a PostgreSQL URL")
	}
	if _, err := OpenSliceStore(context.Background(), "", SliceStoreOptions{Slice: Slice{Count: 3}}); err == nil {
		t.Fatal("accepted an invalid slice")
	}
}
