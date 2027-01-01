package domain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SyncVersion is the peer sync format version. A peer answering with another
// version is skipped.
const SyncVersion = 1

// SyncRecord is one mapping as peers exchange it. Times are Unix
// milliseconds.
type SyncRecord struct {
	Range       string `json:"range"`
	Name        string `json:"name"`
	IP          string `json:"ip"`
	AllocatedAt int64  `json:"allocated_at"`
	LastSeen    int64  `json:"last_seen"`
}

// SyncDump is a node's full list of live mappings, with its slice so peers
// can detect a duplicate index or a count mismatch.
type SyncDump struct {
	Version int          `json:"version"`
	Index   int          `json:"index"`
	Count   int          `json:"count"`
	Records []SyncRecord `json:"records"`
}

func unixMilli(t time.Time) int64 { return t.UnixMilli() }

// Dump returns every live mapping this node knows.
func (s *SliceStore) Dump(now time.Time, lease time.Duration) SyncDump {
	s.mu.Lock()
	defer s.mu.Unlock()
	dump := SyncDump{Version: SyncVersion, Index: s.slice.Index, Count: s.slice.count(), Records: make([]SyncRecord, 0, len(s.byIP))}
	for ip, record := range s.byIP {
		if !live(record, now, lease) {
			continue
		}
		dump.Records = append(dump.Records, SyncRecord{Range: record.gateway, Name: record.domain, IP: ip.String(), AllocatedAt: unixMilli(record.allocatedAt), LastSeen: unixMilli(record.lastSeen)})
	}
	sort.Slice(dump.Records, func(i, j int) bool { return dump.Records[i].IP < dump.Records[j].IP })
	return dump
}

type mergeChange struct {
	ip     netip.Addr
	record *sliceRecord
}

// Merge applies a peer's records:
//   - keyed by IP;
//   - same IP and name: keep the newest last_seen;
//   - same IP, different name: the newest allocated_at wins (a reclaimed
//     address), with ties broken by name so every node picks the same one;
//   - expired records are ignored, so peers cannot resurrect them;
//   - timestamps in the future are clamped to now.
//
// Changes are written in one transaction before memory is updated, so a
// failed write leaves both untouched for the next pull. It returns how many
// mappings were added or changed.
func (s *SliceStore) Merge(ctx context.Context, records []SyncRecord, now time.Time, lease time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	staged := map[netip.Addr]*sliceRecord{}
	for _, incoming := range records {
		ip, err := netip.ParseAddr(incoming.IP)
		if err != nil || incoming.Range == "" || incoming.Name == "" {
			continue
		}
		name, ok := NormalName(incoming.Name)
		if !ok {
			continue
		}
		allocatedAt := time.UnixMilli(incoming.AllocatedAt)
		lastSeen := time.UnixMilli(incoming.LastSeen)
		if allocatedAt.After(now) {
			allocatedAt = now
		}
		if lastSeen.After(now) {
			lastSeen = now
		}
		candidate := &sliceRecord{gateway: incoming.Range, domain: name, allocatedAt: allocatedAt, lastSeen: lastSeen}
		if !live(candidate, now, lease) {
			continue
		}
		current := staged[ip]
		if current == nil {
			current = s.byIP[ip]
		}
		next := mergeRecord(current, candidate, now, lease)
		if next == nil {
			continue
		}
		staged[ip] = next
	}
	if len(staged) == 0 {
		return 0, nil
	}
	final := make([]mergeChange, 0, len(staged))
	for ip, record := range staged {
		final = append(final, mergeChange{ip: ip, record: record})
	}
	if s.db != nil {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		defer tx.Rollback()
		for _, change := range final {
			r := change.record
			if _, err := tx.ExecContext(ctx, `INSERT INTO dgw_mappings (ip, gateway, domain, allocated_at, last_seen) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT (ip) DO UPDATE SET gateway = excluded.gateway, domain = excluded.domain, allocated_at = excluded.allocated_at, last_seen = excluded.last_seen`,
				change.ip.String(), r.gateway, r.domain, r.allocatedAt.UnixNano(), r.lastSeen.UnixNano()); err != nil {
				return 0, err
			}
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	for _, change := range final {
		change.record.persisted = change.record.lastSeen
		if existing, ok := s.byIP[change.ip]; ok && existing.gateway == change.record.gateway && existing.domain == change.record.domain {
			existing.lastSeen = change.record.lastSeen
			existing.persisted = change.record.lastSeen
			s.noteRangesLocked(existing.prefixes, existing.lastSeen)
			continue
		}
		s.insertLocked(change.ip, change.record)
	}
	return len(final), nil
}

// mergeRecord returns the record to keep at an address, or nil to keep
// current unchanged.
func mergeRecord(current, candidate *sliceRecord, now time.Time, lease time.Duration) *sliceRecord {
	if current == nil || !live(current, now, lease) {
		return candidate
	}
	if current.gateway == candidate.gateway && current.domain == candidate.domain {
		if !candidate.lastSeen.After(current.lastSeen) {
			return nil
		}
		next := *current
		next.lastSeen = candidate.lastSeen
		return &next
	}
	switch {
	case candidate.allocatedAt.After(current.allocatedAt):
		return candidate
	case candidate.allocatedAt.Before(current.allocatedAt):
		return nil
	case sliceKey(candidate.gateway, candidate.domain) > sliceKey(current.gateway, current.domain):
		return candidate
	}
	return nil
}

// NodeTagSource reports the tags of the tailnet node using an address. Peer
// sync uses it to accept requests only from DNS peers.
type NodeTagSource interface {
	NodeTags(context.Context, netip.Addr) ([]string, error)
}

// Syncer serves this node's mappings to DNS peers and pulls theirs: on start
// and every Interval. Pulls repair missed updates, new nodes and wiped disks.
type Syncer struct {
	Store   *SliceStore
	PeerTag string
	// Peers returns the host:port of every peer to pull from.
	Peers func(context.Context) ([]string, error)
	Tags  NodeTagSource
	Dial  func(ctx context.Context, network, address string) (net.Conn, error)
	// Interval between full pulls. Default DefaultPullInterval. Until the first successful
	// pull the node retries every 10s.
	Interval time.Duration
	Lease    time.Duration
	Now      func() time.Time
	Logf     func(string, ...any)

	clientOnce sync.Once
	client     *http.Client

	mu           sync.Mutex
	lastConflict string
	conflictLog  time.Time
	lastPull     map[string]time.Time
	waitLogged   bool
}

func (y *Syncer) now() time.Time {
	if y.Now != nil {
		return y.Now()
	}
	return time.Now()
}

func (y *Syncer) lease() time.Duration { return durationOr(y.Lease, time.Hour) }

func (y *Syncer) logf(format string, args ...any) {
	if y.Logf != nil {
		y.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (y *Syncer) httpClient() *http.Client {
	y.clientOnce.Do(func() {
		transport := &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}
		if y.Dial != nil {
			transport.DialContext = y.Dial
		}
		y.client = &http.Client{Transport: transport, Timeout: 15 * time.Second}
	})
	return y.client
}

// DefaultPullInterval is the time between full pulls. Pulls repair what
// pushes missed, so they can be infrequent.
const DefaultPullInterval = 15 * time.Minute

// SyncPath is the HTTP path peers pull from.
const SyncPath = "/v1/mappings"

// ServeHTTP answers a peer's pull with this node's full list. Only callers
// carrying the peer tag are answered.
func (y *Syncer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != SyncPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	addrPort, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || y.Tags == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	tags, err := y.Tags.NodeTags(r.Context(), addrPort.Addr().Unmap())
	if err != nil || !hasTag(tags, y.PeerTag) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(y.Store.Dump(y.now(), y.lease()))
}

func hasTag(tags []string, tag string) bool {
	for _, candidate := range tags {
		if candidate == tag {
			return true
		}
	}
	return false
}

// Serve answers peers on listener until ctx ends.
func (y *Syncer) Serve(ctx context.Context, listener net.Listener) error {
	server := &http.Server{Handler: y, ReadHeaderTimeout: 10 * time.Second, BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() { <-ctx.Done(); _ = server.Close() }()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return ctx.Err()
	}
	return err
}

// Run pulls from peers until ctx ends.
func (y *Syncer) Run(ctx context.Context) {
	for {
		_ = y.PullOnce(ctx)
		wait := durationOr(y.Interval, DefaultPullInterval)
		if !y.Store.Synced() {
			wait = 10 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// PullResult is one peer's outcome in a pull round.
type PullResult struct {
	Peer    string
	Dump    SyncDump
	Merged  int
	Err     error
	Skipped bool
}

// PullOnce fetches every peer's full list in parallel and merges it. One
// successful pull is enough for an empty database to start allocating. Peer
// slices are checked each round: a duplicate index or a count mismatch stops
// allocation until it is fixed.
func (y *Syncer) PullOnce(ctx context.Context) error {
	peers, err := y.Peers(ctx)
	if err != nil {
		y.logf("domain-gateway: finding DNS peers failed: %v", err)
		return err
	}
	if len(peers) == 0 {
		y.noPeers()
		return errors.New("no DNS peers found")
	}
	results := make([]PullResult, len(peers))
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func(i int, peer string) {
			defer wg.Done()
			results[i] = y.pull(ctx, peer)
		}(i, peer)
	}
	wg.Wait()
	self := y.Store.SliceConfig()
	var conflicts []string
	succeeded := 0
	var errs []error
	for _, result := range results {
		if result.Err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", result.Peer, result.Err))
			continue
		}
		succeeded++
		if result.Dump.Count != self.Count {
			conflicts = append(conflicts, fmt.Sprintf("peer %s has slice.count %d, this node has %d", result.Peer, result.Dump.Count, self.Count))
		} else if result.Dump.Index == self.Index {
			conflicts = append(conflicts, fmt.Sprintf("peer %s also has slice.index %d", result.Peer, self.Index))
		}
	}
	if len(errs) != 0 {
		y.logf("domain-gateway: pulling from %d of %d DNS peers failed: %v", len(errs), len(peers), errors.Join(errs...))
	}
	y.setConflict(conflicts)
	if succeeded > 0 {
		if !y.Store.Synced() {
			y.logf("domain-gateway: first pull from a DNS peer complete; allocation enabled")
		}
		if err := y.Store.MarkSynced(ctx); err != nil {
			y.logf("domain-gateway: recording the first pull failed: %v", err)
		}
	}
	if succeeded == 0 {
		if !y.Store.Synced() {
			y.logf("domain-gateway: no DNS peer answered; new names get SERVFAIL until one does (use -bootstrap only for a cluster's first node)")
		}
		return errors.Join(errs...)
	}
	return nil
}

func (y *Syncer) noPeers() {
	if y.Store.Synced() {
		return
	}
	y.mu.Lock()
	defer y.mu.Unlock()
	if !y.waitLogged {
		y.waitLogged = true
		y.logf("domain-gateway: no DNS peers with %s found and this database is empty; new names get SERVFAIL until a peer answers (use -bootstrap only for a cluster's first node)", y.PeerTag)
	}
}

func (y *Syncer) setConflict(conflicts []string) {
	reason := strings.Join(conflicts, "; ")
	y.Store.SetConflict(reason)
	y.mu.Lock()
	defer y.mu.Unlock()
	now := y.now()
	switch {
	case reason != "" && (reason != y.lastConflict || now.Sub(y.conflictLog) >= time.Hour):
		y.conflictLog = now
		y.logf("domain-gateway: ERROR: allocation STOPPED: %s. Every DNS node needs the same slice.count and its own slice.index. Known names are still served.", reason)
	case reason == "" && y.lastConflict != "":
		y.logf("domain-gateway: slice conflict resolved; allocation resumed")
	}
	y.lastConflict = reason
}

func (y *Syncer) pull(ctx context.Context, peer string) PullResult {
	result := PullResult{Peer: peer}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+peer+SyncPath, nil)
	if err != nil {
		result.Err = err
		return result
	}
	response, err := y.httpClient().Do(request)
	if err != nil {
		result.Err = err
		return result
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		result.Err = fmt.Errorf("HTTP %s", response.Status)
		return result
	}
	// Full dumps are small: 10k names is about 1MB.
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&result.Dump); err != nil {
		result.Err = fmt.Errorf("decoding: %w", err)
		return result
	}
	if result.Dump.Version != SyncVersion {
		result.Err = fmt.Errorf("sync format version %d, want %d", result.Dump.Version, SyncVersion)
		return result
	}
	merged, err := y.Store.Merge(ctx, result.Dump.Records, y.now(), y.lease())
	if err != nil {
		result.Err = fmt.Errorf("merging: %w", err)
		return result
	}
	result.Merged = merged
	y.mu.Lock()
	if y.lastPull == nil {
		y.lastPull = map[string]time.Time{}
	}
	y.lastPull[peer] = y.now()
	y.mu.Unlock()
	return result
}

// TaggedPeers lists the sync address of every node carrying tag except this
// node itself. Offline nodes are skipped unless that leaves none.
func TaggedPeers(nodes TaggedNodeSource, tag string, self []netip.Addr, port int) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		inventory, err := nodes.TaggedNodes(ctx)
		if err != nil {
			return nil, err
		}
		var others []TaggedNode
		for _, node := range inventory {
			address, err := netip.ParseAddr(node.Address)
			if err != nil || containsAddr(self, address) {
				continue
			}
			others = append(others, node)
		}
		var peers []string
		for _, address := range TagMembers(others, tag) {
			peers = append(peers, net.JoinHostPort(address, strconv.Itoa(port)))
		}
		return peers, nil
	}
}

func containsAddr(addrs []netip.Addr, address netip.Addr) bool {
	for _, candidate := range addrs {
		if candidate == address {
			return true
		}
	}
	return false
}
