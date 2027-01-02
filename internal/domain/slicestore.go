package domain

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"math/bits"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Slice is a DNS node's fixed share of every synthetic range. Count is a
// power of two, so each range is cut into Count equal sub-prefixes and this
// node allocates only in sub-prefix Index. Index must be unique per DNS node
// across the tailnet; Count must be the same on every DNS node.
type Slice struct {
	Index int `json:"index"`
	Count int `json:"count"`
}

// Validate reports whether s is usable. The zero value means one node owning
// whole ranges.
func (s Slice) Validate() error {
	if s.Count == 0 && s.Index == 0 {
		return nil
	}
	if s.Count < 1 || s.Count&(s.Count-1) != 0 {
		return fmt.Errorf("slice.count %d must be a power of two", s.Count)
	}
	if s.Index < 0 || s.Index >= s.Count {
		return fmt.Errorf("slice.index %d must be from 0 to %d", s.Index, s.Count-1)
	}
	return nil
}

func (s Slice) count() int {
	if s.Count == 0 {
		return 1
	}
	return s.Count
}

// minSliceAddresses is the smallest slice accepted; anything smaller is a
// range too small to cut.
const minSliceAddresses = 4

// Cut returns this slice's sub-prefix of prefix:
// slice start = range start + index x (range size / count).
func (s Slice) Cut(prefix netip.Prefix) (netip.Prefix, error) {
	prefix = prefix.Masked()
	shift := bits.TrailingZeros(uint(s.count()))
	sliceBits := prefix.Bits() + shift
	hostBits := prefix.Addr().BitLen() - sliceBits
	if hostBits < bits.Len(minSliceAddresses-1) {
		return netip.Prefix{}, fmt.Errorf("range %s is too small to cut into %d slices", prefix, s.count())
	}
	if hostBits > 32 {
		return netip.Prefix{}, fmt.Errorf("range %s is too large to slice", prefix)
	}
	start, ok := addOffset(prefix.Addr(), uint64(s.Index)<<hostBits)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("range %s cannot hold slice %d", prefix, s.Index)
	}
	return netip.PrefixFrom(start, sliceBits), nil
}

// addOffset returns addr + offset, or false on overflow.
func addOffset(addr netip.Addr, offset uint64) (netip.Addr, bool) {
	if addr.Is4() {
		b := addr.As4()
		sum := uint64(binary.BigEndian.Uint32(b[:])) + offset
		if sum > 0xffffffff {
			return netip.Addr{}, false
		}
		binary.BigEndian.PutUint32(b[:], uint32(sum))
		return netip.AddrFrom4(b), true
	}
	b := addr.As16()
	lo := binary.BigEndian.Uint64(b[8:])
	hi := binary.BigEndian.Uint64(b[:8])
	lo, carry := bits.Add64(lo, offset, 0)
	hi, carry = bits.Add64(hi, 0, carry)
	if carry != 0 {
		return netip.Addr{}, false
	}
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return netip.AddrFrom16(b), true
}

// nameHash picks where a name starts probing inside a slice. Starting at a
// hash rather than the bottom avoids handing out recently freed addresses
// first.
func nameHash(name string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(name)))
	return h.Sum64()
}

// sliceRecord is one synthetic mapping. Expiry is lastSeen + lease.
type sliceRecord struct {
	gateway     string
	domain      string
	allocatedAt time.Time
	lastSeen    time.Time
	// persisted is the lastSeen value last written to disk.
	persisted time.Time
	prefixes  []netip.Prefix
	// replicated is set once a peer is known to hold this mapping: it came
	// from a peer, a peer acknowledged our push, or a pull showed it there.
	// It is memory only; after a restart the next pull sets it again.
	replicated bool
}

// SliceStore is a DNS node's own allocation state: a local SQLite file, fully
// loaded into an in-memory index, with allocation confined to this node's
// slice. Rows are keyed by IP so that, once peers replicate, one name may
// hold several addresses. A nil database keeps state in memory only.
type SliceStore struct {
	db    *sql.DB
	slice Slice
	logf  func(string, ...any)

	mu    sync.Mutex
	byIP  map[slot]*sliceRecord
	byKey map[string][]netip.Addr
	// ranges holds every range in recent use, with when it was last used,
	// to detect nested ranges. A range unused for a whole lease is dropped.
	ranges  map[netip.Prefix]time.Time
	refused map[string]time.Time
	warned  map[netip.Prefix]time.Time

	// initialized is false only for a database that started empty and has
	// not yet pulled from a peer or been bootstrapped. It cannot know which
	// of its own addresses are already in use, so it must not allocate.
	initialized  bool
	syncRequired bool
	// conflict, when set, is why allocation is stopped: a peer with the same
	// slice index or a different slice count.
	conflict string
	// perIdentity is reported to peers; every DNS node must agree on it.
	perIdentity bool
	// waiters are woken when a mapping for their name arrives from a peer.
	waiters map[string][]chan struct{}
	// lease is the retention used for write pacing.
	lease time.Duration
	// reuseHorizon: an expired address may be reused only if it expired
	// before this time. With peers, it advances only when a pull round
	// reached every known peer, so an isolated node never reuses addresses.
	// Without peers it is always now.
	reuseHorizon time.Time
}

// DefaultRetention is how long a mapping lives without being queried.
const DefaultRetention = 30 * 24 * time.Hour

// lastSeenWriteInterval paces last_seen writes: at most hourly, and often
// enough for short leases.
func lastSeenWriteInterval(lease time.Duration) time.Duration {
	if lease <= 0 {
		return time.Hour
	}
	return min(time.Hour, lease/4)
}

// ErrNotSynced is returned by Allocate while a node with an empty database
// waits for its first pull from a peer.
var ErrNotSynced = errors.New("waiting for the first pull from a DNS peer before allocating")

// SliceStoreOptions configures OpenSliceStore.
type SliceStoreOptions struct {
	Slice Slice
	// Lease is the retention: how long a mapping lives unseen. It also sets
	// the last_seen write pacing and migrates rows from the old schema.
	Lease time.Duration
	Logf  func(string, ...any)
	Now   func() time.Time
}

const sliceSchema = `CREATE TABLE IF NOT EXISTS dgw_mappings (
	scope TEXT NOT NULL DEFAULT '',
	ip TEXT NOT NULL,
	gateway TEXT NOT NULL,
	domain TEXT NOT NULL,
	allocated_at BIGINT NOT NULL,
	last_seen BIGINT NOT NULL,
	PRIMARY KEY (scope, ip)
);
CREATE INDEX IF NOT EXISTS dgw_mappings_gateway_domain ON dgw_mappings (gateway, domain);
CREATE TABLE IF NOT EXISTS dgw_meta (
	key TEXT NOT NULL PRIMARY KEY,
	value TEXT NOT NULL
)`

// OpenSliceStore opens sqlite://path, or memory-only state for an empty URL.
// Live rows from the previous (gateway, domain)-keyed table are migrated once;
// the old table is renamed, not dropped.
func OpenSliceStore(ctx context.Context, databaseURL string, options SliceStoreOptions) (*SliceStore, error) {
	if err := options.Slice.Validate(); err != nil {
		return nil, err
	}
	store := &SliceStore{
		slice:   options.Slice,
		logf:    options.Logf,
		byIP:    map[slot]*sliceRecord{},
		byKey:   map[string][]netip.Addr{},
		ranges:  map[netip.Prefix]time.Time{},
		refused: map[string]time.Time{},
		warned:  map[netip.Prefix]time.Time{},
		lease:   options.Lease,
	}
	if store.logf == nil {
		store.logf = log.Printf
	}
	if databaseURL == "" {
		// Memory-only state always starts empty.
		return store, nil
	}
	u, err := url.Parse(databaseURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "sqlite" {
		return nil, fmt.Errorf("slice allocation needs a sqlite:// database, not %q", u.Scheme)
	}
	path, err := sqlitePath(u)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// One connection serializes writers and keeps PRAGMAs in effect.
	db.SetMaxOpenConns(1)
	store.db = db
	now := time.Now()
	if options.Now != nil {
		now = options.Now()
	}
	lease := options.Lease
	if lease <= 0 {
		lease = time.Hour
	}
	if err := store.open(ctx, now, lease); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func (s *SliceStore) open(ctx context.Context, now time.Time, lease time.Duration) error {
	for _, statement := range []string{`PRAGMA busy_timeout = 5000`, `PRAGMA journal_mode = WAL`} {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	for _, statement := range strings.Split(sliceSchema, ";\n") {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if err := s.migrate(ctx, now, lease); err != nil {
		return fmt.Errorf("migrating allocations: %w", err)
	}
	if err := s.addScope(ctx); err != nil {
		return fmt.Errorf("adding the identity scope column: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ip, gateway, domain, allocated_at, last_seen FROM dgw_mappings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw, gateway, domain string
		var allocatedAt, lastSeen int64
		if err := rows.Scan(&raw, &gateway, &domain, &allocatedAt, &lastSeen); err != nil {
			return err
		}
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("invalid stored address %q: %w", raw, err)
		}
		seen := time.Unix(0, lastSeen)
		s.insertLocked(slot{scopeOf(gateway), ip}, &sliceRecord{gateway: gateway, domain: domain, allocatedAt: time.Unix(0, allocatedAt), lastSeen: seen, persisted: seen})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// A database holding mappings, or marked initialized, is intact.
	var marker string
	err = s.db.QueryRowContext(ctx, `SELECT value FROM dgw_meta WHERE key = 'initialized'`).Scan(&marker)
	switch {
	case err == nil:
		s.initialized = true
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if len(s.byIP) != 0 && !s.initialized {
		return s.markInitialized(ctx)
	}
	return nil
}

func (s *SliceStore) markInitialized(ctx context.Context) error {
	s.initialized = true
	if s.db == nil {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO dgw_meta (key, value) VALUES ('initialized', '1')`)
	return err
}

// RequireSync makes an empty database wait for MarkSynced before allocating.
// It is used whenever peers are configured. It also stops reuse of expired
// addresses until SetReuseHorizon allows it.
func (s *SliceStore) RequireSync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncRequired = true
}

// reusableLocked reports whether an address held by record may be issued
// again: the mapping is past retention and, with peers, expired before the
// last pull round that reached every known peer.
func (s *SliceStore) reusableLocked(record *sliceRecord, now time.Time, lease time.Duration) bool {
	if live(record, now, lease) {
		return false
	}
	if !s.syncRequired {
		return true
	}
	return record.lastSeen.Add(lease).Before(s.reuseHorizon)
}

// SetReuseHorizon allows reuse of addresses that expired before t. The
// syncer calls it with the start time of a pull round that reached every
// known peer, so no peer can still hold a newer last_seen.
func (s *SliceStore) SetReuseHorizon(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.After(s.reuseHorizon) {
		s.reuseHorizon = t
	}
}

// Prune deletes mappings that may be reused, from memory and disk.
func (s *SliceStore) Prune(ctx context.Context, now time.Time, lease time.Duration) (int, error) {
	s.mu.Lock()
	var gone []slot
	for key, record := range s.byIP {
		if s.reusableLocked(record, now, lease) {
			gone = append(gone, key)
		}
	}
	s.mu.Unlock()
	if len(gone) == 0 {
		return 0, nil
	}
	if s.db != nil {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		defer tx.Rollback()
		for _, key := range gone {
			if _, err := tx.ExecContext(ctx, `DELETE FROM dgw_mappings WHERE scope = ? AND ip = ? AND last_seen < ?`, key.scope, key.ip.String(), now.Add(-lease).UnixNano()); err != nil {
				return 0, err
			}
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := 0
	for _, key := range gone {
		if record, ok := s.byIP[key]; ok && s.reusableLocked(record, now, lease) {
			s.removeKeyLocked(sliceKey(record.gateway, record.domain), key.ip)
			delete(s.byIP, key)
			pruned++
		}
	}
	return pruned, nil
}

// MarkSynced records that this node completed a pull from a peer, or was
// bootstrapped as a cluster's first node, so it may allocate.
func (s *SliceStore) MarkSynced(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized {
		return nil
	}
	return s.markInitialized(ctx)
}

// Synced reports whether this node may allocate as far as its own state is
// concerned.
func (s *SliceStore) Synced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.initialized || !s.syncRequired
}

// SetConflict stops allocation with a reason, or resumes it with "". Known
// mappings are still served.
func (s *SliceStore) SetConflict(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conflict = reason
}

// SetPerIdentity records whether this node scopes mappings by identity, so
// peers can refuse to mix scoped and unscoped mappings.
func (s *SliceStore) SetPerIdentity(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.perIdentity = on
}

// PerIdentity reports SetPerIdentity's value.
func (s *SliceStore) PerIdentity() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.perIdentity
}

// SliceConfig returns this node's slice.
func (s *SliceStore) SliceConfig() Slice {
	return Slice{Index: s.slice.Index, Count: s.slice.count()}
}

// migrate copies live rows from domain_gateway_allocations, then renames it
// so the copy runs once.
func (s *SliceStore) migrate(ctx context.Context, now time.Time, lease time.Duration) error {
	var name string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'domain_gateway_allocations'`).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hasExpiry := true
	if _, err := tx.ExecContext(ctx, `SELECT expires_at FROM domain_gateway_allocations LIMIT 0`); err != nil {
		hasExpiry = false
	}
	query := `SELECT gateway, domain, ip, NULL FROM domain_gateway_allocations`
	if hasExpiry {
		query = `SELECT gateway, domain, ip, expires_at FROM domain_gateway_allocations`
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	type oldRow struct {
		gateway, domain, ip string
		expires             sql.NullInt64
	}
	var old []oldRow
	for rows.Next() {
		var row oldRow
		if err := rows.Scan(&row.gateway, &row.domain, &row.ip, &row.expires); err != nil {
			rows.Close()
			return err
		}
		old = append(old, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	migrated := 0
	for _, row := range old {
		// Without an expiry the old store gave the row a fresh default lease.
		lastSeen := now
		if row.expires.Valid {
			expires := time.Unix(0, row.expires.Int64)
			if !expires.After(now) {
				continue
			}
			if candidate := expires.Add(-lease); candidate.Before(now) {
				lastSeen = candidate
			}
		}
		if _, err := netip.ParseAddr(row.ip); err != nil {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO dgw_mappings (scope, ip, gateway, domain, allocated_at, last_seen) VALUES ('', ?, ?, ?, ?, ?)`, row.ip, row.gateway, row.domain, now.UnixNano(), lastSeen.UnixNano()); err != nil {
			return err
		}
		migrated++
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE domain_gateway_allocations RENAME TO domain_gateway_allocations_v1`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.logf("domain-gateway: migrated %d live allocations to the address-keyed table (old table kept as domain_gateway_allocations_v1)", migrated)
	return nil
}

// addScope rebuilds a dgw_mappings table from before identity scopes, keyed
// by ip alone, as one keyed by (scope, ip). Existing rows get the shared
// scope.
func (s *SliceStore) addScope(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `SELECT scope FROM dgw_mappings LIMIT 0`); err == nil {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`ALTER TABLE dgw_mappings RENAME TO dgw_mappings_unscoped`,
		`DROP INDEX IF EXISTS dgw_mappings_gateway_domain`,
		strings.Split(sliceSchema, ";\n")[0],
		strings.Split(sliceSchema, ";\n")[1],
		`INSERT INTO dgw_mappings (scope, ip, gateway, domain, allocated_at, last_seen) SELECT '', ip, gateway, domain, allocated_at, last_seen FROM dgw_mappings_unscoped`,
		`DROP TABLE dgw_mappings_unscoped`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Close closes the database, if any.
func (s *SliceStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func sliceKey(gateway, domain string) string { return gateway + "\x00" + domain }

// slot is where a mapping lives: its address within an identity scope. The
// scope is "" unless per-identity assignments are on, where it is the client
// identity and the same address can mean different names for different
// identities.
type slot struct {
	scope string
	ip    netip.Addr
}

// scopeSeparator splits a gateway key into its identity scope and ranges.
const scopeSeparator = "|"

// ScopedGateway returns the gateway key for ranges within an identity scope.
func ScopedGateway(scope, ranges string) string {
	if scope == "" {
		return ranges
	}
	return scope + scopeSeparator + ranges
}

// scopeOf returns the identity scope of a gateway key.
func scopeOf(gateway string) string {
	if i := strings.Index(gateway, scopeSeparator); i >= 0 {
		return gateway[:i]
	}
	return ""
}

func rangesOf(gateway string) string {
	if i := strings.Index(gateway, scopeSeparator); i >= 0 {
		return gateway[i+len(scopeSeparator):]
	}
	return gateway
}

func (s *SliceStore) insertLocked(at slot, record *sliceRecord) {
	ip := at.ip
	if old, ok := s.byIP[at]; ok {
		s.removeKeyLocked(sliceKey(old.gateway, old.domain), ip)
	}
	s.byIP[at] = record
	key := sliceKey(record.gateway, record.domain)
	ips := append(s.byKey[key], ip)
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	s.byKey[key] = ips
	record.prefixes = gatewayPrefixes(record.gateway)
	s.noteRangesLocked(record.prefixes, record.lastSeen)
}

func (s *SliceStore) noteRangesLocked(prefixes []netip.Prefix, at time.Time) {
	for _, prefix := range prefixes {
		if at.After(s.ranges[prefix]) {
			s.ranges[prefix] = at
		}
	}
}

func (s *SliceStore) removeKeyLocked(key string, ip netip.Addr) {
	ips := s.byKey[key]
	for i, candidate := range ips {
		if candidate == ip {
			ips = append(ips[:i], ips[i+1:]...)
			break
		}
	}
	if len(ips) == 0 {
		delete(s.byKey, key)
	} else {
		s.byKey[key] = ips
	}
}

// gatewayPrefixes parses a gateway key, which is the grant's comma-joined
// range list.
func gatewayPrefixes(gateway string) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(rangesOf(gateway), ",") {
		if prefix, err := netip.ParsePrefix(part); err == nil {
			out = append(out, prefix.Masked())
		}
	}
	return out
}

func live(record *sliceRecord, now time.Time, lease time.Duration) bool {
	return now.Before(record.lastSeen.Add(lease))
}

// liveKeyLocked returns the lowest live address for a name. Several can
// exist once peers replicate; answering with the lowest lets nodes converge.
func (s *SliceStore) liveKeyLocked(gateway, domain string, now time.Time, lease time.Duration) (netip.Addr, bool) {
	scope := scopeOf(gateway)
	for _, ip := range s.byKey[sliceKey(gateway, domain)] {
		if live(s.byIP[slot{scope, ip}], now, lease) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// touch records a query for a known mapping. The write to disk is debounced
// and best-effort: a failure is retried on a later query and never fails the
// answer.
func (s *SliceStore) touch(ctx context.Context, at slot, now time.Time) {
	s.mu.Lock()
	record, ok := s.byIP[at]
	if !ok {
		s.mu.Unlock()
		return
	}
	if now.After(record.lastSeen) {
		record.lastSeen = now
		s.noteRangesLocked(record.prefixes, now)
	}
	due := s.db != nil && record.lastSeen.Sub(record.persisted) >= lastSeenWriteInterval(s.lease)
	seen := record.lastSeen
	s.mu.Unlock()
	if !due {
		return
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE dgw_mappings SET last_seen = ? WHERE scope = ? AND ip = ? AND last_seen < ?`, seen.UnixNano(), at.scope, at.ip.String(), seen.UnixNano()); err != nil {
		s.logf("domain-gateway: recording last use of %s failed: %v", at.ip, err)
		return
	}
	s.mu.Lock()
	if record.persisted.Before(seen) {
		record.persisted = seen
	}
	s.mu.Unlock()
}

// LookupKey returns a live mapping for a name without needing its range to be
// currently granted.
func (s *SliceStore) LookupKey(ctx context.Context, _ *Allocator, gateway, domain string, now time.Time, lease time.Duration) (netip.Addr, bool, error) {
	s.mu.Lock()
	ip, ok := s.liveKeyLocked(gateway, domain, now, lease)
	s.mu.Unlock()
	if ok {
		s.touch(ctx, slot{scopeOf(gateway), ip}, now)
	}
	return ip, ok, nil
}

// Lookup answers PTR for any live mapping this node knows, in any slice, in
// the shared scope.
func (s *SliceStore) Lookup(ctx context.Context, a *Allocator, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error) {
	return s.LookupScoped(ctx, "", ip, now, lease)
}

// LookupScoped answers PTR for an address within an identity scope.
func (s *SliceStore) LookupScoped(ctx context.Context, scope string, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error) {
	s.mu.Lock()
	record, ok := s.byIP[slot{scope, ip}]
	var mapping Mapping
	if ok && live(record, now, lease) {
		mapping = Mapping{Gateway: record.gateway, Domain: record.domain}
	} else {
		ok = false
	}
	s.mu.Unlock()
	if ok {
		s.touch(ctx, slot{scope, ip}, now)
	}
	return mapping, ok, nil
}

// Load and Save exist for the AllocationStore interface. The store loads
// itself when opened and writes each mapping as it is made.
func (s *SliceStore) Load(context.Context, *Allocator) error { return nil }
func (s *SliceStore) Save(context.Context, *Allocator) error { return nil }

// Allocate returns the name's live mapping, or makes one in this node's slice
// of the first range with room. A new mapping is written to disk before it is
// returned; if that fails, so does the allocation.
func (s *SliceStore) Allocate(ctx context.Context, _ *Allocator, gateway string, prefixes []netip.Prefix, domain string, now time.Time, lease time.Duration) (netip.Addr, error) {
	s.mu.Lock()
	scope := scopeOf(gateway)
	if ip, ok := s.liveKeyLocked(gateway, domain, now, lease); ok {
		s.mu.Unlock()
		s.touch(ctx, slot{scope, ip}, now)
		return ip, nil
	}
	defer s.mu.Unlock()
	if s.conflict != "" {
		return netip.Addr{}, fmt.Errorf("allocation stopped: %s", s.conflict)
	}
	if s.syncRequired && !s.initialized {
		return netip.Addr{}, ErrNotSynced
	}
	if err := s.checkRangesLocked(gateway, prefixes, now, lease); err != nil {
		return netip.Addr{}, err
	}
	var errs []error
	for _, prefix := range prefixes {
		slice, err := s.slice.Cut(prefix)
		if err != nil {
			errs = append(errs, err)
			s.refuseLocked(prefix.String(), now, "domain-gateway: not allocating from %s: %v", prefix, err)
			continue
		}
		ip, ok := s.probeLocked(scope, prefix.Masked(), slice, domain, now, lease)
		if !ok {
			errs = append(errs, fmt.Errorf("slice %s of %s is full", slice, prefix))
			continue
		}
		record := &sliceRecord{gateway: gateway, domain: domain, allocatedAt: now, lastSeen: now, persisted: now}
		if s.db != nil {
			if _, err := s.db.ExecContext(ctx, `INSERT INTO dgw_mappings (scope, ip, gateway, domain, allocated_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (scope, ip) DO UPDATE SET gateway = excluded.gateway, domain = excluded.domain, allocated_at = excluded.allocated_at, last_seen = excluded.last_seen`,
				scope, ip.String(), gateway, domain, now.UnixNano(), now.UnixNano()); err != nil {
				return netip.Addr{}, err
			}
		}
		s.insertLocked(slot{scope, ip}, record)
		s.noteUsageLocked(scope, prefix.Masked(), slice, now, lease)
		return ip, nil
	}
	return netip.Addr{}, fmt.Errorf("synthetic ranges exhausted: %w", errors.Join(errs...))
}

// checkRangesLocked refuses ranges that overlap a known range of a different
// size. Their slices would line up differently, so two DNS nodes could issue
// the same address.
func (s *SliceStore) checkRangesLocked(gateway string, prefixes []netip.Prefix, now time.Time, lease time.Duration) error {
	for known, used := range s.ranges {
		if now.Sub(used) >= lease {
			delete(s.ranges, known)
		}
	}
	for _, prefix := range prefixes {
		prefix = prefix.Masked()
		for known := range s.ranges {
			if known != prefix && known.Overlaps(prefix) {
				err := fmt.Errorf("range %s overlaps %s with a different size; gateway ranges must be identical or separate", prefix, known)
				s.refuseLocked(gateway, now, "domain-gateway: ERROR: not allocating for %s: %v", gateway, err)
				return err
			}
		}
	}
	for _, prefix := range prefixes {
		s.ranges[prefix.Masked()] = now
	}
	return nil
}

// refuseLocked logs a refusal at most once an hour per subject.
func (s *SliceStore) refuseLocked(subject string, now time.Time, format string, args ...any) {
	if last, ok := s.refused[subject]; ok && now.Sub(last) < time.Hour {
		return
	}
	s.refused[subject] = now
	s.logf(format, args...)
}

// probeLocked starts at hash(name) within the slice and walks forward to a
// free address. An expired mapping's address counts as free. The range's own
// network address is never issued.
func (s *SliceStore) probeLocked(scope string, rangePrefix, slice netip.Prefix, domain string, now time.Time, lease time.Duration) (netip.Addr, bool) {
	size := uint64(1) << (slice.Addr().BitLen() - slice.Bits())
	start := nameHash(domain) % size
	for i := uint64(0); i < size; i++ {
		ip, ok := addOffset(slice.Addr(), (start+i)%size)
		if !ok || ip == rangePrefix.Addr() {
			continue
		}
		if record, taken := s.byIP[slot{scope, ip}]; taken && !s.reusableLocked(record, now, lease) {
			continue
		}
		return ip, true
	}
	return netip.Addr{}, false
}

// noteUsageLocked warns when a slice reaches 80%, at most once an hour.
func (s *SliceStore) noteUsageLocked(scope string, rangePrefix, slice netip.Prefix, now time.Time, lease time.Duration) {
	size := uint64(1) << (slice.Addr().BitLen() - slice.Bits())
	usable := size
	if slice.Contains(rangePrefix.Addr()) {
		usable--
	}
	var used uint64
	for i := uint64(0); i < size; i++ {
		ip, _ := addOffset(slice.Addr(), i)
		if record, ok := s.byIP[slot{scope, ip}]; ok && live(record, now, lease) {
			used++
		}
	}
	if used*100 < usable*80 {
		return
	}
	warnKey := slice
	if scope != "" {
		// One warning an hour across all identity scopes.
		warnKey = netip.PrefixFrom(slice.Addr(), slice.Bits())
	}
	if last, ok := s.warned[warnKey]; ok && now.Sub(last) < time.Hour {
		return
	}
	s.warned[warnKey] = now
	s.logf("domain-gateway: WARNING: slice %s of %s is %d%% full (%d of %d); shorten the lease, lower slice.count or enlarge the range", slice, rangePrefix, used*100/usable, used, usable)
}

// SliceUsage reports live and usable addresses in this node's slice of
// prefix, in the shared scope.
func (s *SliceStore) SliceUsage(prefix netip.Prefix, now time.Time, lease time.Duration) (used, usable uint64, err error) {
	slice, err := s.slice.Cut(prefix)
	if err != nil {
		return 0, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	size := uint64(1) << (slice.Addr().BitLen() - slice.Bits())
	usable = size
	if slice.Contains(prefix.Masked().Addr()) {
		usable--
	}
	for i := uint64(0); i < size; i++ {
		ip, _ := addOffset(slice.Addr(), i)
		if record, ok := s.byIP[slot{"", ip}]; ok && live(record, now, lease) {
			used++
		}
	}
	return used, usable, nil
}

// KeyState returns the lowest live address for a name and whether a peer is
// known to hold it.
func (s *SliceStore) KeyState(gateway, domain string, now time.Time, lease time.Duration) (netip.Addr, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip, ok := s.liveKeyLocked(gateway, domain, now, lease)
	if !ok {
		return netip.Addr{}, false, false
	}
	return ip, true, s.byIP[slot{scopeOf(gateway), ip}].replicated
}

// WaitForKey waits up to timeout for a peer's mapping of a name to arrive
// and returns it.
func (s *SliceStore) WaitForKey(ctx context.Context, gateway, domain string, timeout time.Duration, now func() time.Time, lease time.Duration) (netip.Addr, bool) {
	key := sliceKey(gateway, domain)
	s.mu.Lock()
	if ip, ok := s.liveKeyLocked(gateway, domain, now(), lease); ok {
		s.mu.Unlock()
		return ip, true
	}
	if s.waiters == nil {
		s.waiters = map[string][]chan struct{}{}
	}
	wake := make(chan struct{})
	s.waiters[key] = append(s.waiters[key], wake)
	s.mu.Unlock()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-wake:
	case <-timer.C:
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	waiting := s.waiters[key]
	for i, candidate := range waiting {
		if candidate == wake {
			s.waiters[key] = append(waiting[:i], waiting[i+1:]...)
			break
		}
	}
	if len(s.waiters[key]) == 0 {
		delete(s.waiters, key)
	}
	return s.liveKeyLocked(gateway, domain, now(), lease)
}

func (s *SliceStore) wakeLocked(key string) {
	for _, wake := range s.waiters[key] {
		close(wake)
	}
	delete(s.waiters, key)
}

// MarkReplicated records that a peer holds these mappings.
func (s *SliceStore) MarkReplicated(records []SyncRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, record := range records {
		ip, err := netip.ParseAddr(record.IP)
		if err != nil {
			continue
		}
		if existing, ok := s.byIP[slot{scopeOf(record.Range), ip}]; ok && existing.gateway == record.Range && existing.domain == record.Name {
			existing.replicated = true
		}
	}
}

// Record returns one live mapping in sync form.
func (s *SliceStore) Record(gateway string, ip netip.Addr, now time.Time, lease time.Duration) (SyncRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.byIP[slot{scopeOf(gateway), ip}]
	if !ok || !live(record, now, lease) {
		return SyncRecord{}, false
	}
	return SyncRecord{Range: record.gateway, Name: record.domain, IP: ip.String(), AllocatedAt: unixMilli(record.allocatedAt), LastSeen: unixMilli(record.lastSeen)}, true
}

// Missing returns this node's live mappings that a peer's dump lacks or holds
// with a different name, so they can be pushed back to that peer.
func (s *SliceStore) Missing(peer SyncDump, now time.Time, lease time.Duration) []SyncRecord {
	has := make(map[string]string, len(peer.Records))
	for _, record := range peer.Records {
		has[scopeOf(record.Range)+"\x00"+record.IP] = sliceKey(record.Range, record.Name)
	}
	var missing []SyncRecord
	for _, record := range s.Dump(now, lease).Records {
		if has[scopeOf(record.Range)+"\x00"+record.IP] != sliceKey(record.Range, record.Name) {
			missing = append(missing, record)
		}
	}
	return missing
}
