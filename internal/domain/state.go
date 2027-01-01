package domain

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

type diskMapping struct{ Gateway, Domain, IP string }

// AllocationStore makes DNS allocation state durable. It is deliberately used
// only by the DNS authority; gateways recover names through PTR instead of
// reading this state.
type AllocationStore interface {
	Load(context.Context, *Allocator) error
	Save(context.Context, *Allocator) error
	Allocate(context.Context, *Allocator, string, []netip.Prefix, string, time.Time, time.Duration) (netip.Addr, error)
	LookupKey(context.Context, *Allocator, string, string, time.Time, time.Duration) (netip.Addr, bool, error)
	Lookup(context.Context, *Allocator, netip.Addr, time.Time, time.Duration) (Mapping, bool, error)
}

// AllocationLifecycle owns cache, durable-store, and legacy file-backed
// allocation behavior. Service asks it only for synthetic mappings.
type AllocationLifecycle struct {
	Allocator *Allocator
	Store     AllocationStore
	StatePath string
	Lease     time.Duration
	Now       func() time.Time
}

func (l AllocationLifecycle) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l AllocationLifecycle) lease() time.Duration {
	if l.Lease > 0 {
		return l.Lease
	}
	return time.Hour
}

func (l AllocationLifecycle) Allocate(ctx context.Context, gateway string, ranges []netip.Prefix, domain string) (netip.Addr, error) {
	now, lease := l.now(), l.lease()
	if l.Store != nil {
		if ip, found, err := l.Store.LookupKey(ctx, l.Allocator, gateway, domain, now, lease); err != nil || found {
			return ip, err
		}
		return l.Store.Allocate(ctx, l.Allocator, gateway, ranges, domain, now, lease)
	}
	if ip, found := l.Allocator.LookupKeyLive(gateway, domain, now); found {
		return ip, nil
	}
	ip, err := l.Allocator.Allocate(gateway, ranges, domain)
	if err == nil && l.StatePath != "" {
		err = l.Allocator.Save(l.StatePath)
	}
	return ip, err
}

// Known reports whether a live mapping for the name already exists.
func (l AllocationLifecycle) Known(ctx context.Context, gateway, domain string) bool {
	if l.Store != nil {
		_, found, err := l.Store.LookupKey(ctx, l.Allocator, gateway, domain, l.now(), l.lease())
		return err == nil && found
	}
	_, found := l.Allocator.LookupKeyLive(gateway, domain, l.now())
	return found
}

func (l AllocationLifecycle) Lookup(ctx context.Context, ip netip.Addr) (Mapping, bool) {
	if l.Store == nil {
		return l.Allocator.Lookup(ip)
	}
	mapping, ok, err := l.Store.Lookup(ctx, l.Allocator, ip, l.now(), l.lease())
	return mapping, err == nil && ok
}

// SQLStore persists allocations in either SQLite or PostgreSQL. It can be
// shared by DNS restarts, but there must still be one active DNS authority.
type SQLStore struct {
	db          *sql.DB
	postgres    bool
	mu          sync.Mutex
	lastRenewed map[string]time.Time
}

// OpenAllocationStore selects storage solely from databaseURL. Supported forms
// are sqlite://file/path (relative) and postgres://user:pass@host/database.
func OpenAllocationStore(ctx context.Context, databaseURL string) (*SQLStore, error) {
	u, err := url.Parse(databaseURL)
	if err != nil {
		return nil, err
	}
	var driver, dsn string
	store := &SQLStore{lastRenewed: map[string]time.Time{}}
	switch u.Scheme {
	case "sqlite":
		driver = "sqlite"
		dsn, err = sqlitePath(u)
		if err != nil {
			return nil, err
		}
	case "postgres":
		driver, dsn, store.postgres = "pgx", databaseURL, true
	default:
		return nil, fmt.Errorf("unsupported database scheme %q (want sqlite or postgres)", u.Scheme)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	store.db = db
	if !store.postgres {
		if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout = 5000`); err != nil {
			db.Close()
			return nil, err
		}
	}
	ipType := "TEXT"
	if store.postgres {
		ipType = "INET"
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS domain_gateway_allocations (
		gateway TEXT NOT NULL,
		domain TEXT NOT NULL,
		ip `+ipType+` NOT NULL UNIQUE,
		PRIMARY KEY (gateway, domain)
	)`); err != nil {
		db.Close()
		return nil, err
	}
	// Nullable migration preserves existing allocation tables. Old mappings get
	// the default lease and are subsequently renewed using configured lifetime.
	_, _ = db.ExecContext(ctx, `ALTER TABLE domain_gateway_allocations ADD COLUMN expires_at BIGINT`)
	statement := `UPDATE domain_gateway_allocations SET expires_at = ? WHERE expires_at IS NULL`
	if store.postgres {
		statement = `UPDATE domain_gateway_allocations SET expires_at = $1 WHERE expires_at IS NULL`
	}
	if _, err := db.ExecContext(ctx, statement, time.Now().Add(time.Hour).UnixNano()); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
}

func sqlitePath(u *url.URL) (string, error) {
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("sqlite URL must contain only a file path")
	}
	if u.Host == "" {
		if u.Path == "" {
			return "", fmt.Errorf("sqlite URL has no file path")
		}
		return u.Path, nil // sqlite:///absolute/path
	}
	path := u.Host
	if tail := strings.TrimPrefix(u.Path, "/"); tail != "" {
		path += "/" + tail
	}
	return path, nil // sqlite://relative/path
}

func (s *SQLStore) Close() error { return s.db.Close() }

func (s *SQLStore) Load(ctx context.Context, a *Allocator) error {
	query := `SELECT gateway, domain, ip FROM domain_gateway_allocations`
	if s.postgres {
		query = `SELECT gateway, domain, host(ip) FROM domain_gateway_allocations`
	}
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	a.mu.Lock()
	defer a.mu.Unlock()
	for rows.Next() {
		var row diskMapping
		if err := rows.Scan(&row.Gateway, &row.Domain, &row.IP); err != nil {
			return err
		}
		ip, err := netip.ParseAddr(row.IP)
		if err != nil {
			return fmt.Errorf("invalid PostgreSQL allocation %q: %w", row.IP, err)
		}
		a.byKey[row.Gateway+"\x00"+row.Domain] = ip
		a.byIP[ip] = Mapping{row.Gateway, row.Domain}
		if next := ip.Next(); !a.next[row.Gateway].IsValid() || a.next[row.Gateway].Less(next) {
			a.next[row.Gateway] = next
		}
	}
	return rows.Err()
}

func (s *SQLStore) Save(ctx context.Context, a *Allocator) error {
	// Serializing snapshots prevents two concurrent DNS requests from making a
	// later write omit an allocation that an earlier request had observed.
	s.mu.Lock()
	defer s.mu.Unlock()
	a.mu.RLock()
	rows := make([]diskMapping, 0, len(a.byIP))
	for ip, m := range a.byIP {
		rows = append(rows, diskMapping{m.Gateway, m.Domain, ip.String()})
	}
	a.mu.RUnlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	statement := `INSERT INTO domain_gateway_allocations (gateway, domain, ip)
		VALUES (?, ?, ?)
		ON CONFLICT (gateway, domain) DO UPDATE SET ip = excluded.ip`
	if s.postgres {
		statement = `INSERT INTO domain_gateway_allocations (gateway, domain, ip)
			VALUES ($1, $2, $3::inet)
			ON CONFLICT (gateway, domain) DO UPDATE SET ip = EXCLUDED.ip`
	}
	for _, row := range rows {
		if _, err := tx.ExecContext(ctx, statement, row.Gateway, row.Domain, row.IP); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Allocate makes the SQL registry the allocation authority. The unique
// gateway/domain and IP constraints make concurrent DNS authorities converge
// on one stable address without sharing process memory.
const renewalDebounce = 5 * time.Minute

func (s *SQLStore) renew(ctx context.Context, gateway, domain string, now time.Time, lease time.Duration, force bool) error {
	s.mu.Lock()
	key := gateway + "\x00" + domain
	last := s.lastRenewed[key]
	if !force && !last.IsZero() && now.Sub(last) < renewalDebounce {
		s.mu.Unlock()
		return nil
	}
	s.lastRenewed[key] = now
	s.mu.Unlock()
	statement := `UPDATE domain_gateway_allocations SET expires_at = ? WHERE gateway = ? AND domain = ?`
	if s.postgres {
		statement = `UPDATE domain_gateway_allocations SET expires_at = $1 WHERE gateway = $2 AND domain = $3`
	}
	_, err := s.db.ExecContext(ctx, statement, now.Add(lease).UnixNano(), gateway, domain)
	if err != nil {
		// Forget the attempt so the next query retries instead of waiting out
		// the debounce window.
		s.mu.Lock()
		if s.lastRenewed[key] == now {
			s.lastRenewed[key] = last
		}
		s.mu.Unlock()
	}
	return err
}

// renewBestEffort extends an existing mapping's lease. The mapping is already
// known, so a failed write must not fail the DNS or PTR answer: the lease is
// retried on the next query, and the in-memory expiry has already moved.
func (s *SQLStore) renewBestEffort(ctx context.Context, gateway, domain string, now time.Time, lease time.Duration, force bool) {
	if err := s.renew(ctx, gateway, domain, now, lease, force); err != nil {
		log.Printf("domain-gateway: renewing lease for %q failed: %v", domain, err)
	}
}

// Allocate treats RAM as an expiry-bounded cache; the shared registry decides
// whether an allocation exists and persists at most one renewal per five minutes.
func (s *SQLStore) Allocate(ctx context.Context, a *Allocator, gateway string, prefixes []netip.Prefix, domain string, now time.Time, lease time.Duration) (netip.Addr, error) {
	if ip, ok := a.LookupKeyLive(gateway, domain, now); ok {
		a.RememberUntil(gateway, domain, ip, now.Add(lease))
		s.renewBestEffort(ctx, gateway, domain, now, lease, false)
		return ip, nil
	}
	var value string
	var expiry int64
	query := `SELECT ip, expires_at FROM domain_gateway_allocations WHERE gateway = ? AND domain = ? AND expires_at > ?`
	if s.postgres {
		query = `SELECT host(ip), expires_at FROM domain_gateway_allocations WHERE gateway = $1 AND domain = $2 AND expires_at > $3`
	}
	err := s.db.QueryRowContext(ctx, query, gateway, domain, now.UnixNano()).Scan(&value, &expiry)
	if err == nil {
		ip, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Addr{}, err
		}
		a.RememberUntil(gateway, domain, ip, now.Add(lease))
		s.renewBestEffort(ctx, gateway, domain, now, lease, true)
		return ip, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return netip.Addr{}, err
	}
	deleteStatement := `DELETE FROM domain_gateway_allocations WHERE expires_at IS NULL OR expires_at <= ?`
	if s.postgres {
		deleteStatement = `DELETE FROM domain_gateway_allocations WHERE expires_at IS NULL OR expires_at <= $1`
	}
	if _, err := s.db.ExecContext(ctx, deleteStatement, now.UnixNano()); err != nil {
		return netip.Addr{}, err
	}
	for _, prefix := range prefixes {
		for ip := prefix.Masked().Addr().Next(); prefix.Contains(ip); ip = ip.Next() {
			statement := `INSERT INTO domain_gateway_allocations (gateway, domain, ip, expires_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`
			if s.postgres {
				statement = `INSERT INTO domain_gateway_allocations (gateway, domain, ip, expires_at) VALUES ($1, $2, $3::inet, $4) ON CONFLICT DO NOTHING`
			}
			result, err := s.db.ExecContext(ctx, statement, gateway, domain, ip.String(), now.Add(lease).UnixNano())
			if err != nil {
				return netip.Addr{}, err
			}
			inserted, err := result.RowsAffected()
			if err != nil {
				return netip.Addr{}, err
			}
			err = s.db.QueryRowContext(ctx, query, gateway, domain, now.UnixNano()).Scan(&value, &expiry)
			if errors.Is(err, sql.ErrNoRows) && inserted == 0 {
				continue
			}
			if err != nil {
				return netip.Addr{}, err
			}
			allocated, err := netip.ParseAddr(value)
			if err != nil {
				return netip.Addr{}, err
			}
			a.RememberUntil(gateway, domain, allocated, now.Add(lease))
			s.mu.Lock()
			s.lastRenewed[gateway+"\x00"+domain] = now
			s.mu.Unlock()
			return allocated, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("synthetic ranges exhausted")
}

func (s *SQLStore) Lookup(ctx context.Context, a *Allocator, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error) {
	if mapping, ok := a.LookupLive(ip, now); ok {
		a.RememberUntil(mapping.Gateway, mapping.Domain, ip, now.Add(lease))
		s.renewBestEffort(ctx, mapping.Gateway, mapping.Domain, now, lease, false)
		return mapping, true, nil
	}
	var mapping Mapping
	query := `SELECT gateway, domain FROM domain_gateway_allocations WHERE ip = ? AND expires_at > ?`
	if s.postgres {
		query = `SELECT gateway, domain FROM domain_gateway_allocations WHERE ip = $1::inet AND expires_at > $2`
	}
	err := s.db.QueryRowContext(ctx, query, ip.String(), now.UnixNano()).Scan(&mapping.Gateway, &mapping.Domain)
	if errors.Is(err, sql.ErrNoRows) {
		return Mapping{}, false, nil
	}
	if err != nil {
		return Mapping{}, false, err
	}
	a.RememberUntil(mapping.Gateway, mapping.Domain, ip, now.Add(lease))
	s.renewBestEffort(ctx, mapping.Gateway, mapping.Domain, now, lease, true)
	return mapping, true, nil
}

// LookupKey returns a still-live mapping without requiring its historical
// gateway range to remain currently active. DNS uses this before discovery so
// a temporary route observation failure cannot churn an existing lease.
func (s *SQLStore) LookupKey(ctx context.Context, a *Allocator, gateway, domain string, now time.Time, lease time.Duration) (netip.Addr, bool, error) {
	if ip, ok := a.LookupKeyLive(gateway, domain, now); ok {
		a.RememberUntil(gateway, domain, ip, now.Add(lease))
		s.renewBestEffort(ctx, gateway, domain, now, lease, false)
		return ip, true, nil
	}
	query := `SELECT ip FROM domain_gateway_allocations WHERE gateway = ? AND domain = ? AND expires_at > ?`
	if s.postgres {
		query = `SELECT ip FROM domain_gateway_allocations WHERE gateway = $1 AND domain = $2 AND expires_at > $3`
	}
	var raw string
	if err := s.db.QueryRowContext(ctx, query, gateway, domain, now.UnixNano()).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return netip.Addr{}, false, nil
		}
		return netip.Addr{}, false, err
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false, err
	}
	a.RememberUntil(gateway, domain, ip, now.Add(lease))
	s.renewBestEffort(ctx, gateway, domain, now, lease, true)
	return ip, true, nil
}

func (a *Allocator) Load(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var rows []diskMapping
	if err = json.Unmarshal(b, &rows); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			return err
		}
		a.byKey[r.Gateway+"\x00"+r.Domain] = ip
		a.byIP[ip] = Mapping{r.Gateway, r.Domain}
		if next := ip.Next(); !a.next[r.Gateway].IsValid() || a.next[r.Gateway].Less(next) {
			a.next[r.Gateway] = next
		}
	}
	return nil
}
func (a *Allocator) Save(path string) error {
	a.persistMu.Lock()
	defer a.persistMu.Unlock()
	a.mu.RLock()
	rows := make([]diskMapping, 0, len(a.byIP))
	for ip, m := range a.byIP {
		rows = append(rows, diskMapping{m.Gateway, m.Domain, ip.String()})
	}
	a.mu.RUnlock()
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err = os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
