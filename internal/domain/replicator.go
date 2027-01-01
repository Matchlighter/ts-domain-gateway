package domain

import (
	"context"
	"hash/fnv"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// Replicator is the DNS query path for a node with peers. It wraps the
// node's SliceStore so that, for a new name, one node is preferred and the
// others wait, and so that an isolated node answers late:
//
//  1. Known, replicated mapping: answer at once.
//  2. New name, this node preferred: allocate, push, and answer on the first
//     acknowledgement or after AckWait.
//  3. New name, another node preferred: wait PreferredWait for its push. If
//     it arrives, answer with that address; otherwise do as in 2.
//  4. Isolated (no peer reachable) and the name is new or unreplicated: wait
//     IsolatedWait, then answer from this node's slice. The name keeps this
//     delay until a peer has it.
//
// Tailscale asks every resolver for a name at once and takes the first
// success, so a node that waits simply loses the race whenever a faster node
// can answer. Preferred means the highest hash(name, slice index) among this
// node and its reachable peers; views may differ briefly, and the worst
// result is an extra address for a name.
type Replicator struct {
	Store  *SliceStore
	Syncer *Syncer
	// Timings are starting points, to be tuned.
	AckWait       time.Duration // default 100ms
	PreferredWait time.Duration // default 150ms
	IsolatedWait  time.Duration // default 250ms
	Now           func() time.Time
	sleep         func(context.Context, time.Duration)

	mu       sync.Mutex
	inflight map[string]*replicatorCall
}

type replicatorCall struct {
	done chan struct{}
	ip   netip.Addr
	err  error
}

func (r *Replicator) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Replicator) wait(ctx context.Context, d time.Duration) {
	if r.sleep != nil {
		r.sleep(ctx, d)
		return
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// PreferredIndex returns which of the slice indexes is preferred for name.
func PreferredIndex(name string, indexes []int) int {
	best, bestHash := -1, uint64(0)
	for _, index := range indexes {
		h := fnv.New64a()
		_, _ = h.Write([]byte(name))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(strconv.Itoa(index)))
		if sum := h.Sum64(); best < 0 || sum > bestHash || (sum == bestHash && index < best) {
			best, bestHash = index, sum
		}
	}
	return best
}

// Allocate answers a protected name as the rules above say. Concurrent
// queries for one name share one answer.
func (r *Replicator) Allocate(ctx context.Context, a *Allocator, gateway string, prefixes []netip.Prefix, domain string, now time.Time, lease time.Duration) (netip.Addr, error) {
	key := sliceKey(gateway, domain)
	r.mu.Lock()
	if r.inflight == nil {
		r.inflight = map[string]*replicatorCall{}
	}
	if call, ok := r.inflight[key]; ok {
		r.mu.Unlock()
		select {
		case <-call.done:
			return call.ip, call.err
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
	}
	call := &replicatorCall{done: make(chan struct{})}
	r.inflight[key] = call
	r.mu.Unlock()
	call.ip, call.err = r.allocate(ctx, gateway, prefixes, domain, lease)
	r.mu.Lock()
	delete(r.inflight, key)
	r.mu.Unlock()
	close(call.done)
	return call.ip, call.err
}

func (r *Replicator) allocate(ctx context.Context, gateway string, prefixes []netip.Prefix, domain string, lease time.Duration) (netip.Addr, error) {
	ip, known, replicated := r.Store.KeyState(gateway, domain, r.now(), lease)
	reachable := r.Syncer.Reachable()
	isolated := len(reachable) == 0
	if known {
		r.Store.touch(ctx, slot{scopeOf(gateway), ip}, r.now())
		switch {
		case replicated:
			return ip, nil
		case isolated:
			r.wait(ctx, durationOr(r.IsolatedWait, 250*time.Millisecond))
			return ip, nil
		}
		// A peer is reachable but does not have it yet: answer and repair.
		r.push(ctx, gateway, ip, lease, 0)
		return ip, nil
	}
	if isolated {
		r.wait(ctx, durationOr(r.IsolatedWait, 250*time.Millisecond))
		return r.issue(ctx, gateway, prefixes, domain, lease, 0)
	}
	self := r.Store.SliceConfig().Index
	if PreferredIndex(domain, append(reachable, self)) != self {
		if ip, ok := r.Store.WaitForKey(ctx, gateway, domain, durationOr(r.PreferredWait, 150*time.Millisecond), r.now, lease); ok {
			return ip, nil
		}
	}
	return r.issue(ctx, gateway, prefixes, domain, lease, durationOr(r.AckWait, 100*time.Millisecond))
}

// issue allocates in this node's slice, pushes the mapping, and waits up to
// ackWait for the first acknowledgement.
func (r *Replicator) issue(ctx context.Context, gateway string, prefixes []netip.Prefix, domain string, lease time.Duration, ackWait time.Duration) (netip.Addr, error) {
	ip, err := r.Store.Allocate(ctx, nil, gateway, prefixes, domain, r.now(), lease)
	if err != nil {
		return netip.Addr{}, err
	}
	r.push(ctx, gateway, ip, lease, ackWait)
	return ip, nil
}

// push sends one mapping to every peer. With wait 0 it does not block.
func (r *Replicator) push(ctx context.Context, gateway string, ip netip.Addr, lease time.Duration, wait time.Duration) {
	record, ok := r.Store.Record(gateway, ip, r.now(), lease)
	if !ok {
		return
	}
	if wait <= 0 {
		go r.Syncer.Push(context.WithoutCancel(ctx), []SyncRecord{record}, 3*time.Second)
		return
	}
	r.Syncer.Push(ctx, []SyncRecord{record}, wait)
}

// The rest of AllocationStore goes straight to the store.

func (r *Replicator) Load(ctx context.Context, a *Allocator) error { return r.Store.Load(ctx, a) }
func (r *Replicator) Save(ctx context.Context, a *Allocator) error { return r.Store.Save(ctx, a) }
func (r *Replicator) LookupKey(ctx context.Context, a *Allocator, gateway, domain string, now time.Time, lease time.Duration) (netip.Addr, bool, error) {
	// Only a replicated mapping, or any mapping while peers are reachable,
	// is answered without going through Allocate's rules.
	ip, known, replicated := r.Store.KeyState(gateway, domain, now, lease)
	if !known || (!replicated && len(r.Syncer.Reachable()) == 0) {
		return netip.Addr{}, false, nil
	}
	if !replicated {
		r.push(ctx, gateway, ip, lease, 0)
	}
	r.Store.touch(ctx, slot{scopeOf(gateway), ip}, now)
	return ip, true, nil
}
func (r *Replicator) Lookup(ctx context.Context, a *Allocator, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error) {
	return r.Store.Lookup(ctx, a, ip, now, lease)
}
func (r *Replicator) LookupScoped(ctx context.Context, scope string, ip netip.Addr, now time.Time, lease time.Duration) (Mapping, bool, error) {
	return r.Store.LookupScoped(ctx, scope, ip, now, lease)
}
