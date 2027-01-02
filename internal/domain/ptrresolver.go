package domain

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// PTRTargetKind says how a ptr_resolver entry finds its DNS nodes.
type PTRTargetKind uint8

const (
	// PTRTargetAddress is a fixed ip:port.
	PTRTargetAddress PTRTargetKind = iota
	// PTRTargetTag is every tailnet node carrying a tag, read live.
	PTRTargetTag
	// PTRTargetAuto is the resolvers in the tailnet's DNS settings, read live.
	PTRTargetAuto
)

// PTRTarget is one parsed ptr_resolver entry.
type PTRTarget struct {
	Kind PTRTargetKind
	// Value is host:port for an address and tag:name for a tag.
	Value string
}

// ParsePTRTarget accepts "auto", "tag:<name>" or ip[:port] (port 53 by
// default). The tag form is a single tag, not a .tags expression.
func ParsePTRTarget(raw string) (PTRTarget, error) {
	if raw == "auto" {
		return PTRTarget{Kind: PTRTargetAuto}, nil
	}
	if name, ok := strings.CutPrefix(raw, "tag:"); ok {
		if !validTagName(name) {
			return PTRTarget{}, fmt.Errorf("invalid egress PTR resolver tag %q (want tag:<name>)", raw)
		}
		return PTRTarget{Kind: PTRTargetTag, Value: raw}, nil
	}
	address, ok := hostPortIP(raw)
	if !ok {
		return PTRTarget{}, fmt.Errorf("invalid egress PTR resolver %q (want auto, tag:<name> or ip[:port])", raw)
	}
	return PTRTarget{Kind: PTRTargetAddress, Value: address}, nil
}

// validTagName follows Tailscale's tag rules: a letter, then letters, digits
// or dashes.
func validTagName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '-'):
		default:
			return false
		}
	}
	return true
}

// hostPortIP normalizes ip or ip:port (v4 or v6) to host:port.
func hostPortIP(raw string) (string, bool) {
	value := raw
	if _, _, err := net.SplitHostPort(value); err != nil {
		value = net.JoinHostPort(strings.Trim(value, "[]"), "53")
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return "", false
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Zone() != "" {
		return "", false
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", false
	}
	return net.JoinHostPort(address.String(), port), true
}

// PTREndpoint is one DNS server to ask for a synthetic address's name.
type PTREndpoint struct {
	Address string
	// Tailnet is set for tag entries, which are always dialed over the
	// tailnet. Other endpoints follow ptr_resolver_interface.
	Tailnet bool
}

// TailnetDNS is the DNS settings the overlay's control plane pushes to this
// node. Resolver entries are as the control plane wrote them: an IP, ip:port
// or a URL form such as DoH.
type TailnetDNS struct {
	Resolvers         []string
	FallbackResolvers []string
	// Routes maps DNS name suffixes to their split-DNS resolvers. An empty
	// list means the names are answered inside the overlay client.
	Routes map[string][]string
}

// DNSConfigSource reads the DNS settings the control plane pushed to this node.
type DNSConfigSource interface {
	DNSConfig(context.Context) (*TailnetDNS, error)
}

// PTREndpoints turns ptr_resolver entries into DNS servers. Tag and auto
// entries are read from the live tailnet state, so nodes can be added,
// removed or re-addressed without restarting egress; results are cached
// briefly.
type PTREndpoints struct {
	Targets []PTRTarget
	Nodes   TaggedNodeSource
	DNS     DNSConfigSource
	// CacheFor bounds how stale tag and auto results may be. Default 5s.
	CacheFor time.Duration
	Now      func() time.Time

	mu        sync.Mutex
	nodesAt   time.Time
	nodes     []TaggedNode
	nodesErr  error
	dnsAt     time.Time
	dnsConfig *TailnetDNS
	dnsErr    error
}

func (e *PTREndpoints) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *PTREndpoints) cacheFor() time.Duration {
	if e.CacheFor > 0 {
		return e.CacheFor
	}
	return 5 * time.Second
}

func (e *PTREndpoints) taggedNodes(ctx context.Context) ([]TaggedNode, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.nodesAt.IsZero() || now.Sub(e.nodesAt) >= e.cacheFor() {
		if e.Nodes == nil {
			e.nodes, e.nodesErr = nil, errors.New("no tailnet node inventory")
		} else {
			e.nodes, e.nodesErr = e.Nodes.TaggedNodes(ctx)
		}
		e.nodesAt = now
	}
	return e.nodes, e.nodesErr
}

func (e *PTREndpoints) tailnetDNS(ctx context.Context) (*TailnetDNS, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.dnsAt.IsZero() || now.Sub(e.dnsAt) >= e.cacheFor() {
		if e.DNS == nil {
			e.dnsConfig, e.dnsErr = nil, errors.New("no tailnet DNS settings")
		} else {
			e.dnsConfig, e.dnsErr = e.DNS.DNSConfig(ctx)
		}
		e.dnsAt = now
	}
	return e.dnsConfig, e.dnsErr
}

// Resolve returns the DNS servers to ask about the reverse name qname, with
// duplicates removed. An error is returned only when no server was found.
func (e *PTREndpoints) Resolve(ctx context.Context, qname string) ([]PTREndpoint, error) {
	var endpoints []PTREndpoint
	var errs []error
	seen := map[string]bool{}
	add := func(endpoint PTREndpoint) {
		if !seen[endpoint.Address] {
			seen[endpoint.Address] = true
			endpoints = append(endpoints, endpoint)
		}
	}
	for _, target := range e.Targets {
		switch target.Kind {
		case PTRTargetAddress:
			add(PTREndpoint{Address: target.Value})
		case PTRTargetTag:
			nodes, err := e.taggedNodes(ctx)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", target.Value, err))
				continue
			}
			addresses := TagMembers(nodes, target.Value)
			if len(addresses) == 0 {
				errs = append(errs, fmt.Errorf("%s: no tailnet nodes carry this tag", target.Value))
			}
			for _, address := range addresses {
				add(PTREndpoint{Address: net.JoinHostPort(address, "53"), Tailnet: true})
			}
		case PTRTargetAuto:
			config, err := e.tailnetDNS(ctx)
			if err != nil {
				errs = append(errs, fmt.Errorf("auto: %w", err))
				continue
			}
			addresses := TailnetDNSResolvers(config, qname)
			if len(addresses) == 0 {
				errs = append(errs, errors.New("auto: the tailnet's DNS settings list no plain-IP resolvers"))
			}
			for _, address := range addresses {
				add(PTREndpoint{Address: address})
			}
		}
	}
	if len(endpoints) == 0 {
		if len(errs) == 0 {
			return nil, errors.New("no PTR resolvers configured")
		}
		return nil, errors.Join(errs...)
	}
	return endpoints, nil
}

// TagMembers returns the addresses of nodes carrying tag. Offline nodes are
// skipped unless that leaves none, since the online flag can be stale.
func TagMembers(nodes []TaggedNode, tag string) []string {
	var online, all []string
	for _, node := range nodes {
		if _, ok := node.Tags[tag]; !ok {
			continue
		}
		all = append(all, node.Address)
		if node.Online {
			online = append(online, node.Address)
		}
	}
	if len(online) != 0 {
		return online
	}
	return all
}

// TailnetDNSResolvers picks the resolvers Tailscale would use for qname: the
// resolvers of the longest matching split-DNS route, otherwise the global
// resolvers, otherwise the fallback resolvers. "auto" assumes these are the
// dgw DNS nodes. The fallback step matters: Headscale with override_local_dns
// off, and Tailscale without "Override local DNS", send the global
// nameservers as FallbackResolvers. Only plain IP resolvers are returned; DoH
// and other URL forms cannot answer a raw UDP query.
func TailnetDNSResolvers(config *TailnetDNS, qname string) []string {
	if config == nil {
		return nil
	}
	name := strings.ToLower(strings.TrimSuffix(qname, ".")) + "."
	best := -1
	var routed []string
	for suffix, resolvers := range config.Routes {
		suffix = strings.ToLower(strings.TrimSuffix(suffix, ".")) + "."
		if name != suffix && !strings.HasSuffix(name, "."+suffix) {
			continue
		}
		addresses := resolverAddresses(resolvers)
		// A route with no usable resolvers is answered inside Tailscale; it
		// cannot hold synthetic mappings, so fall through to the globals.
		if len(addresses) != 0 && len(suffix) > best {
			best, routed = len(suffix), addresses
		}
	}
	if routed != nil {
		return routed
	}
	if addresses := resolverAddresses(config.Resolvers); len(addresses) != 0 {
		return addresses
	}
	return resolverAddresses(config.FallbackResolvers)
}

func resolverAddresses(resolvers []string) []string {
	var out []string
	for _, resolver := range resolvers {
		if address, ok := hostPortIP(resolver); ok {
			out = append(out, address)
		}
	}
	return out
}

// PTRResolver recovers a synthetic address's name by asking every DNS node at
// once. A dead node therefore costs nothing while another node answers.
type PTRResolver struct {
	Endpoints func(ctx context.Context, qname string) ([]PTREndpoint, error)
	Dial      func(ctx context.Context, network string, endpoint PTREndpoint) (net.Conn, error)
	// Timeout is the overall deadline for one lookup. Default 1s.
	Timeout time.Duration
	// Retransmit is when an unanswered query is sent again. Default 250ms.
	Retransmit time.Duration
	// CacheFor is how long a positive answer is reused. Default 60s.
	CacheFor time.Duration
	// StaleFor is how long a cached answer may still be used while no DNS
	// node can be reached. It must stay well under the allocation retention.
	// Default 1h.
	StaleFor time.Duration
	Now      func() time.Time
	Logf     func(string, ...any)

	// Disagreements counts lookups where DNS nodes answered with different
	// names. It means a duplicate slice or a bug.
	Disagreements atomic.Uint64

	// SendClient adds the client's address as an EDNS Client Subnet option,
	// for DNS nodes with per-identity assignments.
	SendClient bool

	mu    sync.Mutex
	cache map[ptrCacheKey]ptrCacheEntry
}

// ptrCacheKey scopes a cached name to the client when SendClient is set.
type ptrCacheKey struct {
	client, ip netip.Addr
}

type ptrCacheEntry struct {
	name string
	at   time.Time
}

// ErrPTRNotFound is returned when a DNS node answered that it has no name.
var ErrPTRNotFound = errors.New("no PTR record")

func (r *PTRResolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *PTRResolver) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func durationOr(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

// Lookup returns the single name a DNS node gave for ip.
func (r *PTRResolver) Lookup(ctx context.Context, ip netip.Addr) ([]string, error) {
	return r.LookupFrom(ctx, netip.Addr{}, ip)
}

// LookupFrom returns the name ip has for client. Without SendClient the
// client is ignored.
func (r *PTRResolver) LookupFrom(ctx context.Context, client, ip netip.Addr) ([]string, error) {
	ip = ip.Unmap()
	key := ptrCacheKey{ip: ip}
	if r.SendClient {
		key.client = client.Unmap()
	}
	now := r.now()
	cached, hasCached := r.cached(key)
	if hasCached && now.Sub(cached.at) < durationOr(r.CacheFor, 60*time.Second) {
		return []string{cached.name}, nil
	}
	qname := reverseName(ip)
	endpoints, err := r.Endpoints(ctx, qname)
	if err != nil || len(endpoints) == 0 {
		if err == nil {
			err = errors.New("no PTR resolvers")
		}
		return r.stale(key, cached, hasCached, now, err)
	}
	name, answered, err := r.query(ctx, key, qname, endpoints)
	if name != "" {
		return []string{name}, nil
	}
	if answered {
		return nil, ErrPTRNotFound
	}
	return r.stale(key, cached, hasCached, now, err)
}

func (r *PTRResolver) cached(key ptrCacheKey) (ptrCacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[key]
	return entry, ok
}

// stale serves a cached answer while no DNS node could be reached at all.
func (r *PTRResolver) stale(key ptrCacheKey, cached ptrCacheEntry, ok bool, now time.Time, err error) ([]string, error) {
	if ok && now.Sub(cached.at) < durationOr(r.StaleFor, time.Hour) {
		r.logf("domain-gateway: no PTR resolver reachable for %s, using cached name from %s ago: %v", key.ip, now.Sub(cached.at).Round(time.Second), err)
		return []string{cached.name}, nil
	}
	return nil, err
}

func (r *PTRResolver) remember(key ptrCacheKey, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.cache == nil {
		r.cache = map[ptrCacheKey]ptrCacheEntry{}
	}
	if len(r.cache) >= 4096 {
		staleFor := durationOr(r.StaleFor, time.Hour)
		for key, entry := range r.cache {
			if now.Sub(entry.at) >= staleFor {
				delete(r.cache, key)
			}
		}
	}
	r.cache[key] = ptrCacheEntry{name: name, at: now}
}

func (r *PTRResolver) forget(key ptrCacheKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cache, key)
}

type ptrOutcome struct {
	endpoint PTREndpoint
	name     string
	// answered is set when the node gave a definitive answer (a name, no
	// name, or NXDOMAIN), as opposed to a failure or no reply.
	answered bool
	err      error
}

// query asks every endpoint in parallel. The first non-empty answer wins and
// is returned at once; the rest are checked in the background for
// disagreement. answered reports whether any node gave a definitive answer.
func (r *PTRResolver) query(ctx context.Context, key ptrCacheKey, qname string, endpoints []PTREndpoint) (string, bool, error) {
	// The lookup outlives this call only to check for disagreement, and
	// always stops at its deadline.
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), durationOr(r.Timeout, time.Second))
	results := make(chan ptrOutcome, len(endpoints))
	for _, endpoint := range endpoints {
		go func(endpoint PTREndpoint) {
			results <- r.ask(lookupCtx, endpoint, qname, key.client)
		}(endpoint)
	}
	var errs []error
	answered := false
	for pending := len(endpoints); pending > 0; pending-- {
		var outcome ptrOutcome
		select {
		case outcome = <-results:
		case <-ctx.Done():
			cancel()
			return "", answered, ctx.Err()
		}
		if outcome.name != "" {
			r.remember(key, outcome.name)
			go r.verify(lookupCtx, cancel, key, outcome, results, pending-1)
			return outcome.name, true, nil
		}
		answered = answered || outcome.answered
		if outcome.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", outcome.endpoint.Address, outcome.err))
		}
	}
	cancel()
	if answered {
		return "", true, nil
	}
	return "", false, errors.Join(errs...)
}

// verify collects the remaining answers. A different name from another node
// is logged and counted, and the cached answer is dropped.
func (r *PTRResolver) verify(ctx context.Context, cancel context.CancelFunc, key ptrCacheKey, winner ptrOutcome, results <-chan ptrOutcome, pending int) {
	ip := key.ip
	defer cancel()
	for ; pending > 0; pending-- {
		select {
		case outcome := <-results:
			if outcome.name != "" && !sameName(outcome.name, winner.name) {
				count := r.Disagreements.Add(1)
				r.forget(key)
				r.logf("domain-gateway: ERROR: DNS nodes disagree on %s: %s says %q, %s says %q (duplicate slice or bug; %d disagreements so far)", ip, winner.endpoint.Address, winner.name, outcome.endpoint.Address, outcome.name, count)
			}
		case <-ctx.Done():
			return
		}
	}
}

func sameName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// ask sends one PTR query to endpoint, sends it again once if no reply comes
// within the retransmit interval, and waits until the lookup's deadline.
func (r *PTRResolver) ask(ctx context.Context, endpoint PTREndpoint, qname string, client netip.Addr) ptrOutcome {
	outcome := ptrOutcome{endpoint: endpoint}
	name, err := dnsmessage.NewName(qname)
	if err != nil {
		outcome.err = err
		return outcome
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET}
	message := &dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	if client.IsValid() {
		var opt dnsmessage.ResourceHeader
		if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
			outcome.err = err
			return outcome
		}
		message.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{Options: []dnsmessage.Option{clientSubnetOption(client)}}}}
	}
	query, err := message.Pack()
	if err != nil {
		outcome.err = err
		return outcome
	}
	conn, err := r.Dial(ctx, "udp", endpoint)
	if err != nil {
		outcome.err = err
		return outcome
	}
	defer conn.Close()
	go func() { <-ctx.Done(); _ = conn.SetDeadline(time.Now()) }()
	deadline, _ := ctx.Deadline()
	retransmitAt := time.Now().Add(durationOr(r.Retransmit, 250*time.Millisecond))
	if _, err := conn.Write(query); err != nil {
		outcome.err = err
		return outcome
	}
	retransmitted := false
	buffer := make([]byte, 1500)
	for {
		wait := deadline
		if !retransmitted && retransmitAt.Before(deadline) {
			wait = retransmitAt
		}
		_ = conn.SetReadDeadline(wait)
		n, err := conn.Read(buffer)
		if err != nil {
			var netErr net.Error
			if ctx.Err() == nil && !retransmitted && errors.As(err, &netErr) && netErr.Timeout() {
				retransmitted = true
				if _, err := conn.Write(query); err != nil {
					outcome.err = err
					return outcome
				}
				continue
			}
			if ctx.Err() != nil {
				err = fmt.Errorf("no reply: %w", ctx.Err())
			}
			outcome.err = err
			return outcome
		}
		names, answered, err := parsePTRResponse(buffer[:n], id, question)
		if err != nil {
			continue // not our reply; keep waiting
		}
		outcome.answered = answered
		if !answered {
			outcome.err = errors.New("server failure")
			return outcome
		}
		if len(names) == 1 {
			outcome.name = names[0]
		} else if len(names) > 1 {
			outcome.err = fmt.Errorf("%d PTR names", len(names))
		}
		return outcome
	}
}

// parsePTRResponse checks that msg answers question and returns its PTR
// names. answered is false for SERVFAIL, REFUSED and other failures.
func parsePTRResponse(msg []byte, id uint16, question dnsmessage.Question) ([]string, bool, error) {
	var parser dnsmessage.Parser
	header, err := parser.Start(msg)
	if err != nil {
		return nil, false, err
	}
	if header.ID != id || !header.Response {
		return nil, false, errors.New("unrelated message")
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 || questions[0].Type != question.Type || !strings.EqualFold(questions[0].Name.String(), question.Name.String()) {
		return nil, false, errors.New("unrelated message")
	}
	switch header.RCode {
	case dnsmessage.RCodeSuccess:
	case dnsmessage.RCodeNameError:
		return nil, true, nil
	default:
		return nil, false, nil
	}
	var names []string
	for {
		answer, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if answer.Type != dnsmessage.TypePTR || !strings.EqualFold(answer.Name.String(), question.Name.String()) {
			if err := parser.SkipAnswer(); err != nil {
				return nil, false, err
			}
			continue
		}
		ptr, err := parser.PTRResource()
		if err != nil {
			return nil, false, err
		}
		names = append(names, ptr.PTR.String())
	}
	sort.Strings(names)
	return names, true, nil
}

// reverseName returns the in-addr.arpa or ip6.arpa name for ip.
func reverseName(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	const hex = "0123456789abcdef"
	var out strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		out.WriteByte(hex[b[i]&0x0f])
		out.WriteByte('.')
		out.WriteByte(hex[b[i]>>4])
		out.WriteByte('.')
	}
	out.WriteString("ip6.arpa.")
	return out.String()
}

// clientSubnetOption is an EDNS Client Subnet option (RFC 7871) naming one
// address.
func clientSubnetOption(address netip.Addr) dnsmessage.Option {
	address = address.Unmap()
	family, bits := uint16(1), byte(32)
	if address.Is6() {
		family, bits = 2, 128
	}
	data := make([]byte, 4, 4+address.BitLen()/8)
	binary.BigEndian.PutUint16(data[0:2], family)
	data[2] = bits
	data = append(data, address.AsSlice()...)
	return dnsmessage.Option{Code: 8, Data: data}
}
