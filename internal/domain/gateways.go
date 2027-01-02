package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// GatewayRanges maps a gateway name to its synthetic ranges. A gateway name
// is the tag its egress nodes carry, such as "tag:dgw-egress-1", so egress
// finds its own gateways from its tags and the name matches the network
// grant's via.
type GatewayRanges map[string][]netip.Prefix

// GatewayAttrPrefix starts a key-only NodeAttr that defines one gateway:
//
//	matchlighter.net/domain-gateway/gateway:tag:dgw-egress-1=10.254.0.0/18,10.254.64.0/18
//
// Released Headscale delivers only key-only attrs ("attr"), not valued
// "app" nodeAttrs, so this form works there. Ranges keep their order.
const GatewayAttrPrefix = NodeConfigCapability + "/gateway:"

// gatewayAttrEntries turns gateway attrs into gateways-map entries, in name
// order, so parseGatewayRanges handles both forms the same way. A malformed
// attr becomes an entry parseGatewayRanges rejects.
func gatewayAttrEntries(caps map[string]json.RawMessage) []json.RawMessage {
	var keys []string
	for key := range caps {
		if strings.HasPrefix(key, GatewayAttrPrefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	entries := make([]json.RawMessage, 0, len(keys))
	for _, key := range keys {
		name, ranges, _ := strings.Cut(strings.TrimPrefix(key, GatewayAttrPrefix), "=")
		var values []string
		if ranges != "" {
			values = strings.Split(ranges, ",")
		}
		entry, _ := json.Marshal(map[string]map[string][]string{name: {"range": values}})
		entries = append(entries, entry)
	}
	return entries
}

// parseGatewayRanges merges the gateways maps of every NodeAttr entry. A
// name defined twice must agree, ranges must be IPv4, masked and not
// overlapping, and no range may be shared by two gateways, since one range
// belongs to exactly one gateway group.
func parseGatewayRanges(entries []json.RawMessage) (GatewayRanges, error) {
	result := GatewayRanges{}
	for _, entry := range entries {
		var raw map[string]struct {
			Range []string `json:"range"`
		}
		if err := json.Unmarshal(entry, &raw); err != nil {
			return nil, fmt.Errorf(`gateways must map a tag to {"range": [...]}`)
		}
		for name, gateway := range raw {
			values := gateway.Range
			if !strings.HasPrefix(name, "tag:") || len(name) == len("tag:") {
				return nil, fmt.Errorf("gateway name %q must be the egress tag, tag:<name>", name)
			}
			if len(values) == 0 {
				return nil, fmt.Errorf("gateway %s has no ranges", name)
			}
			prefixes := make([]netip.Prefix, 0, len(values))
			for _, value := range values {
				prefix, err := netip.ParsePrefix(value)
				if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
					return nil, fmt.Errorf("gateway %s: invalid range %q", name, value)
				}
				for _, prior := range prefixes {
					if prefix.Overlaps(prior) {
						return nil, fmt.Errorf("gateway %s: overlapping range %q", name, value)
					}
				}
				prefixes = append(prefixes, prefix)
			}
			if prior, ok := result[name]; ok && !samePrefixSlice(prior, prefixes) {
				return nil, fmt.Errorf("gateway %s is defined twice with different ranges", name)
			}
			result[name] = prefixes
		}
	}
	names := make([]string, 0, len(result))
	for name := range result {
		names = append(names, name)
	}
	sort.Strings(names)
	for i, name := range names {
		for _, other := range names[i+1:] {
			for _, a := range result[name] {
				for _, b := range result[other] {
					if a.Overlaps(b) {
						return nil, fmt.Errorf("gateways %s and %s overlap (%s, %s); each range belongs to one gateway", name, other, a, b)
					}
				}
			}
		}
	}
	return result, nil
}

// ResolveGrants fills in the ranges of grants that name a gateway. A grant
// naming a gateway this node does not know keeps no ranges: DNS cannot
// allocate for it, while egress still matches it by name.
func ResolveGrants(grants []Grant, gateways GatewayRanges) []Grant {
	resolved := make([]Grant, len(grants))
	for i, grant := range grants {
		if grant.Gateway != "" {
			grant.Ranges = gateways[grant.Gateway]
		}
		resolved[i] = grant
	}
	return resolved
}

// SelfGateways returns the gateways this egress serves: those named after
// one of its own tags, with their ranges combined in name order.
func SelfGateways(gateways GatewayRanges, tags []string) (names []string, ranges []netip.Prefix) {
	for _, tag := range tags {
		if _, ok := gateways[tag]; ok {
			names = append(names, tag)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		ranges = append(ranges, gateways[name]...)
	}
	return names, ranges
}

// NodeConfigSource reads this node's NodeAttr configuration live.
type NodeConfigSource interface {
	NodeConfig(context.Context) (NodeConfig, error)
}

// GatewayCache reads the gateways map from NodeAttrs, at most every
// CacheFor (default 5s). When a read fails or the map is invalid it keeps
// the last good map, so a bad policy edit does not unpublish gateways.
type GatewayCache struct {
	Source   NodeConfigSource
	CacheFor time.Duration
	Logf     func(string, ...any)
	Now      func() time.Time

	mu      sync.Mutex
	read    time.Time
	current GatewayRanges
	lastErr string
}

func (c *GatewayCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Ranges returns the current gateways map.
func (c *GatewayCache) Ranges(ctx context.Context) GatewayRanges {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.read.IsZero() && c.now().Sub(c.read) < durationOr(c.CacheFor, 5*time.Second) {
		return c.current
	}
	c.read = c.now()
	config, err := c.Source.NodeConfig(ctx)
	if err == nil && config.GatewaysErr != nil {
		err = config.GatewaysErr
	}
	if err != nil {
		if message := err.Error(); message != c.lastErr && c.Logf != nil {
			c.Logf("domain-gateway: ERROR: gateways NodeAttr unusable, keeping the last good one: %v", err)
			c.lastErr = message
		}
		return c.current
	}
	c.lastErr = ""
	c.current = config.Gateways
	return c.current
}
