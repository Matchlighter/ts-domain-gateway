package main

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"github.com/tailscale/hujson"
)

func readReadmePolicy(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	const start = "### Policy\n```jsonc\n"
	startAt := strings.Index(string(b), start)
	if startAt < 0 {
		t.Fatal("README policy block not found")
	}
	policy, _, ok := strings.Cut(string(b)[startAt+len(start):], "\n```")
	if !ok {
		t.Fatal("README policy block is not terminated")
	}
	return []byte(policy)
}

func TestReadmePolicyUsesValuedNodeAttrAppPayload(t *testing.T) {
	standard, err := hujson.Standardize(readReadmePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		NodeAttrs []struct {
			App  map[string]json.RawMessage `json:"app"`
			Attr []string                   `json:"attr"`
		}
	}
	if err := json.Unmarshal(standard, &policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.NodeAttrs) == 0 {
		t.Fatal("README policy has no NodeAttrs")
	}
	for _, nodeAttr := range policy.NodeAttrs {
		if len(nodeAttr.Attr) > 0 {
			// Key-only gateway attrs.
			caps := map[string]json.RawMessage{}
			for _, attr := range nodeAttr.Attr {
				caps[attr] = nil
			}
			if config, ok := domain.ConfigFromNodeAttrs(caps); !ok || config.GatewaysErr != nil || len(config.Gateways) != len(nodeAttr.Attr) {
				t.Fatalf("README gateway attrs = %+v, %v", config, ok)
			}
			continue
		}
		raw, ok := nodeAttr.App[domain.NodeConfigCapability]
		if !ok {
			t.Fatalf("README NodeAttr must use app.%s for its valued payload", domain.NodeConfigCapability)
		}
		if _, ok := domain.ConfigFromNodeAttrs(map[string]json.RawMessage{domain.NodeConfigCapability: raw}); !ok {
			t.Fatal("README app payload is not a valid domain gateway configuration")
		}
	}
}

func TestReadmePolicyDomainGrantUsesIPPortPolicy(t *testing.T) {
	standard, err := hujson.Standardize(readReadmePolicy(t))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Grants []struct {
			App map[string]json.RawMessage `json:"app"`
		}
		NodeAttrs []struct {
			App  map[string]json.RawMessage `json:"app"`
			Attr []string                   `json:"attr"`
		} `json:"nodeAttrs"`
	}
	if err := json.Unmarshal(standard, &policy); err != nil {
		t.Fatal(err)
	}
	// The README grant names its gateway; resolve it with the README's own
	// NodeAttrs, as a node targeted by all of them would see them.
	caps := map[string]json.RawMessage{}
	var entries []json.RawMessage
	for _, attr := range policy.NodeAttrs {
		for _, key := range attr.Attr {
			caps[key] = nil
		}
		var values []json.RawMessage
		if err := json.Unmarshal(attr.App[domain.NodeConfigCapability], &values); err == nil {
			entries = append(entries, values...)
		}
	}
	if len(entries) > 0 {
		merged, _ := json.Marshal(entries)
		caps[domain.NodeConfigCapability] = merged
	}
	nodeConfig, ok := domain.ConfigFromNodeAttrs(caps)
	if !ok || nodeConfig.GatewaysErr != nil || len(nodeConfig.Gateways) == 0 {
		t.Fatalf("README gateways NodeAttr = %+v, %v", nodeConfig, ok)
	}
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.254.0.0/18")}
	for _, grant := range policy.Grants {
		raw, ok := grant.App[domain.Capability]
		if !ok {
			continue
		}
		parsed := domain.ResolveGrants(domain.Parse(map[string]json.RawMessage{domain.Capability: raw}), nodeConfig.Gateways)
		if !domain.Authorize(parsed, prefixes, "example.org", "tcp", 443) {
			t.Fatal("README ip entry did not authorize its TCP port")
		}
		if domain.Authorize(parsed, prefixes, "example.org", "udp", 443) {
			t.Fatal("README ip entry authorized an unsupported protocol")
		}
		return
	}
	t.Fatal("README policy has no domain gateway grant")
}
