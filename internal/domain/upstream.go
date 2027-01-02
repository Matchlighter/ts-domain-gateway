package domain

import (
	"encoding/json"
	"strings"
)

// NodeConfigCapability is a NodeAttr (not a peer-grant capability).
const NodeConfigCapability = "matchlighter.net/domain-gateway"

// ProxyScheme marks a DNS passthrough upstream that expects a PROXY protocol v2
// header naming the original client.
const ProxyScheme = "proxy://"

// NormalizeDNSUpstream accepts every NormalizeResolver form plus
// proxy://host[:port]. The system resolver cannot be proxied because its PROXY
// protocol support is unknown.
func NormalizeDNSUpstream(upstream string) (string, bool) {
	endpoint, proxied := strings.CutPrefix(upstream, ProxyScheme)
	if !proxied {
		return NormalizeResolver(upstream)
	}
	if IsSystemResolver(endpoint) {
		return "", false
	}
	resolver, ok := NormalizeResolver(endpoint)
	return ProxyScheme + resolver, ok
}

type NodeConfig struct {
	UpstreamDNS    string `json:"upstreamDNS"`
	HasUpstreamDNS bool   `json:"-"`
	// Gateways maps a gateway name (its egress tag) to its synthetic
	// ranges. Grants can name a gateway instead of repeating its ranges.
	Gateways GatewayRanges `json:"-"`
	// GatewaysErr is why a gateways entry was ignored. It does not affect
	// UpstreamDNS.
	GatewaysErr error `json:"-"`
}

// ConfigFromNodeAttrs reads the NodeAttr application payloads: each may set
// upstreamDNS, gateways, or both. An invalid upstreamDNS invalidates the
// config; an invalid gateways map is only dropped, with GatewaysErr set, so it
// cannot take the resolver with it.
func ConfigFromNodeAttrs(caps map[string]json.RawMessage) (NodeConfig, bool) {
	gatewayAttrs := gatewayAttrEntries(caps)
	raw, ok := caps[NodeConfigCapability]
	if !ok {
		result := NodeConfig{UpstreamDNS: "system"}
		if len(gatewayAttrs) > 0 {
			result.Gateways, result.GatewaysErr = parseGatewayRanges(gatewayAttrs)
		}
		return result, true
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil || len(values) == 0 {
		return NodeConfig{}, false
	}
	result := NodeConfig{}
	var gatewayEntries []json.RawMessage
	for _, raw := range values {
		var config struct {
			UpstreamDNS string          `json:"upstreamDNS"`
			Gateways    json.RawMessage `json:"gateways"`
		}
		if json.Unmarshal(raw, &config) != nil || (config.UpstreamDNS == "" && config.Gateways == nil) {
			return NodeConfig{}, false
		}
		if config.Gateways != nil {
			gatewayEntries = append(gatewayEntries, config.Gateways)
		}
		if config.UpstreamDNS == "" {
			continue
		}
		resolver, valid := NormalizeDNSUpstream(config.UpstreamDNS)
		if !valid {
			return NodeConfig{}, false
		}
		if result.UpstreamDNS != "" && result.UpstreamDNS != resolver {
			return NodeConfig{}, false
		}
		result.UpstreamDNS = resolver
		result.HasUpstreamDNS = true
	}
	if result.UpstreamDNS == "" {
		result.UpstreamDNS = "system"
	}
	gatewayEntries = append(gatewayEntries, gatewayAttrs...)
	if len(gatewayEntries) > 0 {
		result.Gateways, result.GatewaysErr = parseGatewayRanges(gatewayEntries)
	}
	return result, true
}

func IsSystemResolver(resolver string) bool { return strings.EqualFold(resolver, "system") }
