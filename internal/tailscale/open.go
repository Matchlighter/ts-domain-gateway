package tailscale

import (
	"context"
	"fmt"

	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"github.com/matchlighter/headscale-domain-proxies/internal/platform"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
)

// TSNetOptions configures the embedded tsnet node.
type TSNetOptions struct {
	Dir        string
	Hostname   string
	AuthKey    string
	ControlURL string
	Tags       []string
}

// Options selects and configures one Tailscale transport. There is no
// fallback between the two.
type Options struct {
	// Mode is "tsnet" (embedded node) or "tailscaled" (host daemon).
	Mode string
	// Socket is the tailscaled LocalAPI socket.
	Socket string
	TSNet  TSNetOptions
	// GatewayListen is where tailscaled mode receives REDIRECTed egress
	// flows.
	GatewayListen string
	// NeedSelfAddr makes Open fail if this node's tailnet address is unknown
	// in tailscaled mode (the DNS role binds it).
	NeedSelfAddr bool
	// AcceptRoutes makes a tsnet node accept peers' subnet routes, which an
	// egress needs to reach resolvers behind them.
	AcceptRoutes bool
}

// Open connects to the selected Tailscale transport and returns it as a
// platform.
func Open(ctx context.Context, options Options) (platform.Platform, error) {
	if options.Mode == "tailscaled" {
		api := NewLocalAPI(options.Socket)
		result := platform.Platform{Identity: api, Inventory: api, DNS: api, Tags: api, Routes: api}
		result.NodeConfig, result.NodeConfigErr = api.NodeConfig(ctx)
		data := &hostDataplane{gatewayListen: options.GatewayListen}
		if options.NeedSelfAddr {
			ip, err := api.TailscaleIP(ctx)
			if err != nil {
				return platform.Platform{}, err
			}
			data.self = ip
		}
		result.Net = data
		return result, nil
	}
	server, err := openTSNet(ctx, options.TSNet)
	if err != nil {
		return platform.Platform{}, err
	}
	client, err := server.LocalClient()
	if err != nil {
		return platform.Platform{}, err
	}
	if options.AcceptRoutes {
		if _, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
			return platform.Platform{}, fmt.Errorf("userspace gateway cannot accept tailnet subnet routes: %w", err)
		}
	}
	identity := TSNetIdentity{Client: client}
	result := platform.Platform{Identity: identity, Inventory: identity, DNS: identity, Tags: identity, Routes: identity}
	result.NodeConfig, result.NodeConfigErr = identity.NodeConfig(ctx)
	self, _ := server.TailscaleIPs()
	result.Net = &tsnetDataplane{server: server, client: client, self: self}
	return result, nil
}

// convertDNS turns the control plane's DNS settings into the overlay-neutral
// form.
func convertDNS(config *tailcfg.DNSConfig) *domain.TailnetDNS {
	if config == nil {
		return &domain.TailnetDNS{}
	}
	out := &domain.TailnetDNS{Routes: map[string][]string{}}
	for _, resolver := range config.Resolvers {
		if resolver != nil {
			out.Resolvers = append(out.Resolvers, resolver.Addr)
		}
	}
	for _, resolver := range config.FallbackResolvers {
		if resolver != nil {
			out.FallbackResolvers = append(out.FallbackResolvers, resolver.Addr)
		}
	}
	for suffix, resolvers := range config.Routes {
		addrs := []string{}
		for _, resolver := range resolvers {
			if resolver != nil {
				addrs = append(addrs, resolver.Addr)
			}
		}
		out.Routes[suffix] = addrs
	}
	return out
}
