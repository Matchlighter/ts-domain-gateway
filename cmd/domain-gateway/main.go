// domain-gateway is a low-allocation UDP synthetic-DNS server.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/matchlighter/headscale-domain-proxies/internal/dnsudp"
	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"github.com/tailscale/hujson"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/matchlighter/headscale-domain-proxies/internal/platform"
	"github.com/matchlighter/headscale-domain-proxies/internal/tailscale"
)

type config struct {
	GatewayListen             string        `json:"gateway_listen"`
	TailscaledSocket          string        `json:"tailscaled_socket"`
	UpstreamResolver          string        `json:"upstream_resolver"`
	UpstreamResolverInterface string        `json:"upstream_resolver_interface"`
	Egress                    *egressConfig `json:"egress"`
	// DNS holds the dns role's settings, as Egress holds egress's.
	DNS   *dnsSettings `json:"dns"`
	TSNet tsnetConfig  `json:"tsnet"`

	// The DNS settings, flattened from DNS (or the older top-level keys)
	// and then overridden by flags.
	Listen            string        `json:"-"`
	Database          string        `json:"-"`
	AllocationLease   string        `json:"-"`
	Slice             *domain.Slice `json:"-"`
	Sync              *syncConfig   `json:"-"`
	MaxNamesPerClient int           `json:"-"`
}

// dnsSettings is the "dns" section: everything only the dns role uses.
type dnsSettings struct {
	Listen          string        `json:"listen"`
	Database        string        `json:"database"`
	AllocationLease string        `json:"allocation_lease"`
	Slice           *domain.Slice `json:"slice"`
	Sync            *syncConfig   `json:"sync"`
	// MaxNamesPerClient caps the live names one client may create (default
	// 5000; negative turns the cap off).
	MaxNamesPerClient int `json:"max_names_per_client"`
}

// legacyDNSKeys are top-level keys from before the dns section. They still
// work, but not together with the same key in dns.
var legacyDNSKeys = map[string]string{"dns_listen": "listen", "database": "database", "allocation_lease": "allocation_lease"}

// flattenDNS copies the dns section, and the older top-level keys, into c.
func (c *config) flattenDNS(fields map[string]json.RawMessage) error {
	for _, name := range []string{"slice", "sync", "max_names_per_client"} {
		if _, found := fields[name]; found {
			return fmt.Errorf("%s belongs in the dns section: \"dns\": {\"%s\": ...}", name, name)
		}
	}
	var legacy struct {
		Listen          string `json:"dns_listen"`
		Database        string `json:"database"`
		AllocationLease string `json:"allocation_lease"`
	}
	raw, _ := json.Marshal(fields)
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return err
	}
	c.Listen, c.Database, c.AllocationLease = legacy.Listen, legacy.Database, legacy.AllocationLease
	if c.DNS == nil {
		return nil
	}
	var section map[string]json.RawMessage
	if err := json.Unmarshal(fields["dns"], &section); err != nil {
		return err
	}
	for old, key := range legacyDNSKeys {
		if _, top := fields[old]; top {
			if _, nested := section[key]; nested {
				return fmt.Errorf("%s is set both at the top level and as dns.%s; keep dns.%s", old, key, key)
			}
		}
	}
	if c.DNS.Listen != "" {
		c.Listen = c.DNS.Listen
	}
	if c.DNS.Database != "" {
		c.Database = c.DNS.Database
	}
	if c.DNS.AllocationLease != "" {
		c.AllocationLease = c.DNS.AllocationLease
	}
	c.Slice, c.Sync, c.MaxNamesPerClient = c.DNS.Slice, c.DNS.Sync, c.DNS.MaxNamesPerClient
	return nil
}

// egressConfig is the local startup authority for one egress instance. Its
// ranges must be advertised by egress and exactly match the policy grant.
type egressConfig struct {
	Ranges               []string         `json:"ranges"`
	PTRResolver          ptrResolverList  `json:"ptr_resolver"`
	PTRResolverInterface string           `json:"ptr_resolver_interface"`
	SelfCheck            *selfCheckConfig `json:"self_check"`
}

// selfCheckConfig tunes the tsnet egress self-check, which withdraws the
// advertised routes while backend DNS fails. It is on unless enabled is false.
type selfCheckConfig struct {
	Enabled  *bool  `json:"enabled"`
	Name     string `json:"name"`
	Interval string `json:"interval"`
}

func (c *selfCheckConfig) enabled() bool { return c == nil || c.Enabled == nil || *c.Enabled }

func (c *selfCheckConfig) interval() time.Duration {
	if c == nil || c.Interval == "" {
		return 10 * time.Second
	}
	interval, _ := time.ParseDuration(c.Interval)
	return interval
}

// ptrResolverList is ptr_resolver: one entry or a list of them. Each entry is
// "auto", "tag:<name>" or ip[:port].
type ptrResolverList []string

func (l *ptrResolverList) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		if one == "" {
			*l = nil
		} else {
			*l = ptrResolverList{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("egress.ptr_resolver must be a string or a list of strings")
	}
	if len(many) == 0 {
		return fmt.Errorf("egress.ptr_resolver list is empty; omit it to use the default")
	}
	*l = many
	return nil
}

// syncConfig enables peer sync between DNS nodes. Each node serves its
// mappings on port to nodes carrying peer_tag, and pulls theirs.
type syncConfig struct {
	PeerTag      string `json:"peer_tag"`
	Port         int    `json:"port"`
	PullInterval string `json:"pull_interval"`
}

const defaultSyncPort = 8053

func (c syncConfig) port() int {
	if c.Port == 0 {
		return defaultSyncPort
	}
	return c.Port
}

func (c syncConfig) interval() time.Duration {
	if c.PullInterval == "" {
		return domain.DefaultPullInterval
	}
	interval, _ := time.ParseDuration(c.PullInterval)
	return interval
}

func (c syncConfig) validate() error {
	target, err := domain.ParsePTRTarget(c.PeerTag)
	if err != nil || target.Kind != domain.PTRTargetTag {
		return fmt.Errorf("invalid sync.peer_tag %q (want tag:<name>)", c.PeerTag)
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("invalid sync.port %d", c.Port)
	}
	if c.PullInterval != "" {
		if interval, err := time.ParseDuration(c.PullInterval); err != nil || interval <= 0 {
			return fmt.Errorf("invalid sync.pull_interval %q", c.PullInterval)
		}
	}
	return nil
}

// localEgressGatewayKey names the single local gateway entry used for egress
// flow enforcement and route advertisement.
const localEgressGatewayKey = "local-egress"

type tsnetConfig struct {
	Dir        string   `json:"dir"`
	Hostname   string   `json:"hostname"`
	AuthKey    string   `json:"auth_key"`
	ControlURL string   `json:"control_url"`
	Tags       []string `json:"tags"`
}

type command struct {
	Role      string
	Transport string
	Config    config
	// Bootstrap lets a cluster's first DNS node allocate with an empty
	// database and no peer to pull from.
	Bootstrap bool
}

func main() {
	cmd, err := parseCommand(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	if cmd.Role == "dns" {
		runDNS(context.Background(), cmd.Config, cmd.Transport, cmd.Bootstrap)
		return
	}
	runEgress(context.Background(), cmd.Config, cmd.Transport)
}

func parseCommand(args []string) (command, error) {
	if len(args) == 0 || (args[0] != "dns" && args[0] != "egress") {
		return command{}, fmt.Errorf("usage: domain-gateway <dns|egress> [-mode tsnet|tailscaled] [-config path] [daemon flags]")
	}
	path, err := configPath(args[1:])
	if err != nil {
		return command{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return command{}, err
	}
	data, err = hujson.Standardize(data)
	if err != nil {
		return command{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return command{}, err
	}
	for _, name := range []string{"tsnet_dir", "tsnet_hostname", "tsnet_auth_key", "tsnet_tags"} {
		if _, found := fields[name]; found {
			return command{}, fmt.Errorf("%s is no longer supported; use tsnet.%s", name, strings.TrimPrefix(name, "tsnet_"))
		}
	}
	var legacy struct {
		Egress map[string]json.RawMessage `json:"egress"`
	}
	if err := json.Unmarshal(data, &legacy); err != nil {
		return command{}, err
	}
	if _, found := legacy.Egress["tag"]; found {
		return command{}, fmt.Errorf("egress.tag is no longer supported")
	}
	for old, replacement := range map[string]string{"dns_resolver": "ptr_resolver", "upstream_dns_interface": "upstream_resolver_interface or ptr_resolver_interface"} {
		if _, found := legacy.Egress[old]; found {
			return command{}, fmt.Errorf("egress.%s is no longer supported; use %s", old, replacement)
		}
	}
	var c config
	if err := json.Unmarshal(data, &c); err != nil {
		return command{}, err
	}
	if err := c.flattenDNS(fields); err != nil {
		return command{}, err
	}
	fs := flag.NewFlagSet("domain-gateway "+args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	mode := fs.String("mode", "tsnet", "transport: tsnet or tailscaled")
	fs.String("config", path, "configuration file")
	fs.StringVar(&c.Listen, "dns-listen", c.Listen, "DNS UDP listen address")
	fs.StringVar(&c.GatewayListen, "gateway-listen", c.GatewayListen, "egress TCP listen address")
	fs.StringVar(&c.TailscaledSocket, "tailscaled-socket", c.TailscaledSocket, "tailscaled LocalAPI socket")
	fs.StringVar(&c.Database, "database", c.Database, "allocation database URL (sqlite:// or postgres://)")
	fs.StringVar(&c.AllocationLease, "allocation-lease", c.AllocationLease, "synthetic allocation lease duration")
	fs.StringVar(&c.UpstreamResolver, "upstream-resolver", c.UpstreamResolver, "fallback DNS resolver (host[:port] or system; the dns role also accepts proxy://host[:port])")
	fs.StringVar(&c.TSNet.Dir, "tsnet-dir", c.TSNet.Dir, "tsnet state directory")
	fs.StringVar(&c.TSNet.Hostname, "tsnet-hostname", c.TSNet.Hostname, "tsnet hostname")
	fs.StringVar(&c.TSNet.AuthKey, "tsnet-auth-key", c.TSNet.AuthKey, "tsnet auth key")
	fs.StringVar(&c.TSNet.ControlURL, "tsnet-control-url", c.TSNet.ControlURL, "tsnet coordination server URL")
	tags := fs.String("tsnet-tags", strings.Join(c.TSNet.Tags, ","), "comma-separated tsnet tags")
	sliceIndex := fs.Int("slice-index", -1, "dns role: this node's dns.slice.index, so DNS nodes can share one config file")
	bootstrap := fs.Bool("bootstrap", false, "dns role with sync: allocate from an empty database without a peer (a new cluster's first node only)")
	if err := fs.Parse(args[1:]); err != nil {
		return command{}, err
	}
	if *mode != "tsnet" && *mode != "tailscaled" {
		return command{}, fmt.Errorf("invalid -mode %q (want tsnet or tailscaled)", *mode)
	}
	if *sliceIndex >= 0 {
		if c.Slice == nil || c.Slice.Count == 0 {
			return command{}, fmt.Errorf("-slice-index needs dns.slice.count in the config")
		}
		slice := *c.Slice
		slice.Index = *sliceIndex
		c.Slice = &slice
	}
	if args[0] != "dns" && c.DNS != nil {
		return command{}, fmt.Errorf("the dns section is only valid for the dns role")
	}
	if c.AllocationLease != "" {
		lease, err := time.ParseDuration(c.AllocationLease)
		if err != nil || lease <= 0 {
			return command{}, fmt.Errorf("invalid allocation lease %q", c.AllocationLease)
		}
	}
	if args[0] == "dns" && c.Egress != nil {
		return command{}, fmt.Errorf("egress assignment is only valid for the egress role")
	}
	if c.Slice != nil {
		if args[0] != "dns" {
			return command{}, fmt.Errorf("dns.slice is only valid for the dns role")
		}
		if err := c.Slice.Validate(); err != nil {
			return command{}, err
		}
		if strings.HasPrefix(c.Database, "postgres:") && c.Slice.Count > 1 {
			return command{}, fmt.Errorf("slice needs each DNS node's own sqlite:// database, not a shared PostgreSQL one")
		}
	}
	if c.Sync != nil {
		if args[0] != "dns" {
			return command{}, fmt.Errorf("dns.sync is only valid for the dns role")
		}
		if err := c.Sync.validate(); err != nil {
			return command{}, err
		}
		if c.Slice == nil || c.Slice.Count < 2 {
			return command{}, fmt.Errorf("sync needs a slice with count of at least 2, so each DNS node has its own slice")
		}
		if strings.HasPrefix(c.Database, "postgres:") {
			return command{}, fmt.Errorf("sync is for DNS nodes with their own sqlite:// database, not a shared PostgreSQL one")
		}
	}
	if *bootstrap && c.Sync == nil {
		return command{}, fmt.Errorf("-bootstrap is only meaningful for the dns role with sync configured")
	}
	if args[0] == "dns" && c.UpstreamResolver != "" {
		if _, ok := domain.NormalizeDNSUpstream(c.UpstreamResolver); !ok {
			return command{}, fmt.Errorf("invalid upstream_resolver %q (want [%s]host[:port] or system)", c.UpstreamResolver, domain.ProxyScheme)
		}
	}
	if args[0] == "egress" {
		if _, err := pinnedRanges(c); err != nil {
			return command{}, err
		}
		if _, err := egressUpstreamResolverInterface(c); err != nil {
			return command{}, err
		}
		if _, err := egressPTRResolverInterface(c); err != nil {
			return command{}, err
		}
		if _, _, err := egressPTRResolver(c); err != nil {
			return command{}, err
		}
		if check := c.Egress.SelfCheck; check != nil && check.Interval != "" {
			if interval, err := time.ParseDuration(check.Interval); err != nil || interval <= 0 {
				return command{}, fmt.Errorf("invalid egress.self_check.interval %q", check.Interval)
			}
		}
		if _, err := configuredResolver(selectedResolver(c, domain.NodeConfig{})); err != nil {
			return command{}, err
		}
	}
	if *tags == "" {
		c.TSNet.Tags = nil
	} else {
		c.TSNet.Tags = strings.Split(*tags, ",")
	}
	return command{Role: args[0], Transport: *mode, Config: c, Bootstrap: *bootstrap}, nil
}

// configuredResolver validates an egress resolver. Egress lookups have no DNS
// client to identify, so the DNS-only proxy:// scheme is rejected.
func configuredResolver(resolver string) (string, error) {
	if strings.HasPrefix(resolver, domain.ProxyScheme) {
		return "", fmt.Errorf("upstream resolver %q: %s is only valid for the dns role; scope the NodeAttr to DNS nodes", resolver, domain.ProxyScheme)
	}
	normalized, ok := domain.NormalizeResolver(resolver)
	if !ok {
		return "", fmt.Errorf("invalid upstream resolver %q (want host[:port] or system)", resolver)
	}
	return normalized, nil
}

// selectedResolver applies the precedence shared by both roles: NodeAttr, then
// the local upstream_resolver, then the host's system resolver.
func selectedResolver(c config, nodeConfig domain.NodeConfig) string {
	if nodeConfig.HasUpstreamDNS {
		return nodeConfig.UpstreamDNS
	}
	if c.UpstreamResolver != "" {
		return c.UpstreamResolver
	}
	return "system"
}

// dnsUpstream returns the DNS role's passthrough endpoint and whether it
// expects a PROXY protocol header.
func dnsUpstream(c config, nodeConfig domain.NodeConfig) (string, bool, error) {
	selected := selectedResolver(c, nodeConfig)
	upstream, ok := domain.NormalizeDNSUpstream(selected)
	if !ok {
		return "", false, fmt.Errorf("invalid upstream resolver %q (want [%s]host[:port] or system)", selected, domain.ProxyScheme)
	}
	if domain.IsSystemResolver(upstream) {
		upstream, err := systemUpstream()
		return upstream, false, err
	}
	endpoint, proxied := strings.CutPrefix(upstream, domain.ProxyScheme)
	return endpoint, proxied, nil
}

// egressBackendResolver applies the non-capability part of egress resolver
// precedence; "system" always means the host's non-Tailscale resolver.
func egressBackendResolver(c config, nodeConfig domain.NodeConfig) (string, bool, error) {
	resolver, err := configuredResolver(selectedResolver(c, nodeConfig))
	if err != nil {
		return "", false, err
	}
	if domain.IsSystemResolver(resolver) {
		resolver, err := systemUpstream()
		return resolver, true, err
	}
	return resolver, false, nil
}

// pinnedRanges parses egress.ranges, the optional local ranges. They are the
// fallback when no gateways NodeAttr names one of this node's tags.
func pinnedRanges(c config) ([]netip.Prefix, error) {
	if c.Egress == nil {
		return nil, fmt.Errorf("egress requires an egress section")
	}
	prefixes := make([]netip.Prefix, 0, len(c.Egress.Ranges))
	for _, raw := range c.Egress.Ranges {
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() {
			return nil, fmt.Errorf("invalid egress range %q", raw)
		}
		for _, prior := range prefixes {
			if prefix.Overlaps(prior) {
				return nil, fmt.Errorf("overlapping egress range %q", raw)
			}
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

// egressGateways builds the egress's single local gateway from its pinned
// ranges (egress.ranges).
func egressGateways(c config, resolver string, systemResolver ...bool) (map[string]domain.Gateway, error) {
	prefixes, err := pinnedRanges(c)
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("egress requires at least one egress.ranges entry")
	}
	return map[string]domain.Gateway{localEgressGatewayKey: {Prefixes: prefixes, Resolver: resolver, SystemResolver: len(systemResolver) != 0 && systemResolver[0]}}, nil
}

// egressRanges picks what this egress advertises: the ranges of the gateways
// named after its tags in the gateways NodeAttr, or else the pinned
// egress.ranges. Neither is an error.
func egressRanges(policy domain.GatewayRanges, tags []string, pinned []netip.Prefix) ([]netip.Prefix, string, error) {
	names, fromPolicy := domain.SelfGateways(policy, tags)
	switch {
	case len(fromPolicy) > 0:
		source := "gateways NodeAttr (" + strings.Join(names, ", ") + ")"
		if len(pinned) > 0 && !samePrefixes(pinned, fromPolicy) {
			source += "; egress.ranges differs and is ignored"
		}
		return fromPolicy, source, nil
	case len(pinned) > 0:
		return pinned, "egress.ranges (no gateways NodeAttr names this node's tags)", nil
	default:
		return nil, "", fmt.Errorf("no synthetic ranges: add this node's tag to the gateways NodeAttr, or set egress.ranges")
	}
}

func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// selfTags returns this node's own tags from the overlay inventory.
func selfTags(ctx context.Context, overlay platform.Platform) []string {
	self := overlay.Net.SelfAddr()
	if !self.IsValid() || overlay.Inventory == nil {
		return nil
	}
	nodes, err := overlay.Inventory.TaggedNodes(ctx)
	if err != nil {
		return nil
	}
	for _, node := range nodes {
		if node.Address == self.String() {
			tags := make([]string, 0, len(node.Tags))
			for tag := range node.Tags {
				tags = append(tags, tag)
			}
			sort.Strings(tags)
			return tags
		}
	}
	return nil
}

// watchGatewayRanges logs when the policy's ranges for this egress change.
// Advertised routes only change on restart, so a policy edit never withdraws
// them by itself.
func watchGatewayRanges(ctx context.Context, overlay platform.Platform, tags []string, advertised []netip.Prefix) {
	if overlay.Self == nil {
		return
	}
	var reported string
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		config, err := overlay.Self.NodeConfig(ctx)
		if err != nil || config.GatewaysErr != nil {
			continue
		}
		_, ranges := domain.SelfGateways(config.Gateways, tags)
		if len(ranges) == 0 || samePrefixes(ranges, advertised) {
			reported = ""
			continue
		}
		if now := fmt.Sprint(ranges); now != reported {
			log.Printf("domain-gateway: WARNING: the gateways NodeAttr now gives this egress %v but it advertises %v; restart egress to apply", ranges, advertised)
			reported = now
		}
	}
}

// egressUpstreamDNSInterface selects how tsnet reaches an appcap resolver.
// "auto" follows an active peer subnet route when it contains the resolver IP
// and otherwise uses the host network. The forced values are useful when both
// paths exist or an operator needs a deterministic path.
func egressResolverInterface(value string) (string, error) {
	if value == "" {
		value = "auto"
	}
	switch value {
	case "auto", "tailnet", "host":
		return value, nil
	default:
		return "", fmt.Errorf("invalid egress upstream_dns_interface %q (want auto, tailnet, or host)", value)
	}
}

func egressUpstreamResolverInterface(c config) (string, error) {
	return egressResolverInterface(c.UpstreamResolverInterface)
}

func egressPTRResolverInterface(c config) (string, error) {
	if c.Egress == nil {
		return egressResolverInterface("")
	}
	return egressResolverInterface(c.Egress.PTRResolverInterface)
}

// egressPTRResolver parses ptr_resolver. configured is false when it is unset,
// which keeps each transport's default PTR path.
func egressPTRResolver(c config) ([]domain.PTRTarget, bool, error) {
	if c.Egress == nil || len(c.Egress.PTRResolver) == 0 {
		return nil, false, nil
	}
	targets := make([]domain.PTRTarget, 0, len(c.Egress.PTRResolver))
	for _, raw := range c.Egress.PTRResolver {
		target, err := domain.ParsePTRTarget(raw)
		if err != nil {
			return nil, false, err
		}
		targets = append(targets, target)
	}
	return targets, true, nil
}

// newPTRResolver builds the parallel PTR lookup shared by every egress path,
// with its default timeouts, retransmit, and caching.
func newPTRResolver(endpoints func(context.Context, string) ([]domain.PTREndpoint, error), dial func(context.Context, string, domain.PTREndpoint) (net.Conn, error)) *domain.PTRResolver {
	return &domain.PTRResolver{Endpoints: endpoints, Dial: dial}
}

// staticPTREndpoints returns a fixed set of resolver addresses.
func staticPTREndpoints(addresses []string) func(context.Context, string) ([]domain.PTREndpoint, error) {
	endpoints := make([]domain.PTREndpoint, len(addresses))
	for i, address := range addresses {
		endpoints[i] = domain.PTREndpoint{Address: address}
	}
	return func(context.Context, string) ([]domain.PTREndpoint, error) { return endpoints, nil }
}

// logEmptyPTRTargets warns at startup about tag or auto entries that find no
// DNS node yet. Egress keeps running; the entries are re-read on every
// lookup, so the nodes are used as soon as they appear.
func logEmptyPTRTargets(ctx context.Context, endpoints *domain.PTREndpoints) {
	for _, target := range endpoints.Targets {
		if target.Kind == domain.PTRTargetAddress {
			continue
		}
		probe := &domain.PTREndpoints{Targets: []domain.PTRTarget{target}, Nodes: endpoints.Nodes, DNS: endpoints.DNS}
		if _, err := probe.Resolve(ctx, "in-addr.arpa."); err != nil {
			log.Printf("domain-gateway: egress.ptr_resolver currently finds no DNS node: %v", err)
		}
	}
}

// lookupPTR queries the synthetic-address authority using the configured
// egress DNS path. All resolvers are asked at once.
func lookupPTR(ctx context.Context, ip netip.Addr, resolvers []string, dial domain.ResolverDial) ([]string, error) {
	return newPTRResolver(staticPTREndpoints(resolvers), func(ctx context.Context, network string, endpoint domain.PTREndpoint) (net.Conn, error) {
		return dial(ctx, network, endpoint.Address)
	}).Lookup(ctx, ip)
}

func configPath(args []string) (string, error) {
	path := "config.json"
	for i := 0; i < len(args); i++ {
		if args[i] == "-config" || args[i] == "--config" {
			if i+1 == len(args) {
				return "", fmt.Errorf("%s requires a path", args[i])
			}
			path = args[i+1]
			i++
			continue
		}
		if value, ok := strings.CutPrefix(args[i], "-config="); ok {
			path = value
		}
		if value, ok := strings.CutPrefix(args[i], "--config="); ok {
			path = value
		}
	}
	return filepath.Clean(path), nil
}

// openPlatform opens the selected Tailscale transport. It never falls back
// from one transport to the other.
func openPlatform(ctx context.Context, c config, transport string, role string) (platform.Platform, error) {
	return tailscale.Open(ctx, tailscale.Options{
		Mode:          transport,
		Socket:        c.TailscaledSocket,
		TSNet:         tailscale.TSNetOptions{Dir: c.TSNet.Dir, Hostname: c.TSNet.Hostname, AuthKey: c.TSNet.AuthKey, ControlURL: c.TSNet.ControlURL, Tags: c.TSNet.Tags},
		GatewayListen: c.GatewayListen,
		NeedSelfAddr:  role == "dns",
		AcceptRoutes:  role == "egress",
	})
}

func runEgress(ctx context.Context, c config, transport string) {
	overlay, err := openPlatform(ctx, c, transport, "egress")
	if err != nil {
		log.Fatal(err)
	}
	upstreamResolverInterface, err := egressUpstreamResolverInterface(c)
	if err != nil {
		log.Fatal(err)
	}
	ptrResolverInterface, err := egressPTRResolverInterface(c)
	if err != nil {
		log.Fatal(err)
	}
	resolverDial := overlay.Net.ResolverDial(upstreamResolverInterface)
	ptrResolverDial := overlay.Net.ResolverDial(ptrResolverInterface)
	if overlay.NodeConfigErr != nil {
		log.Printf("domain-gateway: gateway NodeAttr unavailable: %v", overlay.NodeConfigErr)
	}
	backendResolver, systemResolver, err := egressBackendResolver(c, overlay.NodeConfig)
	if err != nil {
		log.Fatal(err)
	}
	targets, configured, err := egressPTRResolver(c)
	if err != nil {
		log.Fatal(err)
	}
	// Tag entries are overlay nodes: always dialed over the overlay. Other
	// entries follow ptr_resolver_interface.
	ptrDial := func(ctx context.Context, network string, endpoint domain.PTREndpoint) (net.Conn, error) {
		if endpoint.Tailnet {
			return overlay.Net.Dial(ctx, network, endpoint.Address)
		}
		return ptrResolverDial(ctx, network, endpoint.Address)
	}
	var ptrLookup func(context.Context, netip.Addr) ([]string, error)
	switch {
	case configured:
		endpoints := &domain.PTREndpoints{Targets: targets, Nodes: overlay.Inventory, DNS: overlay.DNS}
		logEmptyPTRTargets(ctx, endpoints)
		ptrLookup = newPTRResolver(endpoints.Resolve, ptrDial).Lookup
	case overlay.Net.Userspace():
		// Unset keeps the original behavior: the advertised resolvers as read
		// at startup. "auto" reads them live instead.
		dnsConfig, err := overlay.DNS.DNSConfig(ctx)
		if err != nil {
			log.Fatal("userspace gateway requires egress.ptr_resolver or an advertised Tailscale DNS resolver")
		}
		var dnsResolvers []string
		for _, addr := range dnsConfig.Resolvers {
			if addr == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				addr = net.JoinHostPort(addr, "53")
			}
			dnsResolvers = append(dnsResolvers, addr)
		}
		if len(dnsResolvers) == 0 {
			log.Fatal("userspace gateway requires egress.ptr_resolver or an advertised Tailscale DNS resolver")
		}
		ptrLookup = newPTRResolver(staticPTREndpoints(dnsResolvers), ptrDial).Lookup
	}
	// Unset on the host network leaves PTRLookup nil: the host's resolver.
	pinned, err := pinnedRanges(c)
	if err != nil {
		log.Fatal(err)
	}
	if overlay.NodeConfig.GatewaysErr != nil {
		log.Printf("domain-gateway: ERROR: gateways NodeAttr ignored: %v", overlay.NodeConfig.GatewaysErr)
	}
	tags := selfTags(ctx, overlay)
	prefixes, source, err := egressRanges(overlay.NodeConfig.Gateways, tags, pinned)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("domain-gateway: egress advertises %v from %s", prefixes, source)
	go watchGatewayRanges(ctx, overlay, tags, prefixes)
	// Names lets grants that name one of this node's tags as their gateway
	// apply here; grants with a range still have to match it exactly.
	gs := map[string]domain.Gateway{localEgressGatewayKey: {Prefixes: prefixes, Names: tags, Resolver: backendResolver, SystemResolver: systemResolver}}
	s := &domain.Service{Identity: overlay.Identity, Gateways: gs, ResolverDial: resolverDial, SystemResolver: func(context.Context) (string, error) { return systemUpstream() }, PTRLookup: ptrLookup}
	var check *domain.SelfCheck
	if settings := c.Egress.SelfCheck; settings.enabled() && overlay.Net.Userspace() {
		backend := func(context.Context) (string, error) { return backendResolver, nil }
		checkDial := resolverDial
		if systemResolver {
			backend = func(context.Context) (string, error) { return systemUpstream() }
			checkDial = nil
		}
		name := ""
		if settings != nil {
			name = settings.Name
		}
		check = &domain.SelfCheck{Check: domain.ResolverCheck(backend, checkDial, name), Interval: settings.interval()}
	}
	handle := func(conn net.Conn, src, dst netip.AddrPort) { s.ProxyTCP(ctx, conn, src, dst) }
	if err := overlay.Net.ServeSynthetic(ctx, prefixes, handle, check); err != nil && err != context.Canceled {
		log.Fatal(err)
	}
}

func runDNS(ctx context.Context, c config, transport string, bootstrap bool) {
	tailnet, err := openPlatform(ctx, c, transport, "dns")
	if err != nil {
		log.Fatal(err)
	}
	if tailnet.NodeConfigErr != nil {
		log.Fatal("missing or invalid domain-gateway NodeAttr: ", tailnet.NodeConfigErr)
	}
	upstream, proxied, err := dnsUpstream(c, tailnet.NodeConfig)
	if err != nil {
		log.Fatal(err)
	}
	alloc := domain.NewAllocator()
	lease := domain.DefaultRetention
	if c.AllocationLease != "" {
		lease, _ = time.ParseDuration(c.AllocationLease)
	}
	store, closeStore, err := allocationStore(ctx, c, lease)
	if err != nil {
		log.Fatal(err)
	}
	defer closeStore()
	if c.Sync != nil {
		sliceStore := store.(*domain.SliceStore)
		syncer := startSync(ctx, c, tailnet, sliceStore, lease, bootstrap)
		store = &domain.Replicator{Store: sliceStore, Syncer: syncer}
	}
	s := &domain.Service{Identity: tailnet.Identity, Gateways: map[string]domain.Gateway{}, Allocations: alloc, Lifecycle: &domain.AllocationLifecycle{Allocator: alloc, Store: store, Lease: lease}, NameLimit: nameLimit(c)}
	if tailnet.NodeConfig.GatewaysErr != nil {
		log.Printf("domain-gateway: ERROR: gateways NodeAttr ignored: %v", tailnet.NodeConfig.GatewaysErr)
	}
	if tailnet.Self != nil {
		gateways := &domain.GatewayCache{Source: tailnet.Self, Logf: log.Printf}
		s.GatewayRanges = gateways.Ranges
	}
	conn, err := tailnet.Net.ListenPacket("udp", dnsListenAddress(c.Listen, tailnet.Net.SelfAddr()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	upstreamAddr := mustAddr(upstream)
	(dnsudp.Server{
		Upstream:      upstreamAddr,
		ProxyProtocol: proxied,
		Decide: func(ctx context.Context, source netip.Addr, question dnsudp.Question) dnsudp.Decision {
			if question.Type == dnsudp.TypePTR {
				if synthetic, reverse := dnsudp.ReverseIPv4(question.Name); reverse {
					if mapping, found := s.PTRMapping(ctx, synthetic); found {
						return dnsudp.Decision{Outcome: dnsudp.PTR, PTRName: mapping.Domain}
					}
					return dnsudp.Decision{Outcome: dnsudp.PTR}
				}
			}
			if ips, tagged := domain.ResolveTags(ctx, question.Name, tailnet.Inventory); tagged {
				if question.Type == dnsudp.TypeA && len(ips) > 0 {
					if ip, err := netip.ParseAddr(ips[0]); err == nil {
						return dnsudp.Decision{Outcome: dnsudp.Address, Address: ip}
					}
				}
				return dnsudp.Decision{Outcome: dnsudp.NoResponse}
			}
			if !source.IsValid() {
				return dnsudp.Decision{Outcome: dnsudp.NoResponse}
			}
			if question.Type != dnsudp.TypeA {
				// AAAA and other types for a protected name get no data and
				// never allocate.
				if s.IsProtected(ctx, source, question.Name) {
					return dnsudp.Decision{Outcome: dnsudp.NoData}
				}
				return dnsudp.Decision{Outcome: dnsudp.Passthrough}
			}
			ip, outcome := s.DNSAnswer(ctx, source, question.Name)
			switch outcome {
			case domain.DNSSynthesized:
				return dnsudp.Decision{Outcome: dnsudp.Address, Address: ip}
			case domain.DNSUnavailable:
				return dnsudp.Decision{Outcome: dnsudp.Unavailable}
			default:
				return dnsudp.Decision{Outcome: dnsudp.Passthrough}
			}
		},
	}).Serve(ctx, conn)
}

// nameLimit returns the per-client cap on new names; a negative
// max_names_per_client turns it off.
func nameLimit(c config) *domain.NameLimit {
	switch {
	case c.MaxNamesPerClient < 0:
		return nil
	case c.MaxNamesPerClient == 0:
		return &domain.NameLimit{Max: domain.DefaultMaxNamesPerClient}
	}
	return &domain.NameLimit{Max: c.MaxNamesPerClient}
}

// startSync serves this node's mappings to its DNS peers and pulls theirs.
// A node whose database started empty gets SERVFAIL for new names until its
// first pull, unless bootstrap marks it as a new cluster's first node.
func startSync(ctx context.Context, c config, tailnet platform.Platform, store *domain.SliceStore, lease time.Duration, bootstrap bool) *domain.Syncer {
	store.RequireSync()
	if bootstrap {
		if err := store.MarkSynced(ctx); err != nil {
			log.Fatal(err)
		}
		log.Print("domain-gateway: -bootstrap: allocating without a first pull from a peer")
	}
	// A userspace dataplane listens only on the tailnet; on the host, bind
	// the node's tailnet address so peers cannot reach it another way.
	address := ":" + strconv.Itoa(c.Sync.port())
	if !tailnet.Net.Userspace() {
		address = net.JoinHostPort(tailnet.Net.SelfAddr().String(), strconv.Itoa(c.Sync.port()))
	}
	listener, err := tailnet.Net.Listen("tcp", address)
	if err != nil {
		log.Fatalf("peer sync listener: %v", err)
	}
	syncer := &domain.Syncer{
		Store:    store,
		PeerTag:  c.Sync.PeerTag,
		Peers:    domain.TaggedPeers(tailnet.Inventory, c.Sync.PeerTag, []netip.Addr{tailnet.Net.SelfAddr()}, c.Sync.port()),
		Tags:     tailnet.Tags,
		Dial:     tailnet.Net.Dial,
		Interval: c.Sync.interval(),
		Lease:    lease,
	}
	go func() {
		if err := syncer.Serve(ctx, listener); err != nil && ctx.Err() == nil {
			log.Fatalf("peer sync server: %v", err)
		}
	}()
	go syncer.Run(ctx)
	return syncer
}

func dnsListenAddress(configured string, ip netip.Addr) string {
	if configured != "" {
		return configured
	}
	return net.JoinHostPort(ip.String(), "53")
}

// allocationStore opens the DNS role's allocation state. SQLite, or no
// database at all, gives each node its own state and slice; PostgreSQL keeps
// the shared-database store.
func allocationStore(ctx context.Context, c config, lease time.Duration) (domain.AllocationStore, func(), error) {
	if strings.HasPrefix(c.Database, "postgres:") {
		store, err := domain.OpenAllocationStore(ctx, c.Database)
		if err != nil {
			return nil, func() {}, err
		}
		return store, func() { _ = store.Close() }, nil
	}
	var slice domain.Slice
	if c.Slice != nil {
		slice = *c.Slice
	}
	store, err := domain.OpenSliceStore(ctx, c.Database, domain.SliceStoreOptions{Slice: slice, Lease: lease})
	if err != nil {
		return nil, func() {}, err
	}
	return store, func() { _ = store.Close() }, nil
}

func systemUpstream() (string, error) {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "nameserver" || fields[1] == "100.100.100.100" {
			continue
		}
		if net.ParseIP(fields[1]) != nil {
			return net.JoinHostPort(fields[1], strconv.Itoa(53)), nil
		}
	}
	return "", fmt.Errorf("system resolver has no non-Tailscale nameserver")
}
func mustAddr(s string) *net.UDPAddr {
	a, e := net.ResolveUDPAddr("udp", s)
	if e != nil {
		log.Fatal(e)
	}
	return a
}
