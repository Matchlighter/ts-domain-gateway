package main

import (
	"context"
	"errors"
	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseCommandSeparatesRoleTransportAndConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"tsnet":{"dir":"from-file","hostname":"from-file-host","auth_key":"from-file-key","control_url":"https://headscale.example.test","tags":["tag:file"]},"database":"postgres://from-file","egress":{"ranges":["10.254.0.0/18"],"ptr_resolver":"192.0.2.53"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cmd, err := parseCommand([]string{"egress", "-config", path, "-mode", "tailscaled", "-gateway-listen", "127.0.0.1:15001", "-tsnet-control-url", "https://flag.example.test", "-tsnet-tags", "tag:one,tag:two"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Role != "egress" || cmd.Transport != "tailscaled" {
		t.Fatalf("role/transport = %q/%q", cmd.Role, cmd.Transport)
	}
	if cmd.Config.GatewayListen != "127.0.0.1:15001" || len(cmd.Config.TSNet.Tags) != 2 || cmd.Config.TSNet.Dir != "from-file" || cmd.Config.TSNet.Hostname != "from-file-host" || cmd.Config.TSNet.AuthKey != "from-file-key" || cmd.Config.TSNet.ControlURL != "https://flag.example.test" || cmd.Config.Database != "postgres://from-file" || len(cmd.Config.Egress.PTRResolver) != 1 || cmd.Config.Egress.PTRResolver[0] != "192.0.2.53" {
		t.Fatalf("flags did not override and retain configuration: %+v", cmd.Config)
	}
}

func TestEgressPTRResolverUsesDocumentedConfiguration(t *testing.T) {
	c := config{Egress: &egressConfig{Ranges: []string{"10.254.0.0/18"}, PTRResolver: ptrResolverList{"192.0.2.53"}}}
	targets, configured, err := egressPTRResolver(c)
	if err != nil {
		t.Fatal(err)
	}
	if !configured || len(targets) != 1 || targets[0] != (domain.PTRTarget{Kind: domain.PTRTargetAddress, Value: "192.0.2.53:53"}) {
		t.Fatalf("PTR resolver = %+v, configured = %v", targets, configured)
	}
	c.Egress.PTRResolver = ptrResolverList{"192.0.2.53:5353", "tag:dgw-dns", "auto", "2001:db8::53", "[2001:db8::54]:5353"}
	targets, configured, err = egressPTRResolver(c)
	want := []domain.PTRTarget{
		{Kind: domain.PTRTargetAddress, Value: "192.0.2.53:5353"},
		{Kind: domain.PTRTargetTag, Value: "tag:dgw-dns"},
		{Kind: domain.PTRTargetAuto},
		{Kind: domain.PTRTargetAddress, Value: "[2001:db8::53]:53"},
		{Kind: domain.PTRTargetAddress, Value: "[2001:db8::54]:5353"},
	}
	if err != nil || !configured || len(targets) != len(want) {
		t.Fatalf("PTR resolver list = %+v, configured = %v, err = %v", targets, configured, err)
	}
	for i := range want {
		if targets[i] != want[i] {
			t.Fatalf("PTR resolver %d = %+v, want %+v", i, targets[i], want[i])
		}
	}
	gateways, err := egressGateways(c, "100.100.100.100:53")
	if err != nil {
		t.Fatal(err)
	}
	if got := gateways[localEgressGatewayKey].Resolver; got != "100.100.100.100:53" {
		t.Fatalf("backend resolver = %q, want appcap fallback", got)
	}
}

func TestEgressPTRResolverRejectsNonIP(t *testing.T) {
	for _, value := range []string{"resolver.example.test", "192.0.2.53:0", "192.0.2.53:invalid", "tag:", "tag:dgw.dns", "tag:1dns", "dgw-dns.tags", "AUTO", "fe80::1%eth0"} {
		c := config{Egress: &egressConfig{Ranges: []string{"10.254.0.0/18"}, PTRResolver: ptrResolverList{value}}}
		if _, _, err := egressPTRResolver(c); err == nil {
			t.Fatalf("egress accepted invalid PTR resolver %q", value)
		}
	}
}

func TestParseCommandAcceptsPTRResolverStringOrList(t *testing.T) {
	for _, test := range []struct {
		json string
		want []string
		ok   bool
	}{
		{`"tag:dgw-dns"`, []string{"tag:dgw-dns"}, true},
		{`["192.0.2.53", "tag:dgw-dns", "auto"]`, []string{"192.0.2.53", "tag:dgw-dns", "auto"}, true},
		{`""`, nil, true},
		{`[]`, nil, false},
		{`[53]`, nil, false},
		{`["not an ip"]`, nil, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(`{"egress":{"ranges":["10.254.0.0/18"],"ptr_resolver":`+test.json+`}}`), 0600); err != nil {
			t.Fatal(err)
		}
		cmd, err := parseCommand([]string{"egress", "-config", path})
		if (err == nil) != test.ok {
			t.Fatalf("ptr_resolver %s: err = %v, want ok = %v", test.json, err, test.ok)
		}
		if err == nil && strings.Join(cmd.Config.Egress.PTRResolver, ",") != strings.Join(test.want, ",") {
			t.Fatalf("ptr_resolver %s = %q, want %q", test.json, cmd.Config.Egress.PTRResolver, test.want)
		}
	}
}

func TestEgressResolverInterfaces(t *testing.T) {
	base := config{Egress: &egressConfig{Ranges: []string{"10.254.0.0/18"}}}
	if got, err := egressUpstreamResolverInterface(base); err != nil || got != "auto" {
		t.Fatalf("default interface = %q, %v", got, err)
	}
	for _, value := range []string{"host", "tailnet"} {
		base.UpstreamResolverInterface = value
		if got, err := egressUpstreamResolverInterface(base); err != nil || got != value {
			t.Fatalf("interface %q = %q, %v", value, got, err)
		}
	}
	base.Egress.PTRResolverInterface = "tailnet"
	if got, err := egressPTRResolverInterface(base); err != nil || got != "tailnet" {
		t.Fatalf("PTR interface = %q, %v", got, err)
	}
	base.UpstreamResolverInterface = "invalid"
	if _, err := egressUpstreamResolverInterface(base); err == nil {
		t.Fatal("accepted invalid interface")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"egress":{"ranges":["10.254.0.0/18"],"ptr_resolver_interface":"invalid"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil {
		t.Fatal("parsed invalid interface")
	}
}

func TestEgressBackendResolverPrecedence(t *testing.T) {
	c := config{UpstreamResolver: "192.0.2.10:53"}
	resolver, system, err := egressBackendResolver(c, domain.NodeConfig{})
	if err != nil || system || resolver != "192.0.2.10:53" {
		t.Fatalf("local fallback = %q, system=%v, err=%v", resolver, system, err)
	}
	resolver, system, err = egressBackendResolver(c, domain.NodeConfig{UpstreamDNS: "192.0.2.11:53", HasUpstreamDNS: true})
	if err != nil || system || resolver != "192.0.2.11:53" {
		t.Fatalf("gateway NodeAttr = %q, system=%v, err=%v", resolver, system, err)
	}
}

func TestConfiguredResolverDefaultsDNSPort(t *testing.T) {
	for _, test := range []struct{ in, want string }{
		{"resolver.example.test", "resolver.example.test:53"},
		{"192.0.2.53", "192.0.2.53:53"},
		{"192.0.2.53:5353", "192.0.2.53:5353"},
	} {
		if got, err := configuredResolver(test.in); err != nil || got != test.want {
			t.Fatalf("configuredResolver(%q) = %q, %v; want %q", test.in, got, err, test.want)
		}
	}
}

func TestPTRLookupUsesSelectedDialer(t *testing.T) {
	var addresses []string
	_, _ = lookupPTR(context.Background(), netip.MustParseAddr("10.254.0.1"), []string{"100.72.95.65:53"}, func(_ context.Context, _ string, address string) (net.Conn, error) {
		addresses = append(addresses, address)
		return nil, errors.New("dial stopped")
	})
	if len(addresses) == 0 || addresses[0] != "100.72.95.65:53" {
		t.Fatalf("PTR lookup dialed %v, want the Tailnet DNS authority", addresses)
	}
}

func TestParseCommandAcceptsHuJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.hujson")
	data := []byte(`{
		// A human-maintained configuration may use comments and trailing commas.
		"tsnet": {"dir": "from-file",},
	}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd, err := parseCommand([]string{"dns", "-config", path})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Config.TSNet.Dir != "from-file" {
		t.Fatalf("tsnet.dir = %q", cmd.Config.TSNet.Dir)
	}
}

func TestParseCommandRejectsLegacyTopLevelTSNetConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"tsnet_dir":"from-file"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", path}); err == nil || !strings.Contains(err.Error(), "no longer supported") {
		t.Fatal("legacy top-level tsnet configuration was accepted")
	}
}

func TestParseCommandRejectsLegacyRoleAndInvalidTransport(t *testing.T) {
	if _, err := parseCommand([]string{"-mode", "dns"}); err == nil {
		t.Fatal("legacy role selector was accepted")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config=" + path, "-mode", "auto"}); err == nil {
		t.Fatal("invalid transport was accepted")
	}
}

func TestParseCommandRejectsInvalidAllocationLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"allocation_lease":"zero"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", path}); err == nil {
		t.Fatal("invalid allocation lease was accepted")
	}
}

func TestParseCommandScopesEgressAssignmentToEgressRole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	data := []byte(`{"egress":{"ranges":["10.254.0.0/18"]}}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", path}); err == nil {
		t.Fatal("dns accepted an egress assignment")
	}
	cmd, err := parseCommand([]string{"egress", "-config", path})
	if err != nil {
		t.Fatal(err)
	}
	if len(cmd.Config.Egress.Ranges) != 1 {
		t.Fatalf("egress assignment = %+v", cmd.Config.Egress)
	}
	path = filepath.Join(t.TempDir(), "missing.json")
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil {
		t.Fatal("egress accepted no assignment")
	}
}

func TestParseCommandRejectsRemovedEgressTag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"egress":{"tag":"tag:gateway1","ranges":["10.254.0.0/18"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil || !strings.Contains(err.Error(), "egress.tag is no longer supported") {
		t.Fatalf("legacy egress tag error = %v", err)
	}
}

func TestDNSUpstreamPrecedence(t *testing.T) {
	nodeAttr := func(upstream string) domain.NodeConfig {
		return domain.NodeConfig{UpstreamDNS: upstream, HasUpstreamDNS: true}
	}
	missing := domain.NodeConfig{UpstreamDNS: "system"}
	for _, test := range []struct {
		name, local string
		node        domain.NodeConfig
		want        string
		proxied     bool
	}{
		{"config", "192.0.2.10", missing, "192.0.2.10:53", false},
		{"proxied config", "proxy://192.0.2.10:533", missing, "192.0.2.10:533", true},
		{"NodeAttr over config", "proxy://192.0.2.10:533", nodeAttr("192.0.2.11:53"), "192.0.2.11:53", false},
		{"proxied NodeAttr over config", "192.0.2.10", nodeAttr("proxy://192.0.2.11:533"), "192.0.2.11:533", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, proxied, err := dnsUpstream(config{UpstreamResolver: test.local}, test.node)
			if err != nil || got != test.want || proxied != test.proxied {
				t.Fatalf("upstream = %q, proxied=%v, err=%v", got, proxied, err)
			}
		})
	}
}

func TestProxyUpstreamIsDNSOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"upstream_resolver":"proxy://192.0.2.10:533"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", path}); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", path, "-upstream-resolver", "proxy://system"}); err == nil {
		t.Fatal("accepted proxy://system")
	}
	if err := os.WriteFile(path, []byte(`{"upstream_resolver":"proxy://192.0.2.10:533","egress":{"ranges":["10.254.0.0/18"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil || !strings.Contains(err.Error(), "only valid for the dns role") {
		t.Fatalf("egress config error = %v", err)
	}
	node := domain.NodeConfig{UpstreamDNS: "proxy://192.0.2.10:533", HasUpstreamDNS: true}
	if _, _, err := egressBackendResolver(config{}, node); err == nil || !strings.Contains(err.Error(), "only valid for the dns role") {
		t.Fatalf("egress NodeAttr error = %v", err)
	}
}

func TestParseCommandValidatesSlice(t *testing.T) {
	for _, test := range []struct {
		role, config string
		ok           bool
	}{
		{"dns", `{"dns":{"slice":{"index":1,"count":4},"database":"sqlite://./dns.db"}}`, true},
		{"dns", `{"dns":{"slice":{"index":0,"count":1},"database":"postgres://db/dgw"}}`, true},
		{"dns", `{"dns":{"slice":{"index":1,"count":4},"database":"postgres://db/dgw"}}`, false},
		{"dns", `{"dns":{"slice":{"index":1,"count":4}},"database":"postgres://db/dgw"}`, false},
		{"dns", `{"dns":{"slice":{"index":4,"count":4}}}`, false},
		{"dns", `{"dns":{"slice":{"index":0,"count":3}}}`, false},
		{"dns", `{"slice":{"index":1,"count":4}}`, false},
		{"egress", `{"dns":{"slice":{"index":0,"count":4}},"egress":{"ranges":["198.18.0.0/17"]}}`, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(test.config), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := parseCommand([]string{test.role, "-config", path})
		if (err == nil) != test.ok {
			t.Fatalf("%s %s: err = %v, want ok = %v", test.role, test.config, err, test.ok)
		}
	}
}

func TestAllocationStoreUsesSlicesForSQLiteAndMemory(t *testing.T) {
	for _, database := range []string{"", "sqlite://" + filepath.Join(t.TempDir(), "dns.db")} {
		store, closeStore, err := allocationStore(context.Background(), config{Database: database, Slice: &domain.Slice{Index: 1, Count: 4}}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		prefix := netip.MustParsePrefix("198.18.0.0/17")
		ip, err := store.Allocate(context.Background(), nil, prefix.String(), []netip.Prefix{prefix}, "app.example.com", time.Now(), time.Hour)
		closeStore()
		if err != nil || !netip.MustParsePrefix("198.18.32.0/19").Contains(ip) {
			t.Fatalf("database %q allocated %s, %v; want slice 1", database, ip, err)
		}
	}
}

func TestParseCommandValidatesSync(t *testing.T) {
	slice := `"slice":{"index":1,"count":4}`
	dns := func(inner string) string { return `{"dns":{` + inner + `}}` }
	for _, test := range []struct {
		role, config string
		args         []string
		ok           bool
	}{
		{"dns", dns(slice + `,"sync":{"peer_tag":"tag:dgw-dns"}`), nil, true},
		{"dns", dns(slice + `,"sync":{"peer_tag":"tag:dgw-dns","port":9053,"pull_interval":"30s"}`), []string{"-bootstrap"}, true},
		{"dns", dns(`"sync":{"peer_tag":"tag:dgw-dns"}`), nil, false},
		{"dns", dns(slice + `,"sync":{"peer_tag":"dgw-dns"}`), nil, false},
		{"dns", dns(slice + `,"sync":{"peer_tag":"tag:dgw-dns","pull_interval":"soon"}`), nil, false},
		{"dns", dns(slice + `,"sync":{"peer_tag":"tag:dgw-dns"},"database":"postgres://db/dgw"`), nil, false},
		{"dns", dns(slice), []string{"-bootstrap"}, false},
		{"dns", `{` + slice + `,"sync":{"peer_tag":"tag:dgw-dns"}}`, nil, false},
		{"egress", `{"dns":{"sync":{"peer_tag":"tag:dgw-dns"}},"egress":{"ranges":["198.18.0.0/17"]}}`, nil, false},
	} {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(test.config), 0600); err != nil {
			t.Fatal(err)
		}
		cmd, err := parseCommand(append([]string{test.role, "-config", path}, test.args...))
		if (err == nil) != test.ok {
			t.Fatalf("%s %s %v: err = %v, want ok = %v", test.role, test.config, test.args, err, test.ok)
		}
		if err == nil && cmd.Bootstrap != (len(test.args) != 0) {
			t.Fatalf("bootstrap = %v", cmd.Bootstrap)
		}
	}
}

func TestSyncPullIntervalDefaultsTo15Minutes(t *testing.T) {
	if got := (syncConfig{}).interval(); got != 15*time.Minute {
		t.Fatalf("default pull interval = %s", got)
	}
	if got := (syncConfig{PullInterval: "5m"}).interval(); got != 5*time.Minute {
		t.Fatalf("configured pull interval = %s", got)
	}
}

func TestSelfCheckConfig(t *testing.T) {
	var unset *selfCheckConfig
	off := false
	if !unset.enabled() || (&selfCheckConfig{Enabled: &off}).enabled() {
		t.Fatal("self-check should be on unless disabled")
	}
	if unset.interval() != 10*time.Second || (&selfCheckConfig{Interval: "30s"}).interval() != 30*time.Second {
		t.Fatal("self-check interval")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"egress":{"ranges":["198.18.0.0/17"],"self_check":{"interval":"never"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil {
		t.Fatal("accepted an invalid self_check.interval")
	}
}

func TestDNSSectionAndLegacyKeys(t *testing.T) {
	write := func(config string) string {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cmd, err := parseCommand([]string{"dns", "-config", write(`{"dns":{"listen":"127.0.0.1:5353","database":"sqlite://./a.db","allocation_lease":"1h"}}`)})
	if err != nil || cmd.Config.Listen != "127.0.0.1:5353" || cmd.Config.Database != "sqlite://./a.db" || cmd.Config.AllocationLease != "1h" {
		t.Fatalf("dns section: %+v, %v", cmd.Config, err)
	}
	cmd, err = parseCommand([]string{"dns", "-config", write(`{"dns_listen":"127.0.0.1:5353","database":"sqlite://./a.db","allocation_lease":"1h"}`)})
	if err != nil || cmd.Config.Listen != "127.0.0.1:5353" || cmd.Config.Database != "sqlite://./a.db" || cmd.Config.AllocationLease != "1h" {
		t.Fatalf("legacy keys: %+v, %v", cmd.Config, err)
	}
	if _, err := parseCommand([]string{"dns", "-config", write(`{"database":"sqlite://./a.db","dns":{"database":"sqlite://./b.db"}}`)}); err == nil {
		t.Fatal("a key set in both places was accepted")
	}
	cmd, err = parseCommand([]string{"dns", "-config", write(`{"dns":{"database":"sqlite://./a.db"}}`), "-database", "sqlite://./flag.db"})
	if err != nil || cmd.Config.Database != "sqlite://./flag.db" {
		t.Fatalf("flag override: %q, %v", cmd.Config.Database, err)
	}
}

func TestSliceIndexFlagShareOneConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"dns":{"slice":{"count":4},"sync":{"peer_tag":"tag:dgw-dns"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 4; index++ {
		cmd, err := parseCommand([]string{"dns", "-config", path, "-slice-index", strconv.Itoa(index)})
		if err != nil || cmd.Config.Slice.Index != index || cmd.Config.Slice.Count != 4 {
			t.Fatalf("-slice-index %d: %+v, %v", index, cmd.Config.Slice, err)
		}
	}
	if _, err := parseCommand([]string{"dns", "-config", path, "-slice-index", "4"}); err == nil {
		t.Fatal("-slice-index past count was accepted")
	}
	bare := filepath.Join(t.TempDir(), "bare.json")
	if err := os.WriteFile(bare, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"dns", "-config", bare, "-slice-index", "1"}); err == nil {
		t.Fatal("-slice-index without dns.slice.count was accepted")
	}
}

func TestMaxNamesPerClientLivesInDNS(t *testing.T) {
	write := func(config string) string {
		path := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(path, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cmd, err := parseCommand([]string{"dns", "-config", write(`{"dns":{"max_names_per_client":10}}`)})
	if err != nil || nameLimit(cmd.Config).Max != 10 {
		t.Fatalf("dns.max_names_per_client: %+v, %v", cmd.Config, err)
	}
	if _, err := parseCommand([]string{"dns", "-config", write(`{"max_names_per_client":10}`)}); err == nil {
		t.Fatal("top-level max_names_per_client was accepted")
	}
}

func TestEgressRangesPreferTheGatewaysMap(t *testing.T) {
	policy := domain.GatewayRanges{"tag:dgw-egress-1": {netip.MustParsePrefix("198.18.0.0/17")}}
	pinned := []netip.Prefix{netip.MustParsePrefix("10.254.0.0/18")}
	tags := []string{"tag:dgw-egress-1"}
	if ranges, _, err := egressRanges(policy, tags, nil); err != nil || len(ranges) != 1 || ranges[0] != policy["tag:dgw-egress-1"][0] {
		t.Fatalf("policy only: %v, %v", ranges, err)
	}
	if ranges, source, err := egressRanges(policy, tags, pinned); err != nil || ranges[0] != policy["tag:dgw-egress-1"][0] || !strings.Contains(source, "ignored") {
		t.Fatalf("policy wins over pinned: %v %q %v", ranges, source, err)
	}
	if ranges, _, err := egressRanges(nil, tags, pinned); err != nil || ranges[0] != pinned[0] {
		t.Fatalf("pinned fallback: %v, %v", ranges, err)
	}
	if ranges, _, err := egressRanges(policy, []string{"tag:other"}, pinned); err != nil || ranges[0] != pinned[0] {
		t.Fatalf("other tag falls back to pinned: %v, %v", ranges, err)
	}
	if _, _, err := egressRanges(nil, tags, nil); err == nil {
		t.Fatal("no ranges at all was accepted")
	}
}

func TestEgressConfigNoLongerNeedsRanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"egress":{"ptr_resolver":"tag:dgw-dns"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err != nil {
		t.Fatalf("egress without ranges: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"egress":{"ranges":["198.18.0.1/17"]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCommand([]string{"egress", "-config", path}); err == nil {
		t.Fatal("an invalid pinned range was accepted")
	}
}
