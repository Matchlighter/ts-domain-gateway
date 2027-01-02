package domain

import (
	"context"
	"net/netip"
	"testing"
)

type fakeRoutes map[netip.Addr][]netip.Prefix

func (f fakeRoutes) NodeRoutes(_ context.Context, a netip.Addr) ([]netip.Prefix, error) {
	return f[a], nil
}

type fakeNodeTags map[netip.Addr][]string

func (f fakeNodeTags) NodeTags(_ context.Context, a netip.Addr) ([]string, error) { return f[a], nil }

func TestClientSubnetTrustFollowsRoutes(t *testing.T) {
	egress := netip.MustParseAddr("100.64.0.9")
	exit := netip.MustParseAddr("100.64.0.8")
	client := netip.MustParseAddr("100.64.0.2")
	other := netip.MustParseAddr("100.64.0.3")
	inRange := netip.MustParseAddr("198.18.0.5")
	outOfRange := netip.MustParseAddr("198.19.0.5")
	trust := ClientSubnetTrust{Routes: fakeRoutes{
		egress: {netip.MustParsePrefix("198.18.0.0/17")},
		exit:   {netip.MustParsePrefix("0.0.0.0/0")},
	}}
	named := netip.PrefixFrom(other, 32)
	for _, test := range []struct {
		why             string
		source, queried netip.Addr
		subnet          netip.Prefix
		want            netip.Addr
	}{
		{"egress names a client for its own range", egress, inRange, named, other},
		{"egress outside its range names no one", egress, outOfRange, named, netip.Addr{}},
		{"an exit node is not an egress", exit, inRange, named, netip.Addr{}},
		{"a client cannot name another client", client, inRange, named, netip.Addr{}},
		{"a client reads its own mappings", client, inRange, netip.Prefix{}, client},
		{"only a single address names a client", egress, inRange, netip.PrefixFrom(other, 24).Masked(), netip.Addr{}},
	} {
		if got := trust.PTRClient(context.Background(), test.source, test.queried, test.subnet); got != test.want {
			t.Errorf("%s: got %s, want %s", test.why, got, test.want)
		}
	}
}

func TestClientSubnetTrustTagOverride(t *testing.T) {
	egress := netip.MustParseAddr("100.64.0.9")
	router := netip.MustParseAddr("100.64.0.7")
	other := netip.MustParseAddr("100.64.0.3")
	queried := netip.MustParseAddr("198.18.0.5")
	trust := ClientSubnetTrust{
		Routes:     fakeRoutes{router: {netip.MustParsePrefix("198.18.0.0/17")}},
		Tags:       fakeNodeTags{egress: {"tag:dgw-egress-2"}},
		EgressTags: []string{"tag:dgw-egress-1", "tag:dgw-egress-2"},
	}
	named := netip.PrefixFrom(other, 32)
	if got := trust.PTRClient(context.Background(), egress, queried, named); got != other {
		t.Fatalf("tagged egress: got %s", got)
	}
	// The override replaces the route check.
	if got := trust.PTRClient(context.Background(), router, queried, named); got.IsValid() {
		t.Fatalf("router without the tag: got %s", got)
	}
}
