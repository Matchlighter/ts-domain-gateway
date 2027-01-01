package tailscale

import (
	"net/netip"
	"testing"

	"tailscale.com/ipn/ipnstate"
)

func TestAutoUsesTailnetForControlPlaneAddresses(t *testing.T) {
	status := &ipnstate.Status{TailscaleIPs: []netip.Addr{netip.MustParseAddr("10.77.0.2")}, Self: &ipnstate.PeerStatus{TailscaleIPs: []netip.Addr{netip.MustParseAddr("fd00:1234::2")}}}
	for _, resolver := range []string{"10.77.0.2:53", "[fd00:1234::2]:53"} {
		if !autoUsesTailnet(status, resolver) {
			t.Fatalf("auto did not select tailnet for control-plane address %q", resolver)
		}
	}
	if autoUsesTailnet(status, "100.72.95.65:53") {
		t.Fatal("auto selected tailnet for an address absent from the current Tailnet")
	}
}

func TestPrefixesContainResolver(t *testing.T) {
	routes := []netip.Prefix{netip.MustParsePrefix("10.1.2.0/24")}
	if !prefixesContainResolver(routes, "10.1.2.8:53") {
		t.Fatal("resolver inside route was not detected")
	}
	if prefixesContainResolver(routes, "10.1.3.8:53") {
		t.Fatal("resolver outside route was detected")
	}
	if prefixesContainResolver(routes, "resolver.example:53") {
		t.Fatal("hostname resolver was detected as a routed IP")
	}
}
