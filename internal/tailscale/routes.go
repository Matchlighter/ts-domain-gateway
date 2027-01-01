package tailscale

import (
	"net"
	"net/netip"

	"tailscale.com/ipn/ipnstate"
)

func prefixesContainResolver(prefixes []netip.Prefix, resolver string) bool {
	host, _, err := net.SplitHostPort(resolver)
	if err != nil {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func peerRoutesContainResolver(status *ipnstate.Status, resolver string) bool {
	if status == nil {
		return false
	}
	for _, peer := range status.Peer {
		if peer != nil && peer.PrimaryRoutes != nil && prefixesContainResolver(peer.PrimaryRoutes.AsSlice(), resolver) {
			return true
		}
	}
	return false
}

// tailnetResolver identifies a resolver from the control-plane's current
// Tailnet membership instead of assuming Tailscale's default address ranges.
// This supports Headscale deployments with custom IP prefixes.
func tailnetResolver(status *ipnstate.Status, resolver string) bool {
	if status == nil {
		return false
	}
	host, _, err := net.SplitHostPort(resolver)
	if err != nil {
		return false
	}
	address, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if status.Self != nil {
		for _, candidate := range status.Self.TailscaleIPs {
			if candidate == address {
				return true
			}
		}
	}
	for _, candidate := range status.TailscaleIPs {
		if candidate == address {
			return true
		}
	}
	for _, peer := range status.Peer {
		if peer == nil {
			continue
		}
		for _, candidate := range peer.TailscaleIPs {
			if candidate == address {
				return true
			}
		}
	}
	return false
}

// autoUsesTailnet recognizes control-plane Tailnet node addresses and
// peer-advertised subnets. Other resolvers deliberately remain host-routable.
func autoUsesTailnet(status *ipnstate.Status, resolver string) bool {
	return tailnetResolver(status, resolver) || peerRoutesContainResolver(status, resolver)
}
