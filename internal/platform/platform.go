// Package platform is the boundary between dgw's core and the overlay network
// it runs on. The core (internal/domain, internal/dnsudp) sees the overlay
// only through these interfaces; internal/tailscale provides them for
// Tailscale and Headscale, over tsnet or a host tailscaled.
package platform

import (
	"context"
	"net"
	"net/netip"

	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
)

// Platform is everything dgw needs from the overlay.
type Platform struct {
	// Identity turns a source address into the grants it carries.
	Identity domain.Identity
	// Inventory lists overlay nodes with their tags and online state.
	Inventory domain.TaggedNodeSource
	// DNS reads the DNS settings the control plane pushes to this node.
	DNS domain.DNSConfigSource
	// Tags names the tags of the node using an address (peer sync auth).
	Tags domain.NodeTagSource
	// Routes names the subnet routes the node using an address is primary
	// for (per-identity PTR trust).
	Routes domain.NodeRouteSource
	// NodeConfig is this node's own settings from the control plane, or
	// NodeConfigErr when they could not be read.
	NodeConfig    domain.NodeConfig
	NodeConfigErr error
	// Net carries DNS, peer and egress traffic.
	Net Dataplane
}

// FlowHandler serves one TCP flow to a synthetic destination. dst is the
// address the client dialed.
type FlowHandler func(conn net.Conn, src, dst netip.AddrPort)

// Dataplane is how dgw sends and receives traffic on the overlay.
type Dataplane interface {
	// ListenPacket and Listen accept traffic from overlay peers: DNS on
	// UDP, and peer sync on TCP.
	ListenPacket(network, address string) (net.PacketConn, error)
	Listen(network, address string) (net.Listener, error)
	// Dial reaches another overlay node, such as a DNS peer or a tagged PTR
	// resolver.
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	// ResolverDial returns how to reach a resolver for an interface choice:
	// "auto", "tailnet" (the overlay) or "host". A dataplane on the host
	// network may ignore the choice.
	ResolverDial(choice string) domain.ResolverDial
	// SelfAddr is this node's overlay address; invalid if unknown.
	SelfAddr() netip.Addr
	// Userspace reports whether the dataplane runs its own network stack
	// (tsnet) rather than using the host's.
	Userspace() bool
	// ServeSynthetic receives TCP flows to the synthetic prefixes and hands
	// each to handle, until ctx ends. A userspace dataplane also advertises
	// the prefixes, and withdraws them while check, if given, is failing.
	ServeSynthetic(ctx context.Context, prefixes []netip.Prefix, handle FlowHandler, check *domain.SelfCheck) error
}
