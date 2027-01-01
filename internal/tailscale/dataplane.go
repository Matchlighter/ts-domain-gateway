package tailscale

import (
	"context"
	"net"
	"net/netip"

	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"github.com/matchlighter/headscale-domain-proxies/internal/platform"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

var (
	_ platform.Dataplane = (*tsnetDataplane)(nil)
	_ platform.Dataplane = (*hostDataplane)(nil)
)

// tsnetDataplane runs on an embedded tsnet node's userspace network stack.
type tsnetDataplane struct {
	server *tsnet.Server
	client *local.Client
	self   netip.Addr
	host   net.Dialer
}

func (d *tsnetDataplane) ListenPacket(network, address string) (net.PacketConn, error) {
	return d.server.ListenPacket(network, address)
}

func (d *tsnetDataplane) Listen(network, address string) (net.Listener, error) {
	return d.server.Listen(network, address)
}

func (d *tsnetDataplane) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return d.server.Dial(ctx, network, address)
}

func (d *tsnetDataplane) SelfAddr() netip.Addr { return d.self }
func (d *tsnetDataplane) Userspace() bool      { return true }

// ResolverDial: "tailnet" and "host" force a path; "auto" uses the tailnet
// when the address is a tailnet node or inside an active peer subnet route.
func (d *tsnetDataplane) ResolverDial(choice string) domain.ResolverDial {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		switch choice {
		case "tailnet":
			return d.server.Dial(ctx, network, address)
		case "host":
			return d.host.DialContext(ctx, network, address)
		}
		status, err := d.client.Status(ctx)
		if err == nil && autoUsesTailnet(status, address) {
			return d.server.Dial(ctx, network, address)
		}
		return d.host.DialContext(ctx, network, address)
	}
}

// ServeSynthetic advertises prefixes and receives their TCP flows in the
// tsnet userspace netstack. No host route, NAT, or SO_ORIGINAL_DST is
// involved.
func (d *tsnetDataplane) ServeSynthetic(ctx context.Context, prefixes []netip.Prefix, handle platform.FlowHandler, check *domain.SelfCheck) error {
	if err := d.server.Start(); err != nil {
		return err
	}
	d.server.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		for _, prefix := range prefixes {
			if prefix.Contains(dst.Addr()) {
				return func(conn net.Conn) { defer conn.Close(); handle(conn, src, dst) }, true
			}
		}
		return nil, false
	})
	advertise := func(ctx context.Context, routes []netip.Prefix) error {
		_, err := d.client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: routes}, AdvertiseRoutesSet: true})
		return err
	}
	// Install the receiver before publishing the routes. Otherwise the control
	// plane can send a newly-routed SYN during startup while no fallback owns it.
	if err := advertise(ctx, prefixes); err != nil {
		return err
	}
	if check != nil {
		running := *check
		running.Withdraw = func(ctx context.Context) error { return advertise(ctx, []netip.Prefix{}) }
		running.Restore = func(ctx context.Context) error { return advertise(ctx, prefixes) }
		go running.Run(ctx)
	}
	<-ctx.Done()
	return ctx.Err()
}

// hostDataplane uses the host network, where a tailscaled daemon routes the
// tailnet. Synthetic flows arrive through an iptables REDIRECT to Listen.
type hostDataplane struct {
	self          netip.Addr
	gatewayListen string
	dialer        net.Dialer
}

func (d *hostDataplane) ListenPacket(network, address string) (net.PacketConn, error) {
	return net.ListenPacket(network, address)
}

func (d *hostDataplane) Listen(network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}

func (d *hostDataplane) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, network, address)
}

func (d *hostDataplane) SelfAddr() netip.Addr { return d.self }
func (d *hostDataplane) Userspace() bool      { return false }

// ResolverDial ignores the choice: the host routes tailnet addresses itself.
func (d *hostDataplane) ResolverDial(string) domain.ResolverDial { return d.dialer.DialContext }

// ServeSynthetic accepts REDIRECTed connections on the gateway listener and
// recovers each client's destination with SO_ORIGINAL_DST. tailscaled
// advertises the routes itself, so a self-check cannot withdraw them here.
func (d *hostDataplane) ServeSynthetic(ctx context.Context, prefixes []netip.Prefix, handle platform.FlowHandler, _ *domain.SelfCheck) error {
	listener, err := net.Listen("tcp", d.gatewayListen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); listener.Close() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go func(conn net.Conn) {
			defer conn.Close()
			tcp, ok := conn.(*net.TCPConn)
			if !ok {
				return
			}
			src, err := netip.ParseAddrPort(conn.RemoteAddr().String())
			if err != nil {
				return
			}
			dst, port, ok := domain.OriginalDestination(tcp)
			if !ok {
				return
			}
			handle(conn, src, netip.AddrPortFrom(dst, port))
		}(conn)
	}
}
