package domain

import (
	"context"
	"net"
	"net/netip"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

// ServeTSNetGateway advertises prefixes and receives their TCP flows in the
// tsnet userspace netstack. No host route, NAT, or SO_ORIGINAL_DST is involved.
func (s *Service) ServeTSNetGateway(ctx context.Context, server *tsnet.Server) error {
	if err := server.Start(); err != nil {
		return err
	}
	client, err := server.LocalClient()
	if err != nil {
		return err
	}
	routes := make([]netip.Prefix, 0)
	for _, gateway := range s.Gateways {
		routes = append(routes, gateway.Prefixes...)
	}
	server.RegisterFallbackTCPHandler(func(src, dst netip.AddrPort) (func(net.Conn), bool) {
		known := false
		for _, gateway := range s.Gateways {
			if containsPrefix(gateway.Prefixes, dst.Addr()) {
				known = true
				break
			}
		}
		if !known {
			return nil, false
		}
		return func(conn net.Conn) { defer conn.Close(); s.ProxyTCP(ctx, conn, src, dst) }, true
	})
	// Install the receiver before publishing the routes. Otherwise the control
	// plane can send a newly-routed SYN during startup while no fallback owns it.
	advertise := func(ctx context.Context, routes []netip.Prefix) error {
		_, err := client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{AdvertiseRoutes: routes}, AdvertiseRoutesSet: true})
		return err
	}
	if err := advertise(ctx, routes); err != nil {
		return err
	}
	if s.SelfCheck != nil {
		check := *s.SelfCheck
		check.Withdraw = func(ctx context.Context) error { return advertise(ctx, []netip.Prefix{}) }
		check.Restore = func(ctx context.Context) error { return advertise(ctx, routes) }
		go check.Run(ctx)
	}
	<-ctx.Done()
	return ctx.Err()
}
