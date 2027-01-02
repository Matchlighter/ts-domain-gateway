package tailscale

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"time"

	"github.com/matchlighter/headscale-domain-proxies/internal/domain"
	"tailscale.com/tailcfg"
)

// LocalAPI adapts a host tailscaled daemon, reached over its LocalAPI socket,
// to dgw's platform interfaces.
type LocalAPI struct{ client *http.Client }

func NewLocalAPI(socket string) *LocalAPI {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	return &LocalAPI{&http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}}}}
}

type localWhoIs struct {
	CapMap map[string]json.RawMessage
	Node   struct {
		Tags          []string
		PrimaryRoutes []netip.Prefix
	}
}

func (l *LocalAPI) whoIs(ctx context.Context, source, destination netip.Addr) (localWhoIs, error) {
	v := url.Values{"addr": {source.String()}}
	if destination.IsValid() {
		v.Set("dst_ip", destination.String())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled/localapi/v0/whois?"+v.Encode(), nil)
	if err != nil {
		return localWhoIs{}, err
	}
	res, err := l.client.Do(req)
	if err != nil {
		return localWhoIs{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return localWhoIs{}, &url.Error{Op: "whois", URL: req.URL.String(), Err: context.DeadlineExceeded}
	}
	var response localWhoIs
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		return localWhoIs{}, context.DeadlineExceeded
	}
	return response, nil
}

func (l *LocalAPI) Capabilities(ctx context.Context, source, destination netip.Addr) (map[string]json.RawMessage, error) {
	response, err := l.whoIs(ctx, source, destination)
	if err != nil {
		return nil, err
	}
	if response.CapMap == nil {
		return nil, context.DeadlineExceeded
	}
	return response.CapMap, nil
}

func (l *LocalAPI) IsGateway(ctx context.Context, source netip.Addr, gateways map[string]domain.Gateway) (bool, error) {
	response, err := l.whoIs(ctx, source, netip.Addr{})
	if err != nil {
		return false, err
	}
	for _, tag := range response.Node.Tags {
		if _, ok := gateways[tag]; ok {
			return true, nil
		}
	}
	return false, nil
}

type localStatus struct {
	Self         statusNode             `json:"Self"`
	Peer         map[string]*statusNode `json:"Peer"`
	TailscaleIPs []netip.Addr           `json:"TailscaleIPs"`
}

func (l *LocalAPI) status(ctx context.Context) (localStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled/localapi/v0/status", nil)
	if err != nil {
		return localStatus{}, err
	}
	res, err := l.client.Do(req)
	if err != nil {
		return localStatus{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return localStatus{}, context.DeadlineExceeded
	}
	var status localStatus
	if err := json.NewDecoder(res.Body).Decode(&status); err != nil {
		return localStatus{}, context.DeadlineExceeded
	}
	return status, nil
}

// NodeConfig reads this process's typed NodeAttrs from local tailscaled.
func (l *LocalAPI) NodeConfig(ctx context.Context) (domain.NodeConfig, error) {
	status, err := l.status(ctx)
	if err != nil {
		return domain.NodeConfig{}, err
	}
	if config, ok := domain.ConfigFromNodeAttrs(status.Self.CapMap); ok {
		return config, nil
	}
	return domain.NodeConfig{}, context.DeadlineExceeded
}

// TailscaleIP returns the first IPv4 address assigned to the host daemon.
// DNS binds this address so it is reachable only through the selected
// tailscaled transport rather than an arbitrary host interface.
func (l *LocalAPI) TailscaleIP(ctx context.Context) (netip.Addr, error) {
	status, err := l.status(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range status.TailscaleIPs {
		if ip.Is4() {
			return ip, nil
		}
	}
	return netip.Addr{}, context.DeadlineExceeded
}

// TaggedNodes reads the local daemon's current, control-plane-authoritative
// tailnet status. Tag DNS deliberately does not participate in authorization.
func (l *LocalAPI) TaggedNodes(ctx context.Context) ([]domain.TaggedNode, error) {
	status, err := l.status(ctx)
	if err != nil {
		return nil, err
	}
	nodes := make([]statusNode, 0, len(status.Peer)+1)
	self := status.Self
	self.Online = true
	nodes = append(nodes, self)
	for _, node := range status.Peer {
		if node != nil {
			nodes = append(nodes, *node)
		}
	}
	return taggedNodes(nodes), nil
}

// NodeTags returns the tags of the tailnet node using source.
func (l *LocalAPI) NodeTags(ctx context.Context, source netip.Addr) ([]string, error) {
	response, err := l.whoIs(ctx, source, netip.Addr{})
	if err != nil {
		return nil, err
	}
	return response.Node.Tags, nil
}

// NodeRoutes returns the subnet routes the node using source is primary for.
func (l *LocalAPI) NodeRoutes(ctx context.Context, source netip.Addr) ([]netip.Prefix, error) {
	response, err := l.whoIs(ctx, source, netip.Addr{})
	if err != nil {
		return nil, err
	}
	return response.Node.PrimaryRoutes, nil
}

// DNSConfig reads the DNS settings the control plane pushed to tailscaled.
func (l *LocalAPI) DNSConfig(ctx context.Context) (*domain.TailnetDNS, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled/localapi/v0/dns-config", nil)
	if err != nil {
		return nil, err
	}
	res, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tailscaled dns-config: %s", res.Status)
	}
	var config tailcfg.DNSConfig
	if err := json.NewDecoder(res.Body).Decode(&config); err != nil {
		return nil, fmt.Errorf("tailscaled dns-config: %w", err)
	}
	return convertDNS(&config), nil
}

type statusNode struct {
	TailscaleIPs  []netip.Addr   `json:"TailscaleIPs"`
	Tags          []string       `json:"Tags"`
	Online        bool           `json:"Online"`
	PrimaryRoutes []netip.Prefix `json:"PrimaryRoutes"`
	CapMap        map[string]json.RawMessage
}

func taggedNodes(nodes []statusNode) []domain.TaggedNode {
	result := make([]domain.TaggedNode, 0, len(nodes))
	for _, node := range nodes {
		if len(node.Tags) == 0 {
			continue
		}
		tags := make(map[string]struct{}, len(node.Tags))
		for _, tag := range node.Tags {
			tags[tag] = struct{}{}
		}
		for _, address := range node.TailscaleIPs {
			if address.Is4() {
				result = append(result, domain.TaggedNode{Address: address.String(), Tags: tags, Online: node.Online, PrimaryRoutes: node.PrimaryRoutes})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Address < result[j].Address })
	return result
}
