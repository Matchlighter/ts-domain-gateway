# Headscale Domain Proxies

`domain-gateway` (`dgw`) provides identity-aware DNS and TCP egress for domain
resources authorized by Headscale/Tailscale application capabilities.

It's is conceptually similar to Tailscale's "App Connectors" but operates with one major difference: App Connectors are largely IP-based - if two services share an IP, Tailscale can't distinguish them. `dgw` defers the IP-resolution so that aliased domains (eg served by your reverse proxy) can be treated and routed differently. `dgw` also lets you enforce policy on the domain - not just the IP.

## Configuration
They guys at Tailscale are _smart_ - they made a policy engine that is extensible, fairly easy to use, and (importantly) fast to query. They made this level of simple/direct integration straightforward.

### Policy
```jsonc
{
    "grants": [
        {
            // Sources/Users permitted to request the protected domains
            "src": [
                "group:whatever"
            ],
            // Both DNS and egress need to see/receive the application grant
            "dst": [
                "tag:dgw-egress-1",
                "tag:dgw-dns"
            ],
            "app": {
                "matchlighter.net/domain-gateway": [
                    {
                        // Specify a range of Synthetic-IPs to which lookups should be mapped.
                        // Must exactly match the subnet advertised by the egress instance's `egress.ranges`.
                        "range": ["10.254.0.0/18"],

                        // Optional resolver for every resource in this grant. It must be
                        // a concrete host[:port] endpoint (port defaults to 53), or "system".
                        "upstreamDNS": "9.9.9.9:53",

                        // Any and all requests to matched _domains_ (regardless of port) will be mapped to a Synthetic-IP in `range`.
                        // Think of it a equivalent to { src: ["group:whatever"], dst: [lookup(<domain>)], ip: [...] }
                        "resources": [
                            "example.net:443,80", // Shorthand
                            {
                                // Exact FQDN (a one-label wildcard such as *.example.com, or a multi-level wildcard like **.example.com).
                                "domain": "example.com",
                            },
                            {
                                "domain": "example.org",
                                // A resource resolver wins over the grant resolver above.
                                "upstreamDNS": "192.0.2.54:53",
                                // Omit ip for all ports; otherwise use tcp:N - UDP is not yet supported
                                "ip": [
                                    "tcp:443",
                                ]
                            }
                        ]
                    }
                ]
            }
        },
        {
            // Make sure your users (and the Egress) can perform DNS queries against
            // the DNS nodes. Egress needs this for PTR lookups, so use the tag your
            // egress nodes actually carry (the same one as in `via` below).
            "src": [
                "group:whatever",
                "tag:dgw-egress-1"
            ],
            "dst": [ "tag:dgw-dns" ],
            "ip": [ "udp:53" ]
        },
        {
            // DNS nodes pull each other's mappings (only with "sync" configured)
            "src": [ "tag:dgw-dns" ],
            "dst": [ "tag:dgw-dns" ],
            "ip": [ "tcp:8053" ]
        },
        {
            // Make sure your users can communicate with the configured Synthetic IPs
            "src": [
                "group:whatever"
            ],
            "dst": [ "10.254.0.0/18" ],
            // You can do a granular policy here as well, but the Egress will also enforce based on the domain-gateway policies
            "ip": [ "*" ],
            "via": "tag:dgw-egress-1"
        }
    ],
    // Not required - everything herein can be set elsewhere too.
    "nodeAttrs": [{
            "target": [
                "tag:dgw-dns",
                "tag:dgw-egress-1",
            ],
            "app": {
                "matchlighter.net/domain-gateway": [{
                    // Set the default/fallback upsteam DNS server
                    // "system" (the default) chooses a non-Tailscale /etc/resolv.conf resolver.
                    // You _can_ change the `target` above to selectively apply this setting
                    "upstreamDNS": "system",
                }]
            }
        },
    ]
}

```

### Daemon

```jsonc
{
  // Optional explicit bind address for DNS. Empty binds UDP 53 on the chosen
  // Tailscale address, which is the usual and safest setting.
  // "dns_listen": "",

  // Local listener for tailscaled egress transparent interception.
  // "gateway_listen": "0.0.0.0:15001",

  // Unix LocalAPI socket used only with -mode tailscaled.
  // "tailscaled_socket": "/var/run/tailscale/tailscaled.sock",

  // DNS allocation storage, created automatically. SQLite (or no database,
  // for memory only) is this DNS node's own state; see "Slices". A
  // PostgreSQL URL is instead shared by every DNS replica.
  // "database": "postgres://domain_gateway:secret@db.example:5432/domain_gateway?sslmode=require",
  "database": "sqlite://./dgw.db",

  // DNS role only. How long a mapping lives without being queried (default
  // 720h, 30 days). A and PTR queries both count; synthetic answers use a
  // 60s TTL.
  // "allocation_lease": "720h",

  // DNS role only. Most new names one client may create that are still live
  // (default 5000; negative turns the cap off). Stops a wildcard grant from
  // creating endless names.
  // "max_names_per_client": 5000,

  // DNS role only. This node's share of every synthetic range; see "Slices".
  // Omit for a single DNS node.
  // "slice": { "index": 0, "count": 4 },

  // DNS role only. Share mappings with the other DNS nodes; see "Peer sync".
  // "sync": { "peer_tag": "tag:dgw-dns", "port": 8053, "pull_interval": "15m" },

  // Fallback resolver for both roles: host[:port] (port defaults to 53), or
  // "system" for the host's non-Tailscale resolver. Precedence is
  // Resource > Grant > NodeAttr > this value. DNS passthrough has no matching
  // resource or grant, so only the last two apply there. The DNS role also
  // accepts proxy://host[:port]; see "Client identity".
  "upstream_resolver": "system",

  // Backend resolver transport in tsnet mode: auto uses tailnet only when
  // an active peer subnet route contains the resolver IP; otherwise
  // it uses the host network. Set tailnet or host to force that path.
  "upstream_resolver_interface": "auto",

  // Required only by the egress role. This local assignment drives flow
  // enforcement and tsnet route advertisement. In tailscaled mode, advertise
  // the same ranges with tailscaled and redirect their TCP traffic above.
  // (Only include in the Egress config)
  "egress": {
    "ranges": ["10.254.0.0/18"],

    // DNS nodes that egress asks to turn a synthetic IP back into its domain
    // (PTR). A string or a list; each entry is one of:
    //   "tag:<name>"  every tailnet node with this tag, read live (recommended)
    //   "auto"        the tailnet's DNS servers, read live; use it when those
    //                 are the dgw DNS nodes, to avoid listing them twice
    //   "ip[:port]"   a fixed address; the port defaults to 53
    // All are asked at once; see "PTR lookup" below. Backend DNS follows
    // capability, NodeAttr, and upstream_resolver precedence above.
    "ptr_resolver": "tag:dgw-dns",
    // "ptr_resolver": ["192.0.2.53", "192.0.2.54:5353"],
    // "ptr_resolver": ["tag:dgw-dns", "192.0.2.53"],

    // tsnet mode: withdraw the advertised routes while backend DNS fails, so
    // clients fail over to another egress; see "Egress self-check".
    // "self_check": { "enabled": true, "name": ".", "interval": "10s" },

    // PTR transport in tsnet mode for ip and auto entries: auto uses tailnet
    // when the address is a tailnet node or inside an active peer subnet
    // route; otherwise it uses the host network. Set tailnet or host to force
    // that path. tag entries always use the tailnet.
    "ptr_resolver_interface": "auto"
  },

  "tsnet": {
    // Persistent tsnet state and identity. dir is required with -mode tsnet.
    "dir": "/var/lib/domain-gateway/tsnet",
    "hostname": "domain-dns",

    // Optional coordination server. Leave empty for Tailscale's default
    // (or TS_CONTROL_URL); set it for a Headscale deployment.
    "control_url": "https://headscale.example.com",

    // First-enrollment key. Prefer TS_AUTHKEY in the service environment
    // rather than committing a key here; it is ignored while the persisted login
    // in dir is still accepted, so a stale key here is harmless.
    "auth_key": "",

    // Tags are requested only when no auth key is supplied. A tagged auth key
    // owns tag assignment, so client-side tags are suppressed then.
    "tags": ["tag:..."]
  },
}
```

### PTR lookup
Egress is stateless: for each new connection it asks the DNS nodes which domain
a synthetic IP stands for.

- Every resolver from `ptr_resolver` is asked in parallel. An unanswered query is
  sent again after 250ms, and the lookup gives up after 1s. The first node that
  knows the name wins, so a dead DNS node adds no delay.
- If another node later answers with a different name, egress logs an error and
  drops its cached answer. That means two DNS nodes issued the same address.
- Answers are cached for 60s. Misses are never cached. While no DNS node can be
  reached at all, a cached answer is reused for up to 1h.
- `tag:` entries follow nodes being added, removed or re-addressed with no egress
  change. Offline nodes are skipped unless that leaves none. If a tag matches no
  node at startup, egress logs it and keeps running. Egress must be allowed to
  reach the tagged nodes on `udp:53` (see the policy above). `tag:` takes one
  tag, not the `.tags` expression syntax.
- `auto` is a shortcut for when the tailnet's DNS servers are the dgw DNS
  nodes, so the list is not typed twice. It re-reads the DNS settings every few
  seconds and uses the servers Tailscale itself would send the reverse query to:
  a matching split-DNS route first, then the global nameservers. Headscale with
  `override_local_dns: false` (and Tailscale without "Override local DNS")
  sends the global nameservers as fallback resolvers, so those are used when
  there are no others. DoH and other URL resolvers are skipped.
- Unset, tsnet mode uses the tailnet's advertised resolvers as read once at
  startup, and tailscaled mode uses the host's resolver. This is not recommended
  for several DNS nodes: the startup snapshot goes stale, and it may include
  servers that know nothing about synthetic IPs.

### Egress self-check
Headscale's subnet-router failover only notices an egress that stops
responding, not one whose backend DNS is broken. In tsnet mode each egress
therefore asks its backend resolver (NodeAttr or `upstream_resolver`) for the
NS records of `self_check.name` (default the root) every `interval`. After 3
failures in a row (no reply, SERVFAIL or REFUSED) it withdraws its advertised
routes, and after 6 successes in a row it advertises them again. Set
`"enabled": false` to turn it off.

The check deliberately ignores the DNS nodes and PTR: if every DNS node were
down, every egress would fail such a check and withdraw. It does not cover
resolvers named only in individual grants, and if the backend resolver fails
for every egress at once, all of them withdraw. tailscaled mode has no
self-check, since the routes are advertised by tailscaled itself.

When a name resolves to several backend addresses, egress tries each in turn
until one connects.

### Per-identity assignments (draft)
Off by default. With it on, one synthetic IP can mean a different domain for
each client node, so 198.18.0.5 can be `app.example.com` for one node and
`db.example.com` for another. Each client gets its own copy of the slice, and
the name cap and retention apply per client.

```jsonc
// DNS role
"per_identity": { "enabled": true, "egress_tag": "tag:dgw-egress-1" }
// egress role (needs ptr_resolver)
"egress": { "per_identity": true, "ptr_resolver": "tag:dgw-dns" }
```

An identity is the client node's tailnet address, not its user. Egress sends the
client address with each PTR query as EDNS Client Subnet. A DNS node honors that
address only from a node carrying `egress_tag`; from any other node it answers
for the asker's own address, so a client cannot read another client's
mappings. Peers must agree on the setting: a sync dump with a different
`per_identity` counts as a conflict. Postgres is not supported.

Open questions: identity by node or by user; ECS versus a label in the PTR
name; whether the name cap should stay per client.

## Code layout
- `internal/domain`: grants, allocation, slices, peer sync, PTR lookup and the
  egress proxy. No Tailscale imports.
- `internal/dnsudp`: DNS wire handling.
- `internal/platform`: the interfaces the core needs from the overlay
  (identity, node inventory, DNS settings, node tags, dataplane).
- `internal/tailscale`: those interfaces for Tailscale and Headscale, over an
  embedded tsnet node or a host tailscaled.

## Running

Domain-Gateway is composed of two services: DNS and Gateway/Egress.

### DNS
DNS (obviously) handles DNS queries and handles mapping of domains to "Synthetic IPs" and vice-versa. DNS is stateful: each node keeps its own SQLite file (or memory), or replicas share a Postgres DB.

```shell
domain-gateway dns -config ./dns.json
```

#### Slices
Each DNS node issues addresses only from its own slice of every synthetic
range, so two nodes never issue the same address:

```jsonc
"slice": { "index": 0, "count": 4 }
```

- `count` is a power of two, the most DNS nodes you ever expect, rounded up. It
  must be the same on every DNS node. Each range is cut into `count` equal
  sub-prefixes: a `/17` with `count: 4` gives four `/19`s, about 8k names each.
  Ranges too small to cut are refused and logged.
- `index` is unique per DNS node across the whole tailnet, from 0 to `count - 1`.
  The slice of a range starts at `range start + index x (range size / count)`.
- One `slice` setting covers every gateway. DNS learns ranges from the grants, so
  adding a gateway needs no DNS change. A grant with several prefixes has each
  one cut the same way.
- Gateway ranges must be identical or fully separate, never nested. DNS refuses
  to allocate from a range that overlaps a range in use of a different size,
  and logs it. Known names keep resolving.
- Within its slice a node starts at a hash of the name and probes forward to a
  free address, so recently freed addresses are not handed out first.
- A node answers A and PTR for every mapping it knows, in any slice.
- DNS warns when a slice is 80% full. If one fills: shorten
  `allocation_lease` first, then lower `count` or enlarge the range.
- Changing `count`: stop all DNS nodes, change it everywhere, restart. Existing
  mappings stay valid.

With `count: 4`, `198.18.0.0/15` gives four gateways a `/17` each:

| Gateway | index 0 | index 1 | index 2 | index 3 |
| --- | --- | --- | --- | --- |
| `198.18.0.0/17` | `198.18.0.0/19` | `198.18.32.0/19` | `198.18.64.0/19` | `198.18.96.0/19` |
| `198.18.128.0/17` | `198.18.128.0/19` | `198.18.160.0/19` | `198.18.192.0/19` | `198.18.224.0/19` |
| `198.19.0.0/17` | `198.19.0.0/19` | `198.19.32.0/19` | `198.19.64.0/19` | `198.19.96.0/19` |
| `198.19.128.0/17` | `198.19.128.0/19` | `198.19.160.0/19` | `198.19.192.0/19` | `198.19.224.0/19` |

`198.18.0.0/15` is reserved for benchmarking, so LANs rarely use it. Some proxy
tools use it for their own fake IPs, which would clash on a client running one.

#### Peer sync
With `sync` configured, each DNS node serves its live mappings over HTTP on the
tailnet (`tcp:8053` by default) and pulls every peer's full list on startup and
every `pull_interval` (default 15m). A node then answers A and PTR for mappings
its peers issued, and a peer that missed updates, is new or lost its disk
catches up on its next pull.

```jsonc
"slice": { "index": 1, "count": 4 },
"sync": { "peer_tag": "tag:dgw-dns" }
```

- **Peers** are the nodes carrying `peer_tag`, read live from the tailnet.
  Requests from nodes without the tag are refused. The policy needs
  `tag:dgw-dns -> tag:dgw-dns` on `tcp:8053` (see above).
- **Slices are checked** on every pull. If a peer has the same `slice.index`
  or a different `slice.count`, this node stops allocating, logs an error
  and keeps serving the names it knows, until the next pull shows it fixed.
  `sync` requires a `slice` with `count` of at least 2.
- **Merging** is keyed by IP. For the same IP and name, the newest `last_seen`
  wins. For the same IP with a different name, the newest allocation wins
  (a reclaimed address). Expired records are ignored, so a peer cannot bring
  them back, and timestamps in the future are clamped. Nodes need sane clocks
  (NTP).
- **An empty database** cannot know which of its own addresses are in use,
  so it answers SERVFAIL for new protected names until it completes a pull
  from at least one peer. In a brand-new cluster, peers answering with empty
  lists count. Start a cluster's very first node, with no peers yet, once with
  `-bootstrap`. A database that already holds mappings is intact and may
  allocate without peers.
- Adding a DNS node: give it an unused `index` and the same `count`. It
  pulls, then allocates. Replacing one: shut the old one down for good first,
  then reuse its `index`; the new one pulls before allocating.

#### Retention and reuse
- Synthetic A and PTR answers have a 60s TTL.
- A mapping lives until it goes `allocation_lease` (default 30 days) without
  an A or PTR query. `last_seen` is kept in memory, written to disk at most
  hourly, and shared with peers by pull, so a query on any node keeps it alive.
- Only the node that owns the slice reuses an address, and only when its
  mapping is past retention **and** the node has pulled from every known peer
  since it expired, so no peer can still hold a newer `last_seen`. An isolated
  node never reuses addresses. Reusable mappings are then deleted.
- Each client may have at most `max_names_per_client` live names it created on
  a node (in memory, per node). New names past that get SERVFAIL.

#### Push, the preferred node and isolation
When a node issues a new mapping it saves it, then pushes it to every peer in
parallel over the same kept-alive HTTP connection (`POST /v1/mappings`). A
received push is never forwarded again; pulls repair anything a push missed,
and after each pull a node also pushes back whatever that peer lacks. Peers
check each other's status every 5s, and a peer counts as reachable if it
answered within the last 15s.

Tailscale asks every configured resolver for a name at once and takes the first
success, so a DNS node that waits simply loses the race when another can
answer. DNS uses that so each new name normally gets one address:

1. **Known, replicated mapping:** answered at once.
2. **New name, this node preferred:** allocate, push, answer on the first
   peer's acknowledgement or after 100ms.
3. **New name, another node preferred:** wait up to 150ms for its push, and
   answer with that address if it arrives. Otherwise do as in 2.
4. **Isolated** (no peer reachable) **and the name is new or not yet
   replicated:** wait 250ms, then answer from its own slice. The name keeps
   that delay until a peer has it.

The preferred node is the highest `hash(name, slice index)` among this node and
its reachable peers. Views can differ briefly; the worst case is an extra
address for a name. Concurrent queries for one name share one answer. AAAA and
other record types for a protected name get an empty answer and never
allocate.

In a two-node setup the survivor cannot tell "peer down" from "I am
isolated", so new names take the extra 250ms until the peer returns. Known
names are unaffected. An isolated node's addresses only work if egress can
reach that node for PTR; the delay makes clients prefer a connected node but
cannot fix that case.

Existing SQLite databases are migrated on first start: live rows move to the
new address-keyed table and the old table is kept as
`domain_gateway_allocations_v1`.

#### Client identity
Passthrough queries normally reach the upstream from this host's address. Use a
`proxy://host[:port]` upstream to send a PROXY protocol v2 header that preserves
the client's Tailscale address for split-horizon answers and query logs. It is
accepted in the DNS node's `upstreamDNS` NodeAttr or in `upstream_resolver`:

```jsonc
"upstreamDNS": "proxy://192.0.2.53:533"
```

Egress lookups have no client query, so egress refuses to start with a `proxy://`
resolver and grants containing one are ignored. Give DNS nodes their own NodeAttr
target. Resolver changes take effect when the daemon restarts.

The upstream must expect the header. dnsdist requires it on a proxied listener,
so use a dedicated port and trust the address domain-gateway connects from:

```lua
setLocal("0.0.0.0:53", {enableProxyProtocol=false})
addLocal("0.0.0.0:533", {enableProxyProtocol=true})
setProxyProtocolACL({"192.0.2.10/32"})
```

Backends with `useClientSubnet=true` then receive the client as EDNS Client
Subnet, and DoH backends with `addXForwardedHeaders=true` receive it as
`X-Forwarded-For`.

### Egress
Egress receives traffic destined for a Synthetic IP, consults DNS to map it back to a domain, resolves the real IP, and forwards the connection. It is stateless (aside from the actual connections running through it) and should be HA-capable as well.

```shell
domain-gateway egress -config ./gw.json
```

### Tailscale Modes
Both services were designed to be uses with an embedded Tailscale implementation - not a separate `tailscaled` install. However, they are keyed to detect an existing Tailscaled scoket and use that instead of using the embedded `tsnet`. You can also explicitly state which mode to use.

`-mode tsnet` runs an embedded userspace Tailscale node. It requires `tsnet.dir` and ordinarily a tagged pre-auth key on first enrollment.
`-mode tailscaled` uses only the configured local tailscaled LocalAPI and host network stack. It never starts tsnet. Conversely, tsnet mode never falls back to tailscaled. Invalid mode values fail at startup. More details below.

For tailscaled _egress_ on Linux, advertise the synthetic prefix with
tailscaled, then redirect only TCP traffic for that prefix to the listener:

```text
iptables -t nat -A PREROUTING -d 10.254.0.0/18 -p tcp -j REDIRECT --to-ports 15001
```

Set `gateway_listen` to `0.0.0.0:15001`. The process uses
`SO_ORIGINAL_DST`, so authorization sees the client-visible synthetic address
and port, never its local redirect address. In tsnet egress mode the subnet
router advertises its local egress-assignment prefixes and receives the original destination
in its userspace fallback handler instead.

## Development

### Local Docker E2E

Run the complete live suite against a disposable Docker Headscale built from
[Headscale PR #3121](https://github.com/juanfont/headscale/pull/3121):

```text
python3 e2e2/test.py
```

The script requires Docker with the Compose plugin. It builds the project and
the pinned Headscale image, then starts a DNS authority, egress gateway,
deterministic upstream DNS/HTTP/HTTPS server, and isolated tagged clients. It
waits for the tailnet to form, exercises the end-to-end checks, and removes
all containers, networks, and volumes on exit. It makes no changes to the
repository or a real tailnet.

The suite uses the in-stack `protected.example.test` host rather than an
Internet site. It verifies synthetic and ordinary DNS results, a denied client
receiving the real address after an authorized client has allocated a
synthetic address, PTR, TCP/HTTP, TLS/HTTPS, gateway-origin DNS passthrough,
and automatic discovery of the gateway synthetic range. UDP remains an
explicit expected-red probe because the gateway currently proxies TCP only.

The database is DNS-only storage. PostgreSQL is a shared allocation
registry: multiple DNS replicas can use it concurrently, converge on one
mapping, and answer PTR records allocated by another replica. SQLite is one
DNS node's own state, keyed by synthetic IP and loaded into memory; see
"Slices".
