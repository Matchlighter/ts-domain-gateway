# High availability

Egress is stateless, so egress HA is just several egress nodes advertising the
same ranges (Headscale/Tailscale subnet-router failover). This page is about the DNS role, which holds the
domain-to-synthetic-IP mappings. There are two ways to run more than one DNS
node:

| | A. Shared PostgreSQL | B. Own SQLite + slices + sync |
| --- | --- | --- |
| State | One database for every DNS node | Each node has its own `sqlite://` file (or memory) |
| Who issues an address | Any node, from the whole range | Each node only from its own slice |
| How nodes agree | Database unique constraints | Slices never overlap; push on allocate, pull every 15m |
| What must stay up | PostgreSQL (and its own HA) | Nothing shared; any one DNS node is enough |
| Config | `dns.database: postgres://...` | `dns.database: sqlite://...`, `dns.slice`, `dns.sync` |
| Per-node settings | None, all nodes identical | A unique `slice.index` per node |
| Not allowed with it | `slice.count > 1`, `sync`, `per_identity` | A shared database |

Both answer A and PTR for every mapping they know, whichever node issued it.
Clients and egress should list every DNS node (see "Pointing clients and egress
at the DNS nodes" below).

## A. Shared PostgreSQL

Every DNS node uses the same database. A new name is allocated with an insert
that the database's unique constraints make safe, so two nodes racing for the
same name converge on one address, and a node answers PTR for addresses
another node allocated.

```jsonc
// dns-a.json and dns-b.json: identical
{
  "dns": {
    "database": "postgres://domain_gateway:secret@db.example:5432/domain_gateway?sslmode=require"
  },
  "upstream_resolver": "system",
  "tsnet": { "dir": "/var/lib/domain-gateway/tsnet", "hostname": "dgw-dns-a", "tags": ["tag:dgw-dns"] }
}
```

- Availability is PostgreSQL's availability. Run it replicated with failover if
  DNS must survive a database outage.
- While the database is down, new protected names fail. A failed lease renewal
  no longer breaks a name the node already answered, but do not rely on the
  database being optional.
- No slices: every node allocates from the whole range. Setting `slice.count`
  above 1, `sync` or `per_identity` with a Postgres URL is refused at startup.

## B. Own SQLite, slices and peer sync

Each DNS node keeps its own state, issues addresses only from its own slice of
every synthetic range, and shares mappings with its peers. No shared service
has to stay up.

```jsonc
// dns.json: one file for every DNS node; each passes its own -slice-index
{
  "dns": {
    "database": "sqlite:///var/lib/domain-gateway/dgw.db",
    "slice": { "count": 4 },                 // index from -slice-index
    "sync": { "peer_tag": "tag:dgw-dns" }    // port 8053, pull_interval 15m by default
  },
  "upstream_resolver": "system",
  "tsnet": { "dir": "/var/lib/domain-gateway/tsnet", "tags": ["tag:dgw-dns"] }   // hostname: -tsnet-hostname
}
```

The policy also needs peers to reach each other:

```jsonc
{ "src": ["tag:dgw-dns"], "dst": ["tag:dgw-dns"], "ip": ["tcp:8053"] }
```

Start a brand-new cluster's very first node once with `-bootstrap`:

```shell
domain-gateway dns -config ./dns.json -slice-index 0 -tsnet-hostname dgw-dns-0 -bootstrap   # first node, first start only
domain-gateway dns -config ./dns.json -slice-index 1 -tsnet-hostname dgw-dns-1              # every other node and start
```

`slice` without `sync` also works: nodes never clash, but each node only knows
its own mappings, so egress must ask all of them (a `tag:` `ptr_resolver` does
that) and a node that loses its disk loses its mappings.

### How the IP block is sliced

There are three levels:

1. **Pool:** the block you set aside for synthetic IPs, e.g. `198.18.0.0/15`.
   dgw never sees the pool itself; it is only how you plan ranges.
2. **Gateway ranges:** each egress gets one or more prefixes from the pool in
   its `egress.ranges`. Grants name the egress by its tag, and DNS learns the
   ranges from the routes that tag advertises (older grants list the ranges
   in `range` instead), so adding a gateway needs no DNS change.
3. **Slices:** each DNS node gets the same share of every gateway range.
   `count` cuts each range into `count` equal sub-prefixes and the node with
   `index` owns sub-prefix number `index`.

```text
slice size  = range size / count
slice start = range start + index x slice size
slice       = range prefix length + log2(count)
```

`count` is a power of two and the same on every DNS node. Pick the most DNS
nodes you ever expect, rounded up: a spare index costs only its share of
addresses. `index` is unique per node, from `0` to `count - 1`. Set it as
`dns.slice.index` or with `-slice-index N`, which overrides the file, so every
DNS node can share one config file.

**Worked example.** Gateway range `10.254.0.0/18` (16384 addresses), `count: 4`:

- slice size = 16384 / 4 = 4096 addresses, a `/20` (18 + log2 4 = 20)
- index 2 starts at 10.254.0.0 + 2 x 4096 = 10.254.32.0, so its slice is
  `10.254.32.0/20` (10.254.32.0 to 10.254.47.255)

**A pool across several gateways.** Pool `198.18.0.0/15` split into four
gateway `/17`s, each sliced with `count: 4` into `/19`s of 8192 addresses:

| Gateway range | index 0 | index 1 | index 2 | index 3 |
| --- | --- | --- | --- | --- |
| `198.18.0.0/17` | `198.18.0.0/19` | `198.18.32.0/19` | `198.18.64.0/19` | `198.18.96.0/19` |
| `198.18.128.0/17` | `198.18.128.0/19` | `198.18.160.0/19` | `198.18.192.0/19` | `198.18.224.0/19` |
| `198.19.0.0/17` | `198.19.0.0/19` | `198.19.32.0/19` | `198.19.64.0/19` | `198.19.96.0/19` |
| `198.19.128.0/17` | `198.19.128.0/19` | `198.19.160.0/19` | `198.19.192.0/19` | `198.19.224.0/19` |

DNS node 1 allocates only from the `index 1` column, whichever gateway the
name belongs to. A grant with several prefixes has each one cut the same way.
Gateways may differ in size: a `/20` range with `count: 4` gives `/22` slices
while a `/17` gives `/19`s.

`198.18.0.0/15` is reserved for benchmarking, so LANs rarely use it. Some proxy
tools use it for their own fake IPs, which would clash on a client running one.

**IPv6.** The same formula applies, but a slice may hold at most 2^32
addresses: `fd00:64::/96` with `count: 4` gives `/98`s, while a `/64` range is
refused as too large to slice.

**Per-identity (draft).** With `per_identity` on, every client node gets its
own copy of the whole table: node 1 still allocates only from its column, but
the same address can mean a different name for each client. Peers must agree
on the setting, and only an egress routing the queried address may ask on a
client's behalf. See "Per-identity assignments" in the README.

**Inside a slice** a node starts at a hash of the name and probes forward to
the next free address, so freed addresses are not handed out first. The
range's first address is never used. DNS warns when a slice is 80% full; if one
fills, shorten `allocation_lease` first, then lower `count` or enlarge the
range.

### What is refused

- **Nested or overlapping ranges of different sizes.** `198.18.0.0/17` on one
  gateway and `198.18.0.0/18` on another would cut into slices that line up
  differently, so two nodes could issue the same address. DNS refuses to
  allocate from the range it sees second, logs it, and keeps answering names it
  already knows. Ranges must be identical (two egress nodes sharing one range
  is fine) or fully separate.
- **Ranges too small to cut.** Each slice needs at least 4 addresses: a `/28`
  with `count: 4` gives `/30`s and works; a `/29` with `count: 4` is refused.
- **Slice conflicts between peers.** Peers compare slices every 5s. If a peer
  has the same `index` or a different `count`, this node stops allocating,
  logs it and keeps answering known names until that is fixed.
- **Bad config at startup:** `count` not a power of two, `index` outside
  `0..count-1`, `sync` with `count` below 2, or any of them with Postgres.

### Changing the cluster

- **Adding a node:** give it an unused `index` and the same `count`, and the
  peer tag. On first start it has an empty database, so it answers SERVFAIL for
  new protected names until it has pulled from a peer, then allocates.
- **Replacing a node:** shut the old one down for good first, then start the
  new one with the same `index`. It pulls before allocating. Two live nodes
  with one `index` are caught by the 5s slice check and both stop allocating.
- **Removing a node:** shut it down. Its mappings stay on the peers, which keep
  answering A and PTR for them until they go unused for `allocation_lease`.
  Its slice then sits empty until a new node takes that `index`.
- **Losing a node's disk:** start it again with the same `index`; it refills
  from its peers before allocating.
- **Changing `count`:** stop every DNS node, change `count` everywhere (and
  re-pick indexes if lowering it), then start them. Existing mappings keep
  working: a node whose new slice contains old addresses probes around them.
  Do not roll it node by node: until the 5s check catches the mismatch, nodes
  with different counts have overlapping slices.

### Sync, push and retention

- **Pull:** on startup and every `pull_interval` (15m) each node fetches every
  peer's live mappings over HTTP on `tcp:8053`. Only nodes carrying
  `peer_tag` are answered.
- **Push:** a new mapping is pushed to every peer at once. After each pull a
  node also pushes back whatever that peer lacked.
- **Merge** is keyed by IP. For the same IP and name, the newest `last_seen`
  wins; for the same IP with a different name, the newest allocation wins.
  Expired records are ignored and future timestamps clamped, so keep clocks in
  sync (NTP).
- **One address per name, usually:** for a new name the preferred node (highest
  `hash(name, slice index)` among reachable peers) allocates; the others wait
  up to 150ms for its push. A node that can reach no peer waits 250ms before
  answering from its own slice, so clients prefer a connected node. The worst
  case is an extra address for a name, never one address meaning two names.
- **Two nodes:** the survivor cannot tell "peer down" from "I am isolated", so
  new names take the extra 250ms until the peer returns; known names are
  unaffected. An isolated node's new addresses work only if egress can still
  reach it for PTR.
- Peers check each other's status every 5s; a peer counts as reachable if it
  answered in the last 15s. A received push is never forwarded again.
- Only A queries allocate. AAAA and other types for a protected name get an
  empty answer.
- **Retention:** a mapping lives until it goes `allocation_lease` (30 days)
  without an A or PTR query on any node. An address is reused only after it
  expired and its node has pulled from every known peer since, so an isolated
  node never reuses addresses. Synthetic answers have a 60s TTL, and each
  client may hold at most `max_names_per_client` (5000) live names per node.

## Pointing clients and egress at the DNS nodes

With either approach, list every DNS node as a resolver so a dead node adds no
delay. For clients, set the DNS nodes' tailnet addresses as nameservers (or as
a split-DNS route) in Headscale or the Tailscale admin console. For egress, use
`"ptr_resolver": "tag:dgw-dns"`, which follows nodes as they come and go, or
`"auto"` when the tailnet's DNS servers are exactly the dgw DNS nodes. See
"PTR lookup" in the README.
