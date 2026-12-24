# DNS in LLARP

LLARP uses DNS as its primary interface for resolving, mapping, and querying resources inside the LLARP network.
This was done not because DNS is a *good* protocol, but because almost every relevant userland application can speak DNS, across every platform.
Using DNS in LLARP allows for a low-configuration setup with the current set of standard protocols.

LLARP provides 2 internal TLDs: `.loki` and `.snode`.

On Linux the daemon binds DNS to `127.3.2.1:53` by default. Builds with systemd support also bind `127.0.0.1:0`. On other platforms the default is `127.0.0.1:53`. Override this with `[dns] bind=`.

## .snode

The `.snode` TLD addresses a LLARP router as `<zbase32 encoded public ed25519 identity key>.snode`.
Traffic bound to a `.snode` name has an authenticatable source only if it originates from another valid LLARP router.
Clients can also send traffic to and from addresses mapped to `.snode` names, but the source address on the relay side is ephemeral.
In both cases, IP traffic to addresses mapped to `.snode` names has the destination IP rewritten by the LLARP router to its local interface IP. That keeps the traffic on the router interface and prevents using `.snode` as an exit.

`random.snode` is answered with a CNAME to a currently known relay.

## .loki

The `.loki` TLD addresses anonymously published routes to LLARP clients on the network.

`localhost.loki` refers to the local client.

When an exit mapping is active, client DNS also answers `exit.localhost.loki`. An `A` query returns a CNAME to the mapped exit `.loki` address and the local TUN address. A `CNAME` query returns the mapped exit address. A `TXT` query returns the current exit map as `range=address;` entries. If no exit is mapped, those queries return NXDOMAIN. Client TUN `AAAA` queries still follow the IPv6 behavior below.

Short names such as `example.loki` are parsed, but the current DHT `FindName` handler returns an empty mapping. Prefer the full zbase32 `.loki` address.

## What records are provided?

`.loki` and `.snode` names can synthesize:

* `A` records for address mapping
* `AAAA` queries are implemented; the client TUN endpoint currently leaves IPv6 mapping disabled, while an exit endpoint enables IPv6 when its configured range is IPv6
* `MX` records that point at the queried name
* `CNAME` records for helper names such as `random.snode`, `localhost.loki`, and `exit.localhost.loki`
* `PTR` queries for reverse lookups of mapped addresses
* `TXT` records for relay contact data, `exit.localhost.loki` exit maps, and `netid.localhost.loki`

Subdomains of a full `.loki` address map to the same client address, so `www.<zbase32>.loki` resolves like `<zbase32>.loki`.

Both `.loki` and `.snode` can optionally provide `SRV` records from `[network] srv=` entries.
