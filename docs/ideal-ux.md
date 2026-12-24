# What does LLARP actually do?

LLARP is an onion routed authenticated unicast IP network. It exposes an IP tunnel to the user and provides a DNS resolver that maps `.loki` and `.snode` names onto a user defined IP range.

LLARP allows users to tunnel arbitrary IP ranges to a `.loki` address that acts as a tunnel broker through another LLARP client. This is commonly known as an "exit node", but LLARP exit mapping is more generic than a typical one-hop VPN exit.

The `.snode` name refers to a router on the network by its public ed25519 key.

The `.loki` name refers to a client that publishes its introduction anonymously to the network by its ed25519 public key. Short `.loki` names can be written and looked up, but the current DHT name handler returns an empty mapping, so use the full zbase32 `.loki` address.

# How Do I use LLARP?

Build and start the daemon as described in [install.md](install.md). The default config file is `llarpd.ini`.

Set the system DNS resolver to the resolver provided by LLARP. Make sure the upstream DNS provider that LLARP uses for non-LLARP names is set as desired. See the `llarpd.ini` `[dns]` section: `bind=` and `upstream=`.

On Linux the default DNS bind is `127.3.2.1:53`. Builds with systemd support also bind `127.0.0.1:0`. On other platforms the default is `127.0.0.1:53`.

Configure an exit provider if you want to tunnel IP traffic through LLARP. This is off by default. To enable an exit, see the `llarpd.ini` `[network]` section and add one or more `exit-node=` lines with the exit's full zbase32 `.loki` address. Each `exit-node` entry maps an IP range, defaulting to all addresses. Traffic to a destination IP is sent through an exit whose range contains that address. If several exits match, one is chosen and then reused for that destination.

Per-flow isolation (`ip + proto/port`) is not implemented.

# Can I run LLARP on a SOHO router?

Yes, and that is a practical way to run it.

On the LLARP side:

* Set the IP ranges for `.loki` and `.snode` statically with `[network] ifaddr=`
* Set the network interface used by LLARP with `[network] ifname=`
* Bind the DNS socket to an address the router can reach with `[dns] bind=`

On the router side:

* Forward `.loki` and `.snode` queries to the LLARP DNS resolver
* Use DHCP to advertise the router as the LAN DNS resolver
* Make sure the LLARP IP ranges are reachable from the LAN
* If you are using an exit, make sure LAN traffic that should be tunneled is forwarded to the LLARP interface
