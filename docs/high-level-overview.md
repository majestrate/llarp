# How LLARP works

LLARP is a layer 3 onion routing network. Clients and relays speak a [UDP wire protocol](wire-protocol.md), build multi-hop paths, and carry IP packets inside those paths. A proposed replacement hop-to-hop dialect is specified in [sdtls](sdtls-wire-protocol.md).

## Roles

* A **client** runs `llarpd` in the default mode. It publishes a `.loki` address, looks up other clients and exits, and sends traffic through paths.
* A **relay** runs `llarpd -r`. Relays form the public hop set, participate in the DHT, and forward path traffic. A relay is addressed as `<zbase32-identity>.snode`.

The network is stakeless: relays do not need a blockchain lock or service-node registration.

## Paths and traffic

A client maintains several paths. Each path is a sequence of relays. Packets are wrapped so that each hop can only see the previous and next hop.

Path traffic carries:

* DHT lookups for relay contacts and `.loki` introductions
* Session traffic to another `.loki` client
* Traffic to a `.snode` relay
* Exit traffic, when the client has configured one or more `exit-node` values

By default a client does not send clearnet traffic through an exit. Exit providers are chosen by the user. See [ideal-ux.md](ideal-ux.md) and [exit-setup.md](exit-setup.md).

## Names and DNS

Applications use LLARP through a TUN interface and a local DNS resolver. `.loki` and `.snode` names are answered locally and mapped onto addresses on the tunnel. Other names are forwarded to the configured upstream resolver.

See [dns-overview.md](dns-overview.md).

## What this document does not cover

Blocking circumvention is not a current protocol feature. Short `.loki` names can be parsed, but the DHT name-lookup handler currently returns an empty mapping, so those names should not be treated as a working public naming system.
