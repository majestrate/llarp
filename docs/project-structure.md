# LLARP project structure

This is a high level map of the current code structure.

## Top-level layout

* `/daemon`: `llarpd` executable
* `/include`: public and semi-internal headers (`llarp.hpp`, `lokinet.h`, `lokinet/`)
* `/llarp`: core protocol and platform library
* `/crypto`: NTRU / libntrup sources used by the cryptography library
* `/jni`: Android JNI bindings
* `/test`: unit tests and the Catch2 submodule
* `/cmake`: CMake modules
* `/docs`: user and developer documentation
* `/external`: vendored submodules
* `/contrib`: packaging, bootstrap, DNS, and helper scripts

## LLARP executable `(/daemon)`

* `main.cpp`: `llarpd` entry point, CLI flags, config generation

## LLARP public headers `(/include)`

* `llarp.hpp`: semi-internal C++ header for LLARP executables
* `lokinet.h` and `lokinet/`: C API headers left from the earlier liblokinet interface

## LLARP core library `(/llarp)`

* `/llarp`: remaining compilation units such as context, nodedb, and bootstrap
* `/llarp/android`: Android platform compatibility shims
* `/llarp/config`: configuration structs, generation, parsing, and validation
* `/llarp/consensus`: network consensus and inter-relay testing
* `/llarp/constants`: compile time constants and default paths
* `/llarp/crypto`: cryptography interface and implementation
* `/llarp/dht`: DHT message structs, parsing, validation, and handlers
* `/llarp/dns`: DNS wire parsers, resolver, server, rewriter, interceptor
* `/llarp/encoding`: bencode and related encoding helpers
* `/llarp/ev`: event loop interfaces and implementations
* `/llarp/exit`: exit-node session backend used when a client sets `[network] exit=true`
* `/llarp/handlers`: packet endpoint frontends (`tun`, `exit` for `.snode`, and `null`)
* `/llarp/iwp`: [UDP wire protocol](wire-protocol.md) used between LLARP nodes; proposed successor dialect [sdtls](sdtls-wire-protocol.md)
* `/llarp/layers`: layer stubs used by the current refactor
* `/llarp/link`: link-layer node-to-node communication
* `/llarp/linux`: Linux-specific helpers, including sd-bus DNS integration
* `/llarp/messages`: link-layer message parsing and handling
* `/llarp/net`: IP address, IP range, and sockaddr helpers
* `/llarp/path`: onion routing path logic for clients and relays
* `/llarp/router`: router runtime objects
* `/llarp/routing`: onion-routed messages sent over paths
* `/llarp/runtime`: coroutine actor and task helpers
* `/llarp/serialize`: message serialization helpers
* `/llarp/service`: `.loki` endpoint backend
* `/llarp/simulation`: simulation context sources; the default CMake build does not compile them
* `/llarp/tooling`: leftover simulation tooling sources; CMake currently exposes an empty `lokinet-tooling` interface library
* `/llarp/util`: utility functions
* `/llarp/vpn`: tunnel implementation for each wired platform

## Component relations

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

Traffic over LLARP has a frontend and a backend.

The backend sends and receives data inside LLARP using internal formats over paths. It handles flow management, lookups, timeouts, handover, and LLARP session state.

The frontend translates IP packets from the OS to the backend, and writes backend payloads back to the OS as IP packets.

Client traffic uses the `.loki` backend in `/llarp/service` with the `tun` frontend. Relay `.snode` traffic uses the `handlers/exit` frontend. Acting as an internet exit uses `/llarp/exit`.

There is also a `null` frontend that does nothing.

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

These contain most of the OS and platform-specific bits. `MakeNativePlatform` currently wires Linux, Android, and Apple. FreeBSD has no VPN platform. Windows tunnel headers are present but not selected.

### `/llarp/link` / `/llarp/iwp`

Node-to-node traffic logic and the [UDP wire protocol](wire-protocol.md). See also the proposed [sdtls](sdtls-wire-protocol.md) dialect.

## Vendored libraries `(/external)`

Current submodules:

* `CLI11`
* `fmt`
* `spdlog`
* `uvw`

`test/Catch2` is a separate test submodule.

## Contrib `(/contrib)`

* `/contrib/format.sh`: clang-format 23 helper; also runs swiftformat when that tool is installed
* `/contrib/NetworkManager`: dnsmasq snippet for `.loki` / `.snode`
* `/contrib/apparmor`: AppArmor profile for `llarpd`
* `/contrib/systemd`: example `llarp.service`
* `/contrib/systemd-resolved`: polkit and resolved drop-in files
* `/contrib/lokinet-resolvconf`: resolvconf helper script
* `/contrib/bootstrap`: signed bootstrap files and list builder
* `/contrib/configs`: example ini snippets
* `/contrib/docker`: container entrypoint and sample config
* `/contrib/ci`: leftover CI helper scripts
* `/contrib/cross` and `/contrib/cross.sh`: cross-compile helpers
* `/contrib/android.sh` and `/contrib/android-configure.sh`
* `/contrib/py`: Python helpers, including keygen
