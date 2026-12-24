# Exit setup

An exit is a client. Generate a client config with `llarpd -g` and run `llarpd` without `-r`. Options such as `exit`, `keyfile`, `reachable`, `paths`, and `exit-node` are client-only; a relay config ignores them.

To configure LLARP to act as an exit, add something like this to `llarpd.ini`:

    [router]
    min-connections=8
    max-connections=16

    [network]
    exit=true
    keyfile=/var/lib/llarpd/exit.private
    reachable=1
    ifaddr=10.0.0.1/16
    hops=2
    paths=8

`hops` must be between 1 and 8. The default is 4. `paths` must be between 3 and 8. The default is 6. `reachable` defaults to true.

After the config is loaded, `llarpd` changes into the data directory, so a relative `keyfile` is resolved from that directory. An absolute path is used as-is. The data directory itself must already exist.

After the daemon is running, enable forwarding and NAT as root. Replace `eth0` with the interface used to reach the internet, and match the `ifaddr` prefix:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Clients use the exit by setting `[network] exit-node=` to the exit's full zbase32 `.loki` address. See [ideal-ux.md](ideal-ux.md).
