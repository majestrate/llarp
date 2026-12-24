# Exit setup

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

`paths` must be between 3 and 8. The `keyfile` path should live in the daemon data directory.

After the daemon is running, enable forwarding and NAT as root. Replace `eth0` with the interface used to reach the internet, and match the `ifaddr` prefix:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

Clients use the exit by setting `[network] exit-node=` to the exit's `.loki` address. See [ideal-ux.md](ideal-ux.md).
