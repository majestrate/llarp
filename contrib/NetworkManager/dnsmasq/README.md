Install the snippet from this directory as `/etc/NetworkManager/dnsmasq.d/llarp.conf`.
The file in the tree is still named `lokinet.conf`; the contents forward `.loki` and `.snode` to `127.3.2.1`.

To make use of this, first install dnsmasq.

Then enable the NetworkManager dnsmasq backend by editing `/etc/NetworkManager/NetworkManager.conf` to something like:

```
[main]
dns=dnsmasq
```

If NetworkManager is currently running, restart it for the change to take effect:

```
sudo systemctl restart NetworkManager
```
