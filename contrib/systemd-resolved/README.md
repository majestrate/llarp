LLARP talks to systemd-resolved over sd-bus to set DNS. The user running `llarpd` needs permission to set DNS servers and domains.

The example `contrib/systemd/llarp.service` unit runs as `_llarp`. The polkit files in this directory currently name `_llarpd`. Edit `llarpd.rules` and `llarpd.pkla` so the username matches the account that runs the daemon.

To set up the permissions:

- If `llarpd` runs as some user other than the name in the example files, change that username inside `llarpd.rules` and `llarpd.pkla`.

- If on a Debian or Debian-derived distribution (such as Ubuntu) using polkit 105,
  copy `llarpd.pkla` to `/var/lib/polkit-1/localauthority/10-vendor.d/llarpd.pkla` (for a distro
  install) or `/etc/polkit-1/localauthority.conf.d/` (for a local install).

- Copy `llarpd.rules` to `/usr/share/polkit-1/rules.d/` (distro install) or `/etc/polkit-1/rules.d`
  (local install).

Make use of it by switching to systemd-resolved:

```
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl enable --now systemd-resolved
```

Alternatively you can have systemd-resolved use the DNS provided by `llarpd` on Linux at `127.3.2.1:53` by copying `llarpd.conf` from this directory to `/etc/systemd/resolved.conf.d/llarpd.conf`.
