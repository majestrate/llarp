# LN Proxy

Python helper that embeds LLARP and provides an HTTP CONNECT tunnel proxy.

If `python3-requests` is installed, the proxy can bootstrap from a URL with `--bootstrap-url`.

usage:

    $ python3 -m lnproxy [--ip ip | --port port]
