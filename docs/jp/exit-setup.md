# Exit（出口ノード）の設定

> *注: このドキュメントは Google Gemini Neon Extra を使用して自動翻訳されています。*

Exit はクライアントの一種です。`llarpd -g` でクライアント設定を生成し、`-r` を付けずに `llarpd` を実行します。`exit`、`keyfile`、`reachable`、`paths`、`exit-node` などのオプションはクライアント専用であり、リレー設定では無視されます。

LLARP を出口ノードとして構成するには、`llarpd.ini` に次のような設定を追加します:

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

`hops` は 1〜8 の範囲で指定します（デフォルトは 4）。`paths` は 3〜8 の範囲で指定します（デフォルトは 6）。`reachable` のデフォルトは `true` です。

設定読み込み後、`llarpd` はデータディレクトリへカレントディレクトリを移動するため、相対パスの `keyfile` はそのディレクトリ基準で解決されます。絶対パスはそのまま使用されます。データディレクトリ自体は事前に存在している必要があります。

デーモン起動後、root 権限で IP フォワーディングと NAT を有効にしてください。`eth0` はインターネット接続用インターフェースに置き換え、`ifaddr` のプレフィックスと一致させてください:

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

クライアントは `[network] exit-node=` に出口の完全な zbase32 `.loki` アドレスを設定することでこの出口を使用します。[ideal-ux.md](ideal-ux.md) を参照してください。
