# 出口节点（Exit）配置

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

出口节点本质上是一个客户端。请使用 `llarpd -g` 生成客户端配置，并不带 `-r` 运行 `llarpd`。`exit`、`keyfile`、`reachable`、`paths` 和 `exit-node` 等选项仅适用于客户端，中继配置会忽略它们。

要将 LLARP 配置为出口节点，请在 `llarpd.ini` 中添加类似如下的内容：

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

`hops` 必须在 1 到 8 之间（默认值为 4）。`paths` 必须在 3 到 8 之间（默认值为 6）。`reachable` 默认为 `true`。

加载配置后，`llarpd` 会切换工作目录至数据目录，因此相对路径的 `keyfile` 会基于该目录解析；绝对路径则按原样使用。数据目录本身必须预先存在。

守护进程运行后，请以 root 身份启用 IP 转发和 NAT。将 `eth0` 替换为访问互联网所用的网卡，并与 `ifaddr` 网段前缀保持一致：

    # echo 1 > /proc/sys/net/ipv4/ip_forward
    # iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o eth0 -j MASQUERADE

客户端通过将 `[network] exit-node=` 设为出口节点完整的 zbase32 `.loki` 地址来使用该出口。请参阅 [ideal-ux.md](ideal-ux.md)。
