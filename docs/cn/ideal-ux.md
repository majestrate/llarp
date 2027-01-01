# LLARP 实际上做什么？

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

LLARP 是一个采用洋葱路由的、经过身份验证的单播 IP 网络。它向用户暴露一个 IP 隧道，并提供一个 DNS 解析器，将 `.loki` 和 `.snode` 名称映射到用户定义的 IP 网段。

LLARP 允许用户将任意 IP 网段通过另一个 LLARP 客户端作为隧道代理，隧道转发到指定的 `.loki` 地址。这通常被称为“出口节点（exit node）”，但 LLARP 的出口映射比传统的单跳 VPN 出口更加通用。

`.snode` 名称通过 ed25519 公钥指代网络中的一个路由器。

`.loki` 名称通过 ed25519 公钥指代一个向网络匿名发布介绍信息的客户端。虽然可以书写和查询简短的 `.loki` 名称，但当前的 DHT 名称处理器返回空映射，因此请使用完整的 zbase32 `.loki` 地址。

# 如何使用 LLARP？

按照 [install.md](install.md) 中的说明构建并启动守护进程。默认配置文件为 `llarpd.ini`。

将系统 DNS 解析器设置为 LLARP 提供的解析器，并确保 LLARP 用于解析非 LLARP 域名的上游 DNS 设置符合你的需求。请参阅 `llarpd.ini` 的 `[dns]` 小节：`bind=` 与 `upstream=`。

在 Linux 上默认 DNS 监听地址为 `127.3.2.1:53`。带 systemd 支持的构建还会监听 `127.0.0.1:0`。在其他平台上默认为 `127.0.0.1:53`。

如果你想通过 LLARP 隧道转发普通 IP 流量，请配置一个出口提供商（默认关闭）。要启用出口，请查看 `llarpd.ini` 的 `[network]` 小节，并添加一条或多条包含出口完整 zbase32 `.loki` 地址的 `exit-node=` 配置。每条 `exit-node` 项映射一个 IP 网段，默认为全部地址。发往目标 IP 的流量会通过包含该地址的出口转发；若多个出口匹配，则会选择其中一个并为该目标复用。

按流隔离（`ip + proto/port`）尚未实现。

# 我可以在 SOHO 路由器上运行 LLARP 吗？

可以，这是一种非常实用的运行方式。

在 LLARP 一侧：

* 使用 `[network] ifaddr=` 为 `.loki` 和 `.snode` 静态设置 IP 网段
* 使用 `[network] ifname=` 设置 LLARP 使用的网络接口
* 使用 `[dns] bind=` 将 DNS 套接字绑定到路由器可访问的地址

在路由器一侧：

* 将 `.loki` 和 `.snode` 查询转发到 LLARP DNS 解析器
* 通过 DHCP 将路由器通告为局域网 DNS 解析器
* 确保局域网能够访问 LLARP 的 IP 网段
* 如果使用了出口节点，确保需要走隧道的局域网流量被转发至 LLARP 接口
