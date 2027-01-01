# LLARP 中的 DNS

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

LLARP 将 DNS 作为在 LLARP 网络内部解析、映射和查询资源的主要接口。
这样做并不是因为 DNS 是一个*优秀*的协议，而是因为各个平台上几乎所有重要的用户态应用都支持 DNS。
在 LLARP 中使用 DNS 可以借助现有的一套标准协议实现低配置接入。

LLARP 提供两个内部顶级域（TLD）：`.loki` 和 `.snode`。

在 Linux 上，守护进程默认将 DNS 绑定到 `127.3.2.1:53`。带 systemd 支持的构建还会绑定 `127.0.0.1:0`。其他平台默认为 `127.0.0.1:53`。可通过 `[dns] bind=` 覆盖此设置。

## .snode

`.snode` 顶级域以 `<zbase32 编码的 ed25519 身份公钥>.snode` 的形式寻址 LLARP 路由器。
只有当发往 `.snode` 名称的流量来自另一个有效的 LLARP 路由器时，其源地址才是可验证的。
客户端也可以与映射到 `.snode` 名称的地址互相收发流量，但中继侧看到的源地址是临时的。
在这两种情况下，LLARP 路由器都会将发往 `.snode` 映射地址的 IP 流量的目标 IP 改写为自身本地接口 IP，从而将流量保留在路由器接口内并防止把 `.snode` 当作出口使用。

`random.snode` 会返回指向某个当前已知中继节点的 CNAME 记录。

## .loki

`.loki` 顶级域寻址匿名发布到网络中的 LLARP 客户端路由。

`localhost.loki` 指代本地客户端。

当存在活动的出口映射时，客户端 DNS 还会响应 `exit.localhost.loki`。`A` 查询会返回指向已映射出口 `.loki` 地址的 CNAME 以及本地 TUN 地址；`CNAME` 查询返回已映射的出口地址；`TXT` 查询以 `range=address;` 条目形式返回当前出口映射表。如果没有映射出口，这些查询将返回 NXDOMAIN。客户端 TUN 的 `AAAA` 查询仍遵循下文的 IPv6 行为。

诸如 `example.loki` 的短名称会被解析，但当前 DHT 的 `FindName` 处理器返回空映射，请优先使用完整的 zbase32 `.loki` 地址。

## 提供哪些记录？

`.loki` 和 `.snode` 名称可以动态生成：

* 用于地址映射的 `A` 记录
* 已实现 `AAAA` 查询；客户端 TUN 端点目前保持 IPv6 映射禁用，而出口端点在配置了 IPv6 网段时会启用 IPv6
* 指向所查询名称的 `MX` 记录
* 用于辅助名称（如 `random.snode`、`localhost.loki` 和 `exit.localhost.loki`）的 `CNAME` 记录
* 用于已映射地址反向解析的 `PTR` 查询
* 用于中继联系信息、`exit.localhost.loki` 出口映射和 `netid.localhost.loki` 的 `TXT` 记录

完整 `.loki` 地址的子域名会映射到同一个客户端地址，因此 `www.<zbase32>.loki` 的解析结果与 `<zbase32>.loki` 相同。

`.loki` 和 `.snode` 还可以根据 `[network] srv=` 配置项提供可选的 `SRV` 记录。
