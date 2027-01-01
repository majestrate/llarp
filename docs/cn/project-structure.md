# LLARP 项目结构

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

本文档是当前代码结构的高层概览。

## 顶层目录布局

* `/daemon`：`llarpd` 可执行程序
* `/include`：公开与半内部头文件（`llarp.hpp`）
* `/llarp`：核心协议与平台库
* `/crypto`：密码学库使用的 NTRU / libntrup 源码
* `/jni`：Android JNI 绑定
* `/test`：单元测试及 Catch2 子模块
* `/cmake`：CMake 模块
* `/docs`：用户与开发者文档
* `/external`：内置第三方子模块
* `/contrib`：打包、引导、DNS 及辅助脚本

## LLARP 可执行程序 `(/daemon)`

* `main.cpp`：`llarpd` 入口、命令行参数、配置生成

## LLARP 公开头文件 `(/include)`

* `llarp.hpp`：供 LLARP 可执行程序使用的半内部 C++ 头文件

## LLARP 核心库 `(/llarp)`

* `/llarp`：其余编译单元，如 context、nodedb 和 bootstrap
* `/llarp/android`：Android 平台兼容垫片
* `/llarp/config`：配置结构体、生成、解析与校验
* `/llarp/consensus`：网络共识与中继间互测
* `/llarp/constants`：编译期常量与默认路径
* `/llarp/crypto`：密码学接口与实现
* `/llarp/dht`：DHT 消息结构体、解析、校验与处理器
* `/llarp/dns`：DNS 报文解析器、解析服务、服务器、重写器、拦截器
* `/llarp/encoding`：bencode 及相关编码辅助函数
* `/llarp/ev`：事件循环接口与实现
* `/llarp/exit`：客户端开启 `[network] exit=true` 时使用的出口节点会话后端
* `/llarp/handlers`：数据包端点前端（`tun`、面向 `.snode` 的 `exit` 以及 `null`）
* `/llarp/iwp`：LLARP 节点之间使用的 UDP 线协议
* `/llarp/layers`：当前重构使用的分层桩代码
* `/llarp/link`：节点到节点的链路层通信
* `/llarp/linux`：Linux 专用辅助模块，包括 sd-bus DNS 集成
* `/llarp/messages`：链路层消息解析与处理
* `/llarp/net`：IP 地址、IP 网段与 sockaddr 辅助工具
* `/llarp/path`：客户端与中继的洋葱路由路径逻辑
* `/llarp/router`：路由器运行时对象
* `/llarp/routing`：通过路径发送的洋葱路由消息
* `/llarp/runtime`：协程 actor 与任务辅助组件
* `/llarp/serialize`：消息序列化辅助工具
* `/llarp/service`：`.loki` 端点后端
* `/llarp/util`：通用工具函数
* `/llarp/vpn`：各已接入平台的隧道实现

## 组件关系

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

经由 LLARP 的流量分为前端（frontend）和后端（backend）。

后端在 LLARP 内部通过路径以内部格式收发数据，负责流量管理、查询、超时、切换以及 LLARP 会话状态。

前端负责将来自操作系统的 IP 数据包转换为后端数据，并将后端载荷以 IP 数据包的形式写回操作系统。

客户端流量使用 `/llarp/service` 中的 `.loki` 后端配合 `tun` 前端；中继 `.snode` 流量使用 `handlers/exit` 前端；作为互联网出口运行时使用 `/llarp/exit`。

此外还有一个不执行任何操作的 `null` 前端。

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

包含大部分与操作系统和平台相关的实现。`MakeNativePlatform` 目前接入了 Linux、Android 和 Apple。FreeBSD 尚无 VPN 平台实现。Windows 隧道头文件存在于代码树中但未被启用。

### `/llarp/link` / `/llarp/iwp`

节点间流量逻辑与 UDP 线协议。

## 内置第三方库 `(/external)`

当前子模块：

* `CLI11`
* `fmt`
* `spdlog`

`test/Catch2` 是一个独立的测试子模块。

## Contrib `(/contrib)`

* `/contrib/format.sh`：clang-format 23 辅助脚本；若已安装 swiftformat 也会一并运行
* `/contrib/NetworkManager`：面向 `.loki` / `.snode` 的 dnsmasq 配置片段
* `/contrib/apparmor`：`llarpd` 的 AppArmor 配置文件
* `/contrib/systemd`：示例 `llarp.service`
* `/contrib/systemd-resolved`：polkit 与 systemd-resolved 的 drop-in 文件
* `/contrib/lokinet-resolvconf`：resolvconf 辅助脚本
* `/contrib/bootstrap`：签名引导文件与列表构建工具
* `/contrib/configs`：示例 `.ini` 配置片段
* `/contrib/docker`：容器入口脚本与示例配置
* `/contrib/ci`：遗留 CI 辅助脚本
* `/contrib/cross` 与 `/contrib/cross.sh`：交叉编译辅助脚本
* `/contrib/android.sh` 与 `/contrib/android-configure.sh`
* `/contrib/py`：Python 辅助工具，包括 keygen
