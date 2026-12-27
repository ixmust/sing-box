# sing-box

The universal proxy platform.

[![Packaging status](https://repology.org/badge/vertical-allrepos/sing-box.svg)](https://repology.org/project/sing-box/versions)

## 上游与本地差异

2026-12-26 从 [SagerNet/sing-box · v1.15.0-alpha.16 · `21ce047e`](https://github.com/SagerNet/sing-box/tree/21ce047e1941eddc15f3bb99e77f99f3163a1f05) 同步至默认开发分支 [testing · `744473e9`](https://github.com/SagerNet/sing-box/tree/744473e946427f6558e5c8a8422d51bc171f06a8)。相对新基线，协议实现及其构建配置**新增 149 个文件，修改 4 个，无删除**。发布工作流单独列出。统计忽略根 README、子模块内容及换行符差异。

| 范围 | 本地变化 |
| --- | --- |
| 协议注册 | [类型常量](constant/proxy.go)和[注册表](include/registry.go)同时接入 `cns`、`tsubasa` 的入站与出站。两套配置分别定义在 [option/cns.go](option/cns.go) 和 [option/tsubasa.go](option/tsubasa.go)。 |
| [CNS](protocol/cns) | 通过 HTTP CONNECT 承载 TCP 和可选 UDP，支持 TLS、自定义请求头及握手超时。出站可为 IPv6 服务器设置 `fallback_ipv4`，拨号或握手失败时尝试同端口 IPv4。独立服务端参考 [mmmdbybyd/CNS v0.4.3](https://github.com/mmmdbybyd/CNS/tree/5077eacdc2de49104fe2564b0607e06ba621102c)。 |
| [Tsubasa](protocol/tsubasa) | 入站支持密码或多用户，TCP 流和 UDP 会话交给 sing-box 路由。出站支持多路径、端口跳跃及 FEC，对端需启用 streams。已适配新版 `OutboundReference.Tag`，继续拒绝不支持的 `detour` 和 `transport: tcp`。 |
| [传输层](transport/tsubasa) | 2026-12-27 已同步至 [3915610/tsubasa · `abb829e4`](https://github.com/3915610/tsubasa/tree/abb829e477ab68e806f10cf07abc2a50588ce54f)（`312-dev`，含 312.25 及高丢包提速修复，并修复 `netcfg/outside_windows.go` 在 `windows/386` 下的结构体对齐与 `netcfg/journal_bsd.go` 在 `freebsd/386` 下的 `int64(tv.Sec)` 转换）。统一换行并还原模块路径后，其余文件与上游相同，另改动 `relay/relay.go`、`relay/streams.go`，新增 [singbox_hooks.go](transport/tsubasa/relay/singbox_hooks.go)，使入站可直接转交流量，无需 TUN 设备。 |
| 构建 | `go.mod` 将 gVisor 列为直接依赖，沿用上游版本。`.golangci.yml` 将引入的 Tsubasa 传输代码排除在 lint 和格式化范围外。同时合入 NekoBox Android 内核所需的 `boxapi`、`nekoutils`、HTTP `del_host` 及 `common/dialer`、`protocol/group/selector.go`、`route/rule/rule_set_local.go` 适配补丁。 |
| 发布工作流 | [构建](.github/workflows/build.yml)按凭据是否可用决定签名步骤，并新增 `Non-Apple` 选项以跳过 iOS / tvOS / macOS（Darwin）构建；[软件包更新](.github/workflows/update-packages.yml)检查部署密钥。[Docker 工作流](.github/workflows/docker.yml)按当前仓库名生成小写的 GHCR 镜像地址。 |

可用 `go test -count=1 ./protocol/cns ./protocol/tsubasa` 复核双栈回退、TCP/UDP 收发、端口范围和双协议集成。NekoBox 的 `tsubasa.15-cns.3` 已同步到此基线，Android 专用补丁及构建脚本保存在同工作区的 `../cns-core-archive/cns.3/`。旧版 `cns.2` 基于 `v1.15.0-alpha.16`。

## Documentation

https://sing-box.sagernet.org

## License

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```