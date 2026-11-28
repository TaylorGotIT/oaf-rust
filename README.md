# OAF-Rust

基于 DPI 的应用识别与上网行为管理/家长控制的 **Rust 纯命令行应用**：无 Web UI、无 OpenWrt/UCI 依赖、无定制内核模块，可编译运行于任意 Linux 发行版（核心逻辑跨平台）。

- 许可：**MIT**（完全自有实现，见 [LICENSE](LICENSE)）。

## 特性

- **DPI 应用识别**：端口、域名（TLS SNI / HTTP Host）、URI、偏移字节四类签名匹配，独立于 DNS。
- **自有特征库容器**：XTEA-CTR + CRC-32 混淆容器（XTEA 与 CRC-32 为公开标准算法，密钥为本项目自有）。
- **全命令行操作**：`oafctl` 提供 config / feature / app / mac / user / whitelist / record / status / selfcheck / analyze / run 全部子命令，输出支持 `table|json|yaml|plain`。
- **自定义签名**：`feature custom add/remove/list` 编写自定义应用特征。
- **离线分析**：纯 Rust pcap 解析 + 数据包解析（IPv4/IPv6/TCP/UDP/TLS/HTTP），`feature test --pcap` / `analyze --pcap` 无需 libpcap。
- **无 OpenWrt 依赖**：单一版本化 `config.toml`，服务用 systemd unit + 前台运行，不依赖 UCI/procd/ubus。

## 构建

```bash
cargo build --release
```

Windows 上若使用 GNU 工具链（无 MSVC / MinGW binutils），仓库已内置 `.cargo/config.toml`，用 `rust-lld` 自包含链接，直接 `cargo build` 即可。

## 快速开始

```bash
# 1. 导入一份特征库（明文签名）
oafctl -c /etc/oaf/config.toml feature import examples/feature.txt

# 2. 查看应用
oafctl -c /etc/oaf/config.toml feature list
oafctl -c /etc/oaf/config.toml feature show Facebook

# 3. 配置过滤规则
oafctl -c /etc/oaf/config.toml app block Facebook 2001
oafctl -c /etc/oaf/config.toml app block-class 2
oafctl -c /etc/oaf/config.toml app list

# 4. 设备/用户/白名单
oafctl -c /etc/oaf/config.toml user add aa:bb:cc:dd:ee:ff laptop
oafctl -c /etc/oaf/config.toml whitelist add example.com

# 5. 离线分析抓包
oafctl -c /etc/oaf/config.toml feature test --pcap capture.pcap
oafctl -c /etc/oaf/config.toml analyze --pcap capture.pcap

# 6. 状态与自检
oafctl -c /etc/oaf/config.toml status
oafctl -c /etc/oaf/config.toml selfcheck
```

## 特征库格式

- 加密容器（XTEA-CTR + CRC-32）：见 [docs/FEATURE_DB_FORMAT.md](docs/FEATURE_DB_FORMAT.md)。
- 签名格式：`app <id> <class_id> <name> <proto>:<port>:<host>:<uri>:<payload>[, ...]`。

## 文档

- [docs/PLAN.md](docs/PLAN.md) — 总体规划与技术方案
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 架构与数据流
- [docs/FEATURE_DB_FORMAT.md](docs/FEATURE_DB_FORMAT.md) — 特征库格式规范
- [docs/CONFIG_FORMAT.md](docs/CONFIG_FORMAT.md) — 配置 schema
- [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) — 全命令参考

## 目录结构

```
crates/oaf-core  领域逻辑（特征库、匹配器、规则、记录、pcap/包解析，跨平台）
crates/oafctl    命令行前端（clap）
docs/            规划与格式文档
examples/        示例特征库、自定义签名、示例 pcap
packaging/       systemd 服务单元
```

## 许可

MIT。
