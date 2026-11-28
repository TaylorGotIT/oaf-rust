# OAF-Rust 规划文档（PLAN）

## 1. 目标

实现一个基于 DPI 的应用识别与上网行为管理/家长控制的 **Rust 纯命令行应用**，无 Web UI、无 OpenWrt/UCI 依赖、无定制内核模块，可编译运行于任意 Linux 发行版（核心逻辑跨平台）。**全部代码、格式与算法为自有设计，MIT 许可。**

## 2. 优先级

| 优先级 | 内容 |
|---|---|
| P0 | 规划文档、技术方案、可拓展架构 |
| P1 | 功能实现、全命令行操作与显示、测试 |
| P2 | 应用特征库（自有格式、加解密、自定义、更新） |

## 3. 技术方案

- Rust edition 2021，workspace 多 crate。
- `clap`（derive，关默认 features 避免 Windows 终端依赖）、`serde`/`serde_json`/`toml`/`serde_yaml`、`thiserror`/`anyhow`。
- 加密容器：**自有设计**，magic `"OAF1"`、自有密钥、32 字节头；算法采用公开标准的 XTEA（Wheeler & Needham, 1997）与 CRC-32。
- 签名格式：**自有设计** `app <id> <class_id> <name> <proto>:<port>:<host>:<uri>:<payload>[, ...]`。
- 包解析（IPv4/IPv6/TCP/UDP/TLS/HTTP）与 pcap 读取纯 Rust 实现，无 libpcap。

## 4. 可拓展性

1. **去内核模块**：以用户态引擎替代内核模块（Linux 专属），`CaptureBackend` trait 可插拔（AF_PACKET 观测 / NFQUEUE 裁决 / pcap / null）。
2. **单一版本化配置**：`config.toml`（含 `schema_version`），缺失生成默认值，版本不匹配拒绝并提示。
3. **特征库热更新 + 原子替换 + 回滚**：validate → backup → atomic rename，失败回滚。
4. **插件化匹配**：`Matcher` trait + 特征库索引，便于后续加深度 DPI 适配。
5. **严格类型 + 错误上下文**：`thiserror` 枚举，所有 IO/解析失败给出可操作提示。

## 5. 实施步骤与验收

- [x] Rust 工具链（rustup stable；Windows 用 GNU 目标 + rust-lld 自包含链接）。
- [x] workspace 骨架、LICENSE(MIT)、README、`.gitignore`、rustfmt/clippy、`packaging/oafd.service`。
- [x] `oaf-core`：model / config / feature(crypto+format+db) / matcher / rule / record / packet / pcap。
- [x] `oafctl`：config / feature / app / mac / user / whitelist / record / status / selfcheck / analyze / run。
- [x] 测试：单元 + 集成（pcap 端到端识别）+ `cargo fmt --check` + `cargo clippy --all-targets -- -D warnings` 全绿。
- [x] P2 特征库：decrypt/encrypt/validate/import/export/update/custom add|remove|list。
- [x] 样例特征库 + `feature test --pcap` / `analyze --pcap` 离线验证。
- [x] 文档：ARCHITECTURE / FEATURE_DB_FORMAT / CONFIG_FORMAT / CLI_REFERENCE。
- [x] 实时引擎：`CaptureBackend` trait + AF_PACKET 观测（应用流量表）+ NFQUEUE 裁决（真正拦截）+ 自动规则生命周期（`--queue-bypass` fail-open）。
- [x] DNS 关联：`report` 两遍扫描，DNS A/AAAA 补全无 SNI / QUIC 流的 host。
- [x] 服务端 `oafsrv`：审核台 / 特征库 CRUD / 签名发布 / `/v1/report` / AI 分析 / 同步日志 / 每日定时同步；HTTPS 安装脚本 + systemd。
- [x] 客户端：`feature sync`（手动/每日 `sync_at` 自动）。
- [x] 文档补充：OPENWRT_INSTALL（安装依赖 + 拦截配置）。

## 6. 假设与决策

- 许可：MIT。
- 配置默认路径：Linux `/etc/oaf/config.toml`（`XDG_CONFIG_HOME` 可覆盖），Windows `%PROGRAMDATA%\oaf\config.toml`，`-c` 可覆盖；`OAF_CONFIG` 环境变量优先级最高。
- 服务管理：守护进程 12-factor 前台运行，提供 `oafd.service` 参考；不依赖 procd。
- 范围：核心 + CLI + 特征库 + 服务端 + 实时引擎（AF_PACKET 观测 / NFQUEUE 裁决）已交付。Windows 构建无 TLS（`ring` 需 C 编译器），Linux / musl 完整。
