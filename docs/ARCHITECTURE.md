# 架构与数据流（ARCHITECTURE）

## 1. 组件

```
┌──────────────────────────────────────────────────────────────┐
│ oafctl（CLI，clap）                                           │
│  config/feature/app/mac/user/whitelist/record/status/...      │
└──────────────────────────────┬───────────────────────────────┘
                               │ 调用
┌──────────────────────────────▼───────────────────────────────┐
│ oaf-core（领域逻辑，纯 Rust，跨平台）                            │
│  config   版本化 config.toml + get/set + 变更辅助函数           │
│  feature  crypto(XTEA-CTR+CRC32) / format / db / (matcher)     │
│  matcher  DPI 匹配（端口/域名/URI/偏移字节）                     │
│  rule     应用/MAC/白名单 裁决                                  │
│  record   流记录(JSONL) + 统计聚合                              │
│  packet   IPv4/IPv6/TCP/UDP/TLS(SNI)/HTTP(Host) 解析           │
│  pcap     pcap 文件读取（无 libpcap）                           │
└──────────────────────────────────────────────────────────────┘
                               │ (Linux 阶段)
┌──────────────────────────────▼───────────────────────────────┐
│ oaf-engine（后续）：NFQUEUE 抓包/裁决 + nftables 编排 + 守护进程  │
└──────────────────────────────────────────────────────────────┘
```

## 2. 数据流

```
feature.bin(加密) ──decrypt──▶ 签名文本 ──parse──▶ FeatureDb(apps + class_names)
                                          │
流量 ──nftables→NFQUEUE──▶ CaptureBackend ──▶ Matcher ──▶ appid ──▶ RuleEngine ──▶ 裁决(ACCEPT/DROP/记录)
                                          │                                        │
                                     (SNI/URI 解析)                            Record/Stat(JSONL 持久化)
oafctl ──读/写──▶ config.toml / 特征库 / 规则 / 记录 ──▶ 输出 table|json|yaml|plain
```

离线分析路径（已实现，跨平台）：

```
pcap 文件 ──PcapReader──▶ 帧 ──packet 解析──▶ MatchContext ──▶ FeatureDb::match_app ──▶ app_verdict ──▶ FlowRecord/Stats
```

## 3. 模块职责

| 模块 | 文件 | 职责 |
|---|---|---|
| model | `model.rs` | Protocol/PortRange/PayloadMatch/Feature/App/Device 类型、类名表 |
| config | `config.rs` | `Config`（schema_version）、load/save、get/set(dot path)、变更辅助、路径解析 |
| crypto | `feature/crypto.rs` | XTEA-CTR 加解密、CRC-32、feature.bin 头 |
| format | `feature/format.rs` | 签名行解析/序列化/校验（自定义格式） |
| db | `feature/db.rs` | FeatureDb 载入（含 `#class` 元数据）、查询、`#class` 兼容、宽解析 |
| matcher | `matcher.rs` | `feature_matches`/`app_matches`/`FeatureDb::match_app` |
| rule | `rule.rs` | `app_verdict`/`mac_blocked`/`domain_whitelisted` |
| record | `record.rs` | FlowRecord、RecordStore(JSONL)、compute_stats |
| packet | `packet.rs` | 以太网/IPv4/IPv6/TCP/UDP/TLS SNI/HTTP Host 解析 |
| pcap | `pcap.rs` | pcap 读取器（linktype 分派） |

## 4. 关键设计决策

- **去 OpenWrt 依赖**：无 UCI/ubus/procd/LuCI；配置统一 `config.toml`；服务用 systemd + 前台运行。
- **去内核模块**：用户态 NFQUEUE（后续）替代 bespoke 内核模块；离线与在线共用同一匹配器。
- **零重型依赖**：无 libpcap、无加密库、无 HTTP 客户端、无终端样式库——保证在裸 GNU/rust-lld 工具链与任意 Linux 上可编译。
- **严格错误上下文**：`thiserror` 的 `OafError` 区分 IO/Crypto/InvalidFeatureDb/InvalidFeature/Config/NotFound/Packet/Invalid。
