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

启用 **HTTPS（TLS）客户端**：`cargo build --features tls`（需 C 编译器，用于编译 `ring`；建议在 Linux 上构建）。默认构建只支持 `http://`。

HTTPS 选项：`--insecure`（跳过证书校验，仅测试用）、`--ca <ca.pem>`（信任私有 CA；服务端需使用 CA 签发的叶子证书链）。

## 发布物（Linux / OpenWrt / Docker）

每次打 `v*` tag，GitHub Actions 会自动构建并发布（见 [`.github/workflows/release.yml`](.github/workflows/release.yml)）：

| 产物 | 说明 |
|---|---|
| `oafctl_<ver>_x86_64.ipk` | OpenWrt / ImmortalWrt（x86_64） |
| `oafctl_<ver>_aarch64_cortex-a53.ipk` 等 | OpenWrt（ARM64，另含 `cortex-a72` / `aarch64_generic`） |
| `oafctl_<ver>_{x86_64,aarch64}-linux.tar.gz` | 静态 musl 客户端（任意 Linux，无运行时依赖） |
| `oafsrv_<ver>_{x86_64,aarch64}-linux.tar.gz` | 静态 musl 服务端 |
| `SHA256SUMS-<ver>.txt` | 校验和 |
| `ghcr.io/taylorgotit/oaf-rust-server` | 服务端镜像（`linux/amd64` + `linux/arm64`） |
| `ghcr.io/taylorgotit/oaf-rust-client` | 客户端镜像（`linux/amd64` + `linux/arm64`） |

容器用法（含 compose 示例、capability 与网络要求）见 [docs/DOCKER.md](docs/DOCKER.md)。

发布新版本：

```bash
git tag -a v0.4.72 -m "OAF-Rust 0.4.72" && git push origin v0.4.72
```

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

## 特征库回流（report）

从 pcap 中抽取特征库**未识别**的流，输出签名级 JSON，形成「分析 → 补签名 → 再识别」闭环：

```bash
oafctl -c /etc/oaf/config.toml report --pcap capture.pcap --out report.json
```

输出字段：`proto / dport / host / uri_prefix / payload_fingerprint(SHA-256) / count / bytes / first_seen / last_seen`。补签名后再跑一次，对应流即从报告中消失。

## 特征库维护服务器（oafsrv）

`oafsrv` 是纯 Rust 的签名维护服务（标准库实现，无异步运行时），实现「终端回流 → 审核 → 统一下发」闭环：

```bash
# 启动服务器（数据目录 + 监听地址 + 可选签名密钥[64位hex]）
oafsrv ./oafsrv-data 0.0.0.0:8700 <sign-key-hex>

# 终端上报未识别流
oafctl -c /etc/oaf/config.toml report --pcap capture.pcap --server http://<server>:8700

# 服务端 HTTP API
GET  /v1/candidates   查看聚合候选（含建议签名）
POST /v1/approve      审核：候选 → 签名  {"id","appid","class_id","name","feature"}
POST /v1/annotate     回填 AI 建议  {"id","app","class","feature","confidence"}
POST /v1/analyze      服务端批量调 LLM 回填 ai_*（需 OAFSRV_AI_KEY）
POST /v1/publish      发布：加密 + manifest + sha256
GET  /v1/manifest     当前 manifest（version / sha256 / url）
GET  /v1/feature.bin  加密库产物

# 终端同步最新库（验签 → 校验 sha256 → 解密校验 → 原子应用）
oafctl -c /etc/oaf/config.toml feature sync --server http://<server>:8700
```

存储为纯 JSON 文件（`reports.jsonl`、`candidates.json`、`pending.txt`、`base.txt`、`manifest.json`）。

浏览器打开 `http://<server>:8700/` 即为 **Web 审核台**（候选列表 + AI 建议 + 分析/审核/发布按钮，单页内嵌、零依赖）。

### Ubuntu / Debian 部署（systemd）

```bash
# 1. 构建（含 TLS + AI 能力）
cargo build -p oafsrv --release --features tls

# 2. 安装（二进制 + systemd 单元 + env 模板）
sudo sh packaging/install-oafsrv.sh target/release/oafsrv

# 3. 可选配置：AI 密钥 / 签名密钥
sudoedit /etc/oaf-srv.env     # OAFSRV_AI_KEY / OAFSRV_SIGN_KEY
sudo systemctl restart oafsrv
```

`oafsrv` 以 `DynamicUser` 运行，数据在 `/var/lib/oaf-srv`，监听 `:8700`。

免 sudo（用户级 systemd，适合开发/内网）：

```bash
sh packaging/install-oafsrv-user.sh target/release/oafsrv
systemctl --user status oafsrv
# 注销后仍运行： sudo loginctl enable-linger $USER
```

也可前台直接跑：`./target/release/oafsrv ./data 0.0.0.0:8700`。

签名：服务端第三参数传 64 位 hex 密钥后，manifest 带 HMAC-SHA256 签名；终端 `config set global.sign_key <同密钥>` 后 `feature sync` 会验签。

## AI 初判（仅服务端）

AI 能力只在签名服务端提供，CLI 不包含任何 AI 功能。

**服务端全自动**：启动 `oafsrv` 时设置 `OAFSRV_AI_KEY`（可选 `OAFSRV_AI_ENDPOINT`/`OAFSRV_AI_MODEL`/`OAFSRV_AI_CA`/`OAFSRV_AI_INSECURE`），然后：

- `POST /v1/analyze` —— 让服务端对未分析候选批量调 LLM 并回填 `ai_*`；
- 控制台「AI 分析」「AI 补全图标」按钮走同一套服务端逻辑。

## OpenWrt / ImmortalWrt 安装

已在 **ImmortalWrt 23.05.2 x86_64** 上实测：`dist/oafctl_0.4.8_x86_64.ipk`（gzipped-tar 包格式，opkg 直接可装）。完整步骤见 [docs/OPENWRT_INSTALL.md](docs/OPENWRT_INSTALL.md)。

### 安装依赖

| 用途 | 需要安装的包 | 说明 |
|---|---|---|
| 运行 oafctl 本身 | **无** | 静态 musl 二进制，无运行时依赖 |
| 流量观测（AF_PACKET） | 无额外包 | 需 root（`CAP_NET_RAW`） |
| **应用拦截（NFQUEUE）** | `kmod-nfnetlink-queue` | 内核 NFQUEUE 模块（必须） |
| | `iptables-mod-nfqueue` | iptables 用户态扩展（`-j NFQUEUE`） |
| | `iptables-nft` / `nftables` | 建队列规则（多数固件已带） |

```sh
opkg update
opkg install kmod-nfnetlink-queue iptables-mod-nfqueue
```

> ⚠️ 内核模块版本须与固件内核一致（如 `5.15.150-1`），opkg 会自动匹配。
> 部分固件的 `nft` 未编译 `queue` 语句，此时用 `iptables -j NFQUEUE --queue-num N`（依赖上面的 `iptables-mod-nfqueue`）。

### 安装与运行

```bash
opkg install oafctl_0.4.8_x86_64.ipk
oafctl -c /etc/oaf/config.toml status

# 观测模式（默认）：实时抓包 → 应用流量表（不拦）
oafctl -c /etc/oaf/config.toml run &
oafctl -c /etc/oaf/config.toml record stats

# 拦截模式：NFQUEUE 裁决，命中 blocked_apps/blocked_classes 的流会被 DROP
oafctl -c /etc/oaf/config.toml config set global.nfqueue 1
oafctl -c /etc/oaf/config.toml config set appfilter.blocked_apps '[90000]'
iptables -I FORWARD -j NFQUEUE --queue-num 1
/etc/init.d/oafctl restart
```

| 路径 | 说明 |
|---|---|
| `/usr/bin/oafctl` | x86_64 musl 静态二进制（无运行时依赖） |
| `/etc/oaf/config.toml` | 配置（conffile，升级保留） |
| `/etc/init.d/oafctl` | procd 服务（`oafctl run`） |
| `/var/lib/oaf` | 流记录目录 |

自行打包（Linux，含 TLS，需 OpenWrt SDK 的 musl gcc）：

```bash
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=x86_64-openwrt-linux-musl-gcc \
  cargo build -p oafctl --release --target x86_64-unknown-linux-musl --features tls
sh packaging/build-ipk.sh
# 产物：dist/oafctl_<version>_x86_64.ipk
```

> Windows 上可用 `powershell -File packaging/build-ipk.ps1`（无 TLS，因 `ring` 需 C 编译器）。

> 包格式为 **gzipped tar**（内含 `./debian-binary`、`./data.tar.gz`、`./control.tar.gz`），与 ImmortalWrt/OpenWrt 的 opkg 兼容；打包脚本会显式写入 0755/0644 权限位。

## 特征库格式

- 加密容器（XTEA-CTR + CRC-32）：见 [docs/FEATURE_DB_FORMAT.md](docs/FEATURE_DB_FORMAT.md)。
- 签名格式：`app <id> <class_id> <name> <proto>:<port>:<host>:<uri>:<payload>[, ...]`。

## 文档

- [docs/PLAN.md](docs/PLAN.md) — 总体规划与技术方案
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 架构与数据流
- [docs/FEATURE_DB_FORMAT.md](docs/FEATURE_DB_FORMAT.md) — 特征库格式规范
- [docs/CONFIG_FORMAT.md](docs/CONFIG_FORMAT.md) — 配置 schema
- [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) — 全命令参考
- [docs/OPENWRT_INSTALL.md](docs/OPENWRT_INSTALL.md) — OpenWrt 安装依赖与拦截配置

## 目录结构

```
crates/oaf-core  领域逻辑（特征库、匹配器、规则、记录、pcap/包解析，跨平台）
crates/oafctl    命令行前端（clap）
docs/            规划与格式文档
examples/        示例特征库、自定义签名、示例 pcap
packaging/       OpenWrt .ipk 打包脚本 + systemd 服务单元
dist/            构建产物（OpenWrt .ipk）
```

## 许可

MIT。
