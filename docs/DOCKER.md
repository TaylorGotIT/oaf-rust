# Docker 部署

两种镜像都从 GitHub Container Registry 获取，打 tag 时由 CI 自动发布：

| 镜像 | 用途 | 支持架构 |
|---|---|---|
| `ghcr.io/taylorgotit/oaf-rust-server` | 签名服务端 + 审核控制台 | `linux/amd64`、`linux/arm64` |
| `ghcr.io/taylorgotit/oaf-rust-client` | 网关客户端（抓包 / 识别 / 拦截） | `linux/amd64`、`linux/arm64` |

镜像同时带 `:<version>` 和 `:latest` 两种标签；`docker pull` 会自动选择本机架构。

---

## 0. 自己构建镜像

仓库里有两套 Dockerfile：

| 文件 | 用途 |
|---|---|
| `Dockerfile.server` / `Dockerfile.client` | **从源码构建**（需 Docker 内能联网拉 crates.io） |
| `Dockerfile.{server,client}.prebuilt` | **用预编译二进制**（CI 用，避免 QEMU 里编译 Rust） |

```bash
# 源码构建（本机架构）
docker build -f Dockerfile.server -t oaf-rust-server .

# 预编译方式（多架构）
#   先把 build/amd64/{oafctl,oafsrv} 和 build/arm64/... 放好
docker buildx build -f Dockerfile.server.prebuilt \
  --platform linux/amd64,linux/arm64 -t oaf-rust-server .
```

---

## 1. 服务端

```bash
docker run -d --name oafsrv \
  -p 8700:8700 \
  -v "$PWD/data:/data" \
  -e OAFSRV_SIGN_KEY="" \
  -e OAFSRV_AI_KEY="" \
  ghcr.io/taylorgotit/oaf-rust-server:latest
```

打开 `http://<host>:8700/` 就是审核控制台。

| 变量 | 说明 |
|---|---|
| `OAFSRV_SIGN_KEY` | 64 位 hex HMAC 密钥；空 = 发布不签名 |
| `OAFSRV_AI_KEY` | OpenAI 兼容接口的密钥，用于「AI 分析」「AI 补全图标」 |
| `OAFSRV_AI_ENDPOINT` | 默认 `https://api.deepseek.com/v1/chat/completions` |
| `OAFSRV_AI_MODEL` | 默认 `deepseek-chat` |
| `OAFSRV_AI_CA` / `OAFSRV_AI_INSECURE` | 自签证书场景使用 |

数据目录 `/data` 的内容：

```
base.txt         应用签名库（明文）
pending.txt      已审核待发布（通常为空）
candidates.json  审核台候选（JSON 对象，按 id 索引）
feature.bin      发布出去的加密特征包
manifest.json    当前发布版本 + sha256 (+ 签名)
reports.jsonl    上报原始记录
syncs.jsonl      客户端同步日志
icons*.json      应用图标
```

> 容器以 uid `10001` 运行。宿主机目录需要可写：
> `sudo chown -R 10001:10001 ./data`

---

## 2. 客户端

客户端要抓原始包、必要时走 NFQUEUE 拦截，因此**必须**使用宿主网络栈并授予两个 capability：

```bash
mkdir -p client-data
# 先准备配置（可从 packaging 里的模板复制，或按 docs/CONFIG_FORMAT.md 编写）
docker run --rm -it \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$PWD/client-data:/etc/oaf" \
  -v "$PWD/client-data/records:/var/lib/oaf" \
  ghcr.io/taylorgotit/oaf-rust-client:latest \
  -c /etc/oaf/config.toml run
```

最小配置：

```toml
[global]
interfaces = ["br-lan", "eth0"]        # 需要抓的接口
local_ips = ["192.168.1.1"]            # 设备自身地址，跳过其流量

[server]
url = "http://<server>:8700"
```

常用命令：

```bash
docker exec oafctl oafctl -c /etc/oaf/config.toml status
docker exec oafctl oafctl -c /etc/oaf/config.toml record apps --hours 1
docker exec oafctl oafctl -c /etc/oaf/config.toml feature sync
```

> **注意**：`network_mode: host` 下端口映射无意义，客户端本来也不监听端口。

---

## 3. docker compose

仓库里的 [`docker-compose.yml`](../docker-compose.yml) 把两者串起来：

```bash
mkdir -p client-data
# 放入 client-data/config.toml
docker compose up -d
docker compose logs -f client
```

---

## 4. OpenWrt 场景

OpenWrt 上不建议跑容器，直接用 `.ipk`：

```bash
opkg install oafctl_<version>_x86_64.ipk            # x86_64 软路由
opkg install oafctl_<version>_aarch64_cortex-a53.ipk # ARM64（a53/a72/generic 各一份）
# 编辑 /etc/oaf/config.toml
/etc/init.d/oafctl enable && /etc/init.d/oafctl start
```

`.ipk` 的 `Architecture` 字段必须和路由器一致（用 `opkg print-architecture` 查）。
CI 对 ARM64 会产出三个名字，装的时候选本机匹配的那个；如果都不匹配，
可以直接用 `tar.gz` 里的二进制覆盖 `/usr/bin/oafctl`。

`.ipk` 由 CI 在每次发版时生成，见 release 页面。

---

## 5. 升级

```bash
docker compose pull
docker compose up -d
```

服务端数据在 `/data` 卷里，升级不丢；客户端记录在 `/var/lib/oaf` 卷里。
