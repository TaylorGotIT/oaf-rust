# OpenWrt / ImmortalWrt 安装指南

本文档说明在 OpenWrt / ImmortalWrt 上安装、配置与运行 `oafctl` 的完整步骤，包括
**流量观测**与**应用拦截（NFQUEUE）**两种模式所需的依赖。

已实测：**ImmortalWrt 23.05.2 x86_64**（内核 5.15.150）。

---

## 1. 安装依赖

`oafctl` 本体是静态 musl 二进制，**没有运行时依赖**。是否需要额外软件包取决于工作模式：

| 用途 | 软件包 | 说明 |
|---|---|---|
| 运行 `oafctl` 本身 | **无** | 静态链接，opkg 装完即可用 |
| 流量观测（AF_PACKET） | 无额外包 | 需 root / `CAP_NET_RAW` |
| **应用拦截（NFQUEUE）** | `kmod-nfnetlink-queue` | 内核 NFQUEUE 模块，**必须** |
| | `iptables-mod-nfqueue` | iptables 用户态扩展 `libxt_NFQUEUE.so`，**必须** |
| | `iptables-nft` 或 `nftables` | 用于建队列规则（固件通常已带） |

```sh
opkg update
opkg install kmod-nfnetlink-queue iptables-mod-nfqueue
modprobe nfnetlink_queue
lsmod | grep nfnetlink_queue
```

> ⚠️ **内核模块版本**必须与固件内核完全一致（如 `5.15.150-1`）。opkg 会自动选匹配版本；
> 若提示内核版本不符，需使用与固件同源的 opkg 源。
>
> ⚠️ 部分固件的 `nft` 编译时**未启用 `queue` 语句**（`nft describe queue` 报语法错误），
> 这类固件请用 `iptables -j NFQUEUE --queue-num N`（依赖 `iptables-mod-nfqueue`）。

---

## 2. 安装 oafctl

```sh
opkg install oafctl_0.4.8_x86_64.ipk
oafctl -c /etc/oaf/config.toml status
oafctl -c /etc/oaf/config.toml feature list
```

安装后的路径：

| 路径 | 说明 |
|---|---|
| `/usr/bin/oafctl` | x86_64 musl 静态二进制 |
| `/etc/oaf/config.toml` | 配置（conffile，`opkg upgrade` 时保留） |
| `/etc/init.d/oafctl` | procd 服务（执行 `oafctl run`） |
| `/etc/oaf/feature.bin` | 特征库（加密容器） |
| `/etc/oaf/custom_feature.cfg` | 自定义特征（明文，可选） |
| `/var/lib/oaf/records.jsonl` | 流记录（应用流量表数据源） |

---

## 3. 配置特征库

```sh
# 方式一：从签名服务器同步（推荐）
oafctl -c /etc/oaf/config.toml config set server.url http://<server>:8700
oafctl -c /etc/oaf/config.toml feature sync

# 方式二：导入本地明文特征库
oafctl -c /etc/oaf/config.toml feature import feature.txt
```

---

## 4. 观测模式（AF_PACKET，不拦包）

默认模式：`global.nfqueue = 0`。守护进程实时抓包 → 分类 → 写流记录，产出**应用流量表**。

```sh
oafctl -c /etc/oaf/config.toml run &
# 或由 init 脚本启动：
/etc/init.d/oafctl start

# 查看实时应用流量表
oafctl -c /etc/oaf/config.toml record stats
oafctl -c /etc/oaf/config.toml record list
```

可指定接口（默认全部）：`oafctl config set global.interfaces '["br-lan"]'`。

### 自动上报未识别流（填充审核台）

守护进程会每 `global.report_interval_secs` 秒（默认 300）把**未识别**的应用流
（有 SNI/域名的，或目标端口 ≤1024 的服务流）上报到 `server.url` 的 `/v1/report`，
服务端审核台（`/v1/candidates`）就会出现候选。需要先在设备上配置服务器地址：

```sh
oafctl config set server.url http://<服务器>:8700
oafctl config set global.report_interval_secs 300
```

> AF_PACKET 是**被动**抓包，不会阻断任何流量；崩溃只影响进程，不影响网络。

---

## 5. 拦截模式（NFQUEUE，真正禁用应用）

### 5.1 配置

```sh
# 开启 NFQUEUE 裁决（队列号 1；0 = 观测模式）
oafctl -c /etc/oaf/config.toml config set global.nfqueue 1

# 阻断某个应用（示例：appid 90000）或整个分类
oafctl -c /etc/oaf/config.toml config set appfilter.blocked_apps '[90000]'
oafctl -c /etc/oaf/config.toml config set appfilter.blocked_classes '[9]'
```

### 5.2 下发队列规则

**默认自动下发**：`global.auto_rule = true`（默认）时，`oafctl run` 启动会自动执行

```sh
iptables -I <nfqueue_chain> -j NFQUEUE --queue-num <nfqueue> --queue-bypass
```

（`nfqueue_chain` 默认 `FORWARD`），并在收到 SIGTERM/SIGINT 退出时自动删除。
`--queue-bypass` 让**没有用户态监听者时包直接放行**（fail-open），避免守护进程异常退出时断网。

需要更精细的规则（只拦某网段/端口）时，把 `auto_rule` 设为 `false`，手动下发：

```sh
# 拦截所有转发流量（局域网设备出网）
iptables -I FORWARD -j NFQUEUE --queue-num 1

# 或只拦某个设备的全部流量
iptables -I FORWARD -s 192.168.1.100 -j NFQUEUE --queue-num 1

# 或只拦特定端口（示例：443）
iptables -I FORWARD -p tcp --dport 443 -j NFQUEUE --queue-num 1
```

nftables 固件（若 `nft` 支持 `queue`）：

```sh
nft add table inet oaf
nft add chain inet oaf forward '{ type filter hook forward priority 0; }'
nft add rule inet oaf forward tcp dport 443 queue num 1
```

### 5.3 启动并验证

```sh
/etc/init.d/oafctl restart

# 确认队列已绑定（应出现一行：queue号  pid ...）
cat /proc/net/netfilter/nfnetlink_queue

# 验证：被阻断的应用应失败，其它应用正常
wget -q -O /dev/null -T 5 https://<被阻断域名>/ ; echo "exit=$?"   # 非 0
wget -q -O /dev/null -T 5 https://www.baidu.com/ ; echo "exit=$?"   # 0

# 查看拦截统计
oafctl -c /etc/oaf/config.toml record stats
```

日志（`logread | grep oafd`）会打印：

```
oafd: nfqueue engine on queue 1 (N apps, appfilter=true)
oafd: nfqueue dropped N packets so far
```

### 5.4 撤销拦截

```sh
iptables -D FORWARD -j NFQUEUE --queue-num 1
oafctl -c /etc/oaf/config.toml config set global.nfqueue 0
/etc/init.d/oafctl restart
```

---

## 6. 服务管理

```sh
/etc/init.d/oafctl enable     # 开机自启
/etc/init.d/oafctl start
/etc/init.d/oafctl restart
/etc/init.d/oafctl stop
```

`oafctl run` 是前台进程，由 procd 托管；`nfqueue=0` 时运行抓包线程，`nfqueue>0` 时运行
NFQUEUE 裁决线程，两者都同时保留每日特征库自动同步（`server.sync_at`）。

---

## 7. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `nfq bind failed` / 队列未绑定 | 未装 `kmod-nfnetlink-queue`；或 `modprobe nfnetlink_queue` 失败（内核版本不符） |
| `iptables: unknown option "--queue-num"` | 缺 `iptables-mod-nfqueue`（`libxt_NFQUEUE.so`），装上即可 |
| `nft: syntax error ... queue` | 固件 `nft` 未编译 `queue`，改用 `iptables -j NFQUEUE` |
| 抓包报 `Operation not permitted` | 非 root 运行（需 `CAP_NET_RAW`） |
| 所有流量被卡住/断网 | NFQUEUE 规则已下但引擎未运行；先启动服务，或先删规则再排障 |
| 流量表为空 | 服务未运行、或特征库为空；`status` 查看 `feature_db` 与 `records` |
| 特征库报「裸关键词」错误 | 旧特征库含不合规 host；用 `feature sync`/`feature import` 换成合法库 |

---

## 8. 卸载

```sh
opkg remove oafctl
# 清理残留（按需）
# rm -rf /var/lib/oaf /etc/oaf
```
