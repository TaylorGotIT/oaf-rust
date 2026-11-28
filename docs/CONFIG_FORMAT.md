# 配置格式（CONFIG_FORMAT）

单一版本化 TOML 配置文件，替代 OpenWrt 的 UCI 文件。默认路径见下；`-c/--config` 或环境变量 `OAF_CONFIG` 可覆盖。

默认路径：
- Linux：`/etc/oaf/config.toml`（或 `$XDG_CONFIG_HOME/oaf/config.toml`）
- Windows：`%PROGRAMDATA%\oaf\config.toml`
- 兜底：`$HOME/.config/oaf/config.toml`

## schema

```toml
schema_version = 1

[global]
interfaces = []        # 引擎绑定接口（空 = 全部）
tcp_rst = true         # 丢弃已建连接时发送 TCP RST
sign_key = ""          # 特征库签名密钥（64 位 hex）
nfqueue = 0            # NFQUEUE 队列号：0=仅观测(AF_PACKET)，>0=NFQUEUE 拦截
auto_rule = true       # 启动时自动下发 iptables 规则、退出时删除
nfqueue_chain = "FORWARD"  # 自动规则的 iptables 链
report_interval_secs = 300 # 未识别流上报服务端的间隔（秒）

[appfilter]
enable = true
blocked_apps = []      # 阻断的应用 appid
blocked_classes = []   # 阻断的类别 class_id

[macfilter]
enable = true
blocked_macs = []      # 阻断的 MAC（大写冒号分隔）

[record]
enable = true
record_time = 3
app_valid_time = 3
history_data_size = 10
data_path = "/var/lib/oaf"   # 流记录目录

[server]                     # 签名服务器 + 自动同步
url = ""                     # 例如 "http://192.168.75.14:8700"；留空则关闭自动同步
auto_sync = true             # oafctl run 时是否自动同步
sync_at = "02:00"            # 每天本地时间几点同步（HH:MM，本地时区）

whitelist_domains = []  # 豁免域名列表
devices = []            # [{mac, name, user_id}]
```

## 规则

- `schema_version`：不匹配时拒绝加载并提示迁移（`0` 视为无版本，兼容手工创建）。
- 缺字段由 `serde(default)` 补默认值；`Config::default()` 提供全部默认。
- 保存为原子替换（写 `.tmp` 后 `rename`）。

## 命令行读写

- `oafctl config show`：输出整份配置。
- `oafctl config get <key>`：点路径读取，如 `appfilter.enable`、`devices.0.name`。
- `oafctl config set <key> <value>`：`value` 为 JSON 字面量（解析失败则按字符串处理），如
  `oafctl config set appfilter.enable false`、`oafctl config set global.interfaces '["eth0"]'`。

其余高频变更（`app block`、`mac block`、`user add`、`whitelist add` 等）由对应子命令直接更新本文件。
