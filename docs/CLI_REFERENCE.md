# 命令行参考（CLI_REFERENCE）

全局选项：

```
-c, --config <PATH>   配置文件路径
-d, --db <PATH>       特征库路径（默认 <config-dir>/feature.bin）
    --output <FMT>    输出格式 table|json|yaml|plain（默认 table）
    --no-color        禁用 ANSI 输出
-v, --verbose         详细日志（预留）
-h, --help            帮助
-V, --version         版本
```

## config

| 命令 | 说明 |
|---|---|
| `config show` | 显示整份配置 |
| `config get <key>` | 读取字段（点路径） |
| `config set <key> <value>` | 设置字段（value 为 JSON 字面量） |

## feature

| 命令 | 说明 |
|---|---|
| `feature list [--class N] [--search S]` | 列出应用 |
| `feature show <id\|name>` | 显示单个应用及其特征 |
| `feature decrypt --input F --out F` | 解密 feature.bin → 明文 |
| `feature encrypt --input F --out F [--nonce HEX]` | 加密明文 → feature.bin |
| `feature validate <file>` | 校验明文或加密库 |
| `feature import <file>` | 导入明文库到活动 feature.bin（自动加密+备份） |
| `feature export [--out F]` | 导出活动库为明文 |
| `feature update --url URL` | 下载、校验、原子应用（仅 http://） |
| `feature sync --server URL` | 从签名服务器拉 manifest → 验签(HMAC) → 校验 sha256 → 解密 → 原子应用 |
| `feature custom list` | 列出自定义签名 |
| `feature custom add <class_id> <name> <FEATURE>...` | 添加自定义应用（自动分配 appid） |
| `feature custom remove <appid>` | 删除自定义应用 |
| `feature test --pcap F [--top N]` | 用 pcap 测试匹配器 |

## app / mac / user / whitelist / record

| 命令 | 说明 |
|---|---|
| `app enable\|disable` | 开关应用过滤 |
| `app list` | 列出阻断规则 |
| `app block <id\|name>...` / `unblock` | 阻断/解禁应用 |
| `app block-class <id>...` / `unblock-class` | 阻断/解禁类别 |
| `mac list` | 设备与阻断 MAC |
| `mac add <mac> [--name N] [--user-id U]` / `remove <mac>` | 设备管理 |
| `mac block <mac>` / `unblock <mac>` | MAC 阻断 |
| `user list\|add\|remove\|show\|bind` | 用户/设备管理 |
| `whitelist list\|add <d>\|remove <d>\|clear` | 域名白名单 |
| `record list [--app N] [--mac M] [--since S]` | 流记录 |
| `record stats` | 聚合统计 |
| `record clear` | 清空记录 |

## status / selfcheck / analyze / run

| 命令 | 说明 |
|---|---|
| `status` | 配置+特征库+统计摘要 |
| `selfcheck` | 环境与依赖自检 |
| `analyze --pcap F [--write]` | 离线匹配+裁决+统计（`--write` 落盘记录） |
| `report --pcap F [--min-count N] [--top N] [--out F]` | 导出未识别流特征（签名级 JSON，供特征库回流） |
| `run --pcap F` | 离线回放；无参时常驻守护进程（实时 NFQUEUE 引擎需 Linux） |

## report（特征库回流闭环）

```bash
oafctl -c /etc/oaf/config.toml report --pcap capture.pcap
oafctl -c /etc/oaf/config.toml report --pcap capture.pcap --min-count 3 --top 50 --out report.json
oafctl -c /etc/oaf/config.toml report --pcap capture.pcap --server http://<server>:8700   # 上传
```

从 pcap 中抽取**未被特征库识别**的流，聚合为签名级特征并输出 JSON（`schema: 1`）：

```json
{
  "schema": 1, "generated_at": 1795860951, "db_version": "1.0.0", "app_count": 7,
  "flows": [
    { "proto": "tcp", "dport": 443, "host": "example.com", "uri_prefix": "/api/login",
      "payload_fingerprint": "d8a5b6…", "count": 1, "bytes": 46,
      "first_seen": 0, "last_seen": 0 }
  ]
}
```

用途：把「未识别流量 → 补签名 → 再识别」串成闭环；补上签名后再次运行，对应流即从报告中消失。后续 P1 可将该 JSON 上传到统一的特征库维护服务器。

## 输出示例

```bash
$ oafctl -c /etc/oaf/config.toml feature list
appid  class     class_id  features  name
-----  --------  --------  --------  ------------
1001   Chat      1         1         Facebook
1002   Chat      1         1         Whatsapp

$ oafctl -c /etc/oaf/config.toml --output json feature show Facebook
{ "appid": 1001, "name": "Facebook", "class": "Chat", ... }
```
