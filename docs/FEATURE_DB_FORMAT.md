# 特征库格式规范（FEATURE_DB_FORMAT）

本文档记录 OAF-Rust 自有设计的特征库格式：明文数据库 + 加密容器 + 特征签名。全部为本项目原创设计。

## 1. 加密容器 `feature.bin`

整体布局（小端序，除 magic）：

| 偏移 | 大小 | 字段 | 值 |
|---|---|---|---|
| 0 | 4 | magic | `"OAF1"` = `4f 41 46 31` |
| 4 | 2 | version | `1` |
| 6 | 2 | algorithm | `1` = XTEA-CTR |
| 8 | 8 | plain_len | 明文字节数（u64） |
| 16 | 4 | crc32 | 明文的标准 CRC-32（poly `0xEDB88320`） |
| 20 | 4 | reserved | `0` |
| 24 | 8 | nonce | 计数器模式初值 |
| 32 | plain_len | ciphertext | XTEA-CTR(明文, nonce) |

**XTEA 参数**：32 轮，delta `0x9E3779B9`，密钥为本项目自有（见源码 `KEY`，仅用于混淆，非安全边界）。
CTR 模式：每 8 字节 keystream 块由 `XTEA_encrypt(counter)` 得到，counter 从 nonce 起递增；加解密对称。

校验顺序：magic → version → algorithm → plain_len 与文件长度一致 → CRC-32 匹配。任一失败即拒绝加载。

## 2. 明文数据库

```
version 1.0.0
class 1 Chat
class 2 Game
app 1001 1 Facebook tcp:443:facebook.com:*:*
app 2001 2 ExampleGame udp:9999:game.example.com:*:1=16|3=03
```

- `version <v>`：必需，第一行。
- `class <id> <name>`：定义类显示名（可选）。
- `app <id> <class_id> <name> <fspec>[,<fspec>...]`：应用及其特征。
- `#` 开头为注释，空行忽略。

## 3. 特征签名（feature spec）

```
<proto>:<port>:<host>:<uri>:<payload>
```

| 字段 | 说明 | 约束 |
|---|---|---|
| proto | `tcp` / `udp` | 必填 |
| port | `*`（任意）、单端口、或 `start-end` 区间 | 1..65535 |
| host | 域名子串（HTTPS 走 SNI，HTTP 走 Host，大小写不敏感） | `*` 或**真实域名**（含 `.`、TLD 至少 2 字符，如 `example.com`），≤128，不含空白/`:`/`,`/`*` |
| uri | HTTP 请求路径子串 | `*` 或 ≤256 |
| payload | `offset=hex[|offset=hex...]` 偏移字节匹配 | offset 为 i32（负值从末尾计） |

> **host 不接受裸关键词**（如 `line`、`youtube`）：子串匹配下会误伤 `airline.com` 之类的域名。请写全域名，如 `line.me`、`youtube.com`。也不支持 `*.example.com` 这种通配（匹配是纯子串）。

示例：
```
tcp:443:facebook.com:*:*        # 443 端口 + SNI/Host 含 facebook.com
udp:9999:game.example.com:*:1=16|3=03
```

匹配语义：特征内各非空约束为 **AND**；应用内多特征为 **OR**；host/uri 为**子串**匹配（大小写不敏感）；负 payload offset 从载荷末尾起算。
