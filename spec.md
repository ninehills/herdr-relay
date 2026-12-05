# Herdr Relay (`herdr-relay`) 功能与协议规范

## 1. 概述与目标

`herdr-relay` 是 [`herdr-core`](https://github.com/herdrdev/herdr-core)（`hc`）的独立外挂 WSS 中继工具，用于解决被控机位于 NAT 或防火墙后、无公网 IP 无法通过 SSH 直连的问题。

本规范采用**纯外挂架构**（不修改 `herdr-core` 源码，通过 `hc machine add --via` 接入），支持 **M 个 Relay × N 个 Controller** 并发远程控制，核心设计原则如下：

1. **不信任 Relay（端到端加密，E2EE）**：Relay 仅负责密文帧路由转发，无法窃听终端内容、环境变量或文件，也无法在配对期或重连期伪造被控机或控制端身份。
2. **零配置自签名 TLS 与 SPKI 指纹绑定**：Relay 首次启动自动生成 ECDSA P-256 自签名证书（支持裸 IP），客户端通过完整 256-bit SPKI SHA-256 指纹校验 Relay，无需域名与公共 CA。
3. **极简固定 AccessToken 授权**：Relay 仅维护一个固定 `access_token`，且**仅用于被控机（Host）注册 Control WS** 以防公网 Open Relay 滥用；配对与数据流阶段均不需要该 Token。
4. **单字符串一次性配对**：生成由紧凑 JSON 经 Base62 编码的配对字符串，控制端凭该字符串在有效期内一键完成 Relay 连接与 Host 端到端绑定，配对码严格使用一次即失效。
5. **独立凭证存储**：所有本地密钥与绑定凭证统一保存在 `$XDG_CONFIG_HOME/herdr-relay/` 下，命令行与 `hc` 配置中不出现明文密钥。

### 非目标（Out of Scope）

- 不内置 `herdr-core` 源码级集成（无 `hc relay` 子命令）。
- 本规范 V1 不包含 `herdr-app` 桌面端 Mod 插件规范（后续可基于本规范的 `--json` CLI 封装）。

---

## 2. 安全模型与信任边界

### 2.1 威胁模型

| 角色 | 信任假设 | 能力与限制 |
| :--- | :--- | :--- |
| **Host（被控机）** | 受信任 | 持有本机静态身份密钥；拥有最终访问裁决权与即时本地吊销权。 |
| **Controller（控制端）** | 已配对且未吊销时受信任 | 通过 E2EE 认证后，拥有 Host 上对应 OS 用户下 `hc` 的完整终端与文件操作权限（与 `herdr-core` SSH 模式信任边界一致）。 |
| **Relay（中继服务端）** | **不受信任**（假设可能被窃听、篡改或完全攻破） | 仅可见连接元数据（来源 IP、`host_id`、`client_id`、流量大小与时序）；无法解密通信内容、无法伪造未持有私钥的 Host/Client、无法在配对窗口期抢注恶意 Client。 |

### 2.2 密码学原语与密钥体系

- **TLS 传输层（Host/Controller ↔ Relay）**：TLS 1.3 + 自签名 ECDSA P-256 证书，SPKI SHA-256 完整 256-bit 指纹校验（64 位小写 Hex）。
- **Host 身份认证（Host → Relay）**：Ed25519 密钥对 `(host_auth_sk, host_auth_pk)`。`host_id` 定义为 `h_` + `hex(SHA-256("herdr-relay-host-id-v1" || host_auth_pk)[0..16])`（128-bit 熵）。同一 `access_token` 下的多台 Host 之间不可互相伪造或抢占 `host_id`。
- **端到端加密层（Controller ↔ Host）**：基于 Noise Protocol Framework（Curve25519 + ChaCha20-Poly1305 + SHA-256）：
  - **首次配对**：`Noise_IKpsk1_25519_ChaChaPoly_SHA256`。使用 Host 静态 X25519 公钥 `hpk`、Controller 新生成的静态 X25519 密钥对 `(csk, cpk)`，以及仅由 Host 本地生成并经配对字符串带外传递的 32 字节一次性 `psk`。
  - **常规数据流**：`Noise_IK_25519_ChaChaPoly_SHA256`（1-RTT 握手，双向静态公钥认证 + 临时密钥前向安全）。Host 验证远端静态公钥 `rs == authorized[client_id].cpk`，并延迟至收到首个合法加密 `OPEN` 帧后才启动本地子进程，防止恶意 Relay 重放握手 Msg 1 触发本地资源消耗。

### 2.3 TLS 证书生命周期与校验策略

1. **服务端证书管理**：
   - 未传入 `--tls-cert` / `--tls-key` 时，`herdr-relay serve` 在状态目录 `tls/` 下自动生成 ECDSA P-256 证书（`cert.pem` 与 `key.pem`，目录权限 `0700`，私钥 `0600`，默认有效期 10 年），并在启动日志打印完整 64 位小写 Hex SPKI SHA-256 指纹。
   - 证书临近过期时，使用**同一私钥**重签新证书，保持 SPKI SHA-256 指纹不变，避免客户端断连。
   - 若部署在 Nginx/Caddy/Cloudflare 等反向代理后由反代终结 TLS，可启用 `--no-tls`（仅允许绑定 `127.0.0.1` / `::1`，并自动读取 `X-Forwarded-For` 用于限流）。
2. **被控机（Host）校验策略（类 SSH `known_hosts` 模式）**：
   - 服务端证书通过系统 WebPKI 校验时直接连接（本地记录 `fp: ""`）。
   - 服务端为自签名证书且**尚未记录**在 `relays.json` 中时：交互终端打印完整 64 位 SPKI SHA-256 指纹，提示用户与 `herdr-relay serve` 启动日志核对后输入 `y` 信任（默认 `N`）；非交互终端直接拒绝。确认后将该指纹锁定写入 `relays.json`。
   - 服务端证书**已锁定**在 `relays.json` 中时：后续重连严格比对完整 64 位 SPKI SHA-256；若指纹变更立即阻断并告警。
3. **控制端（Controller）校验策略**：
   - `herdr-relay connect add` 与 `herdr-relay connect dial` 直接使用配对字符串及本地 `bindings/<binding_id>.json` 中携带的 `fp`：非空时严格校验完整 64 位 SPKI SHA-256（不交互提示、不降级）；为空时走系统 WebPKI 校验（失败直接报错）。
   - 所有校验均要求完整 256-bit（64 位小写 Hex），严禁接受截断指纹；仅终端展示视图可缩略显示。

---

## 3. 一次性 Base62 配对字符串规范

### 3.1 生成方式与防篡改保证

1. Host 执行 `herdr-relay host login` 时，向 Relay 申请一个一次性路由 `code`（128-bit 随机数，Base64URL 无填充编码），Relay 在内存中记录该 `code`（固定有效期 10 分钟 / 600s，严格单次消费）并返回 `{ code, code_hash, exp }`。
2. Host 直接从本地已验证的 TLS 连接中提取 Relay 的 `url` 与 SPKI 指纹 `fp`（不信任 Relay 上报的地址或指纹），在本地生成 32 字节一次性 `psk`（**永不发送给 Relay**），与自身静态公钥 `hpk`、主机名一起拼装为紧凑 UTF-8 JSON：

```json
{
  "v": 1,
  "url": "wss://203.0.113.10:8787",
  "fp": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "code": "k9m4p2xq8w3r7v1n5b6c2d",
  "hpk": "base64url-32bytes-host-x25519-pubkey",
  "psk": "base64url-32bytes-one-time-noise-psk",
  "host": "devbox",
  "exp": 1796380000
}
```

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `v` | integer | 协议版本，固定为 `1`。 |
| `url` | string | Relay WSS 地址（不含 `#fragment`，符合 RFC 6455）。 |
| `fp` | string | Relay 证书完整 64 位小写 Hex SPKI SHA-256 指纹；若为空字符串 `""` 则表示使用系统 WebPKI 校验域名证书。 |
| `code` | string | Relay 签发的一次性路由配对码（使用一次即失效）。 |
| `hpk` | string | Host 静态 X25519 公钥（Base64URL 无填充，32 字节）。 |
| `psk` | string | Host 本地一次性 Noise PSK（Base64URL 无填充，32 字节，Relay 不可见）。 |
| `host` | string | 建议的本地机器显示名称（Host 主机名）。 |
| `exp` | integer | Unix 秒级过期时间戳。 |

3. Host 将上述紧凑 JSON 字节串按大端无符号整数编码为纯 **Base62** 字符串（字母表：`0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz`）。输出不包含任何 Shell 特殊字符，可直接双击复制传入 `herdr-relay connect add`。

> **安全说明**：因为 `hpk` 与 `psk` 由 Host 本地写入且 `psk` 不经过 Relay，即使 Relay 被攻破，也无法替换 `hpk` 实施中间人攻击，也无法在 `code` 有效期内抢先冒充控制端完成配对。

---

## 4. Relay 传输协议规范（Wire Protocol v1）

所有通信均基于 WSS，按功能划分为四个端点：

| 端点 | 发起方 | 鉴权方式 | 用途 |
| :--- | :--- | :--- | :--- |
| `/v1/host/control` | Host | 固定 `access_token` + Ed25519 挑战签名 | Host 注册、保活、签发 `code`、接收 `OpenStream`、吊销与状态对账 |
| `/v1/pair` | Controller | 一次性 `code`（无需 `access_token`） | 单次配对兑换与 `Noise_IKpsk1` 首次 E2EE 绑定 |
| `/v1/client/stream` | Controller | `(host_id, client_id, reconnect_token)`（无需 `access_token`） | 建立日常数据流通道 |
| `/v1/host/stream/{stream_id}` | Host | 一次性 `host_stream_token`（无需 `access_token`） | Host 回连 Relay 承接配对流或数据流 |

### 4.1 控制面流程（`/v1/host/control`，Text JSON 帧）

1. **挑战-应答注册**：
   - Relay 接受连接后下发：`{ "type": "challenge", "nonce": "<32-byte-b64url>" }`。
   - Host 回复：`{ "type": "register", "access_token": "...", "host_id": "h_...", "host_auth_pk": "<32-byte-b64url>", "sig": "<ed25519-sig-b64url>", "host_name": "devbox" }`（`host_name` 为可选字段，Host 上报当前有效主机名）。
   - 签名原文为：`"herdr-relay-host-v1" || nonce || host_id`。
   - Relay 校验 `access_token` 有效、`host_id` 与 `host_auth_pk` 推导一致且签名通过；若 `host_name` 合法且与已存值不同则更新并持久化至 `state.json`；若同一 `host_id` 已有旧 Control WS，**替换旧 Control WS 但不中断已建立的数据面 Stream WS**。
   - Relay 回复：`{ "type": "registered" }`。
2. **重连状态对账（Offline Revocation Sync）**：
   - 注册成功后，Host 立即发送：`{ "type": "reconcile", "active_client_ids": ["c_...", ...] }`。
   - Relay 自动清除该 `host_id` 下不在 `active_client_ids` 中的历史绑定记录，并通过 `{ "type": "reconciled", "active_client_ids": [...], "revoked_client_ids": [...], "missing_client_ids": [...] }` 回传服务端当前认知集合；Host 据此将已被控制端移除或因 Relay `state.json` 丢失而失效的本地客户端标记为 `unregistered`。
3. **其他控制面消息**：
   - `issue_code`（Host → Relay）：`{ "type": "issue_code" }` → Relay 返回 `{ "type": "code_issued", "code": "...", "code_hash": "<64-hex>", "exp": 1796380000 }`。
   - `open_stream`（Relay → Host）：`{ "type": "open_stream", "stream_id": "<128-bit-hex>", "host_stream_token": "<128-bit-b64url>", "kind": "pair" | "data", "client_id": "c_...", "code_hash": "<仅 pair 时>" }`。
   - `pair_commit`（Host → Relay）：`{ "type": "pair_commit", "client_id": "c_..." }` → Relay 持久化记录并回复 `{ "type": "pair_committed", "client_id": "c_...", "changed": true|false }`。
   - `probe_liveness`（Relay → Host）：当客户端建流等待 `open_stream` 超过 `stream_timeout` 时下发 `{ "type": "probe_liveness" }`，触发 Host Control WS 即时发送心跳探测，加快黑洞断连收敛。
   - `rename_host`（Host → Relay）：`{ "type": "rename_host", "host_name": "<NEW_NAME>" }` → Relay 更新并持久化 `host_name` 后广播 `{ "type": "host_renamed", "host_name": "<NEW_NAME>" }`（离线重命名则在下次 `register` 时同步）。
   - `replaced`（Relay → Host 旧 Control WS）：同一 `host_id` 建立新 Control WS 后，旧控制流收到 `{ "type": "replaced" }` 并退出。
   - `revoke_client`（Host → Relay）：`{ "type": "revoke_client", "client_id": "c_..." }`，通知 Relay 立即删除凭证并关闭对应活跃流。
   - `revoke_all_codes`（Host → Relay）：`{ "type": "revoke_all_codes" }`，作废该 Host 下所有未使用的配对码。

### 4.2 一次性配对流程（`/v1/pair`）

```text
Controller                          Relay (Untrusted)                       Host Daemon
    |                                       |                                    |
    |-- 1. WSS /v1/pair (pin fp) ---------->|                                    |
    |-- 2. Text: {type:"pair", code} ------>|                                    |
    |                                       |-- 原子销毁 code; 分配临时 client_id,|
    |                                       |   reconnect_token (30s 未提交回收)  |
    |<-- 3. Text: {type:"pair_ready",       |-- 4. Control: open_stream(pair) -->|
    |        host_id, client_id,            |                                    |-- 校验本地 pending psk
    |        reconnect_token} --------------|                                    |
    |                                       |<-- 5. WSS /v1/host/stream/{id} ----|
    |                                       |       (携带 host_stream_token)     |
    |=============== 6. Relay 透明桥接 Binary Frame (E2EE 开始) =================|
    |-- Noise_IKpsk1 Msg1 (含 client_id, client_name) -------------------------->|
    |                                       |           校验 psk 与 client_id,   |
    |                                       |           销毁 psk, 绑定 cpk       |
    |<-- Noise_IKpsk1 Msg2 (含 host_name) ---------------------------------------|
    |-- 加密帧 PAIR_ACK --------------------------------------------------------->|
    |<-- 加密帧 PAIR_COMMITTED ----------------------------------------------------|
    |   保存 bindings/<id>.json             |<-- 7. Control: pair_commit --------|
    |   执行 hc machine add --via ...       |   持久化 (host_id, client_id, hash)|
    |   (hc add 失败则先恢复原绑定再回滚)   |--> Control: pair_committed --------|
```

- **单次并发原子性**：Relay 收到 `/v1/pair` 时在临界区内原子移除 `code`，多个并发请求至多 1 个进入配对流，其余立即返回 `code_invalid`。
- **防恶意 Relay 抢注**：若 Relay 擅自消费 `code` 发起 `open_stream(pair)`，因无 `psk`，`Noise_IKpsk1` Msg 1 在 Host 解密失败；Host 立即销毁 `psk`、拒绝绑定并发送 `revoke_client`。
- **限流**：`/v1/pair` 同时施加**按来源 IP 限流**（如 10 次/分钟）与**按 `host_id` / 全局失败限流**，单 Host 最多允许 10 个并发 pending `code`。

### 4.3 日常数据流与 E2EE 分帧协议（`/v1/client/stream`）

1. **建流握手**：
   - Controller 连接 `/v1/client/stream`（严格校验 `relay_fp`），发送 Text 帧 `{ "type": "auth", "host_id": "...", "client_id": "...", "reconnect_token": "..." }`。
   - Relay 校验 `SHA-256(reconnect_token)` 匹配后，向 Host 发送 `open_stream(data)`；若 Host 离线直接返回 `host_offline`，若 Host 10 秒内未回连 `/v1/host/stream/{stream_id}` 则返回 `stream_timeout`。
   - Relay 返回 `{ "type": "ready" }` 并进入 Binary Frame 透传模式。
2. **E2EE 握手与防重放**：
   - Controller 与 Host 执行 `Noise_IK_25519_ChaChaPoly_SHA256`（1-RTT）。
   - Host 校验 `rs == authorized[client_id].cpk`，不匹配或已吊销则立即关闭流。
   - 握手完成后，Controller 发送首个加密传输帧 `OPEN`；Host 解密校验通过后才在本地派生执行进程。
3. **E2EE 内部子帧与分片（解决 16 MiB 溢出与 `stderr` 隔离）**：
   - Noise 传输层单条密文消息上限为 65,535 字节。所有数据按**最大 32 KiB 明文分片**封装为 `[sub_type: u8][payload]`，每个 Noise 密文包对应一个 WebSocket Binary Frame。
   - 由此透明承载 `herdr-core` 字节流（包括 Plain Mode 与最大 `16 MiB + 9 B` 的 Framed Mode 帧），不会触发 WebSocket 帧超长断连。

| `sub_type` | 方向 | 负载格式 | 语义 |
| :--- | :--- | :--- | :--- |
| `0x01` `OPEN` | Client → Host | UTF-8 JSON `{"cmd": "..."}` | 启动远端会话；`cmd` 为 `hc --via` 传入的 shell 命令（为空时默认执行 `hc connect`） |
| `0x02` `STDIN` | Client → Host | 原始字节（≤ 32 KiB） | 写入远端进程 `stdin` |
| `0x03` `STDOUT` | Host → Client | 原始字节（≤ 32 KiB） | 读取远端进程 `stdout` |
| `0x04` `STDERR` | Host → Client | 原始字节（≤ 32 KiB） | 读取远端进程 `stderr`（不污染 `stdout` 协议流） |
| `0x05` `EOF_STDIN` | Client → Host | 空 | 半关闭远端进程 `stdin` |
| `0x06` `EXIT` | Host → Client | `i32` 小端序（4 字节） | 远端进程退出码（被信号终止时为 `-1`），随后关闭流 |
| `0x07` `ERROR` | Host → Client | UTF-8 JSON `{"code","message"}` | Host 侧拒绝或启动失败 |
| `0x08` `PAIR_ACK` | Client → Host | 空 | 仅配对流使用，确认绑定完成 |
| `0x09` `UNBIND` | Client → Host | 空 | Control 端 `connect rm` 时尽力通知 Host 注销绑定 |
| `0x0a` `PAIR_COMMITTED` | Host → Client | 空 | Host 完成 `pair_commit` 落盘后通知 Controller 写入本地绑定 |
| `0x0b` `HOST_META` | Host → Client | UTF-8 JSON `{"host_name": "..."}` | 推送 Host 当前有效主机名（建流初始与在线 `host rename` 时发送），Controller 静默更新本地 `BindingFile.host_name` |

### 4.4 背压、心跳与标准错误码

- **背压与帧限额**：Relay 强制单 WebSocket Binary Frame 上限为 `128 KiB`，每个 Stream 双向转发通道缓冲区上限为 `512 KiB`；下游阻塞时暂停上游读取，避免慢消费者引发内存膨胀。`dial` 与 `session` 将 `Ping`/`Pong` 控制帧与 `Binary` 数据帧分离并在写任务中优先调度控制帧。
- **心跳保活与环境变量覆盖**：Control WS 与 Stream WS 均启用 WebSocket `Ping`/`Pong`（默认 `ping_interval=15s`、`pong_timeout=10s`、`stream_timeout=10s`、`ipc_timeout=20s`；任一方向接收到有效 `Binary` 数据帧同样刷新对端活跃计时，下游背压暂停读流时定期发送非请求 RFC 6455 `Pong` 保活）；Host Control WS 断线后按指数退避加抖动重连（初始 `1s`，上限 `15s`）。支持通过 `HERDR_RELAY_PING_INTERVAL_MS`、`HERDR_RELAY_PONG_TIMEOUT_MS`、`HERDR_RELAY_RECONNECT_INITIAL_MS`、`HERDR_RELAY_RECONNECT_MAX_MS`、`HERDR_RELAY_STREAM_TIMEOUT_MS` 调整超时窗口。
- **WebSocket Close Code 与标准错误码**：自定义关闭码 `4001`（`auth_failed`）、`4003`（`client_revoked`）、`4009`（`host_offline`）经由 Relay 透传给 Controller；`connect dial` 仅在收到 `4001`/`4003` 或认证子帧错误时输出 `Permission denied (publickey)`。标准错误码：`auth_failed`、`code_invalid`、`code_expired`、`rate_limited`、`client_revoked`、`host_offline`、`stream_timeout`、`version_mismatch`、`limit_exceeded`。

---

## 5. 纯外挂模式与 `herdr-core` 集成规范

### 5.1 本地文件、凭证与日志存储

Linux / macOS 默认配置目录为 `${XDG_CONFIG_HOME:-~/.config}/herdr-relay/`。目录权限严格设为 `0700`，所有 JSON 凭证文件权限设为 `0600` 并通过临时文件 `rename` 原子写入：

```text
$XDG_CONFIG_HOME/herdr-relay/
├── host.json                   # Host 身份密钥 (host_auth_sk/pk, host_noise_sk/pk) 与可选持久化 host_name
├── relays.json                 # Host 已登录的 Relay 池（以 relay_url 为键）及已授权 clients 列表
├── daemon.sock                 # Host daemon 本地 IPC socket (macOS 回退路径；Linux 优先 $XDG_RUNTIME_DIR/herdr-relay/daemon.sock)
└── bindings/
    └── <binding_id>.json       # Controller 侧单台被控机凭证 (relay_url, relay_fp, host_id, hpk, client_id, csk, reconnect_token)
```

默认状态与日志目录为 `${XDG_STATE_HOME:-~/.local/state}/herdr-relay/`（可通过 `HERDR_RELAY_STATE_DIR` 覆盖，目录 `0700`，文件 `0600`）：

```text
$XDG_STATE_HOME/herdr-relay/
├── tls/
│   ├── cert.pem                # 自签名证书
│   └── key.pem                 # 自签名私钥 (0600)
├── access_token                # 固定 Host 注册密钥 (0600)
├── state.json                  # 持久化绑定表：host_id -> (host_auth_pk, host_name)，(host_id, client_id) -> token_hash
└── logs/                       # 结构化按大小滚动日志目录 (0700；单文件上限 10 MiB，保留 5 份 .1-.5，零密钥输出)
    ├── relay.log               # 中继服务端日志 (0600；服务模式设置 HERDR_RELAY_LOG_NO_STDERR=1 避免重复输出)
    ├── host.log                # Host 守护进程日志 (0600)
    └── connect.log             # Controller 日志 (0600；全程不输出到 stdout/stderr，避免污染 hc stdio)
```

### 5.2 控制端接入（`--via` 无密钥泄露桥接）

- `herdr-relay connect add <PAIRING_STRING>` 配对完成后，将凭证写入 `$XDG_CONFIG_HOME/herdr-relay/bindings/<binding_id>.json`，随后自动调用原版 `hc`：
  - Unix：`hc machine add --name <NAME> --via "'<abs_path_to_herdr-relay>' connect dial <BINDING_ID>"`
  - Windows：`hc machine add --name <NAME> --via "\"<abs_path_to_herdr-relay.exe>\" connect dial <BINDING_ID>"`
- **绝对路径与跨平台兼容**：`herdr-core` 在 Unix 下通过 `sh -c '<via_target> "$1"'` 执行，在 Windows 下通过 `CommandLineToArgvW` 直接启动可执行文件（不经 shell 且不自动补全 `.exe`）。使用 `herdr-relay` 自身解析后的绝对路径（Windows 含 `.exe`）可避免 `launchd` / `systemd` / GUI 桌面端未继承用户 `PATH` 导致的 `command not found`。
- **名称合规**：`hc machine add --via` 强制要求 `--name`，`herdr-relay connect add` 将配对 JSON 中的 `host` 规范化为合法机器名（≤32 字符、避开 `t<数字>` 终端 ID 形态）后传入。
- **命令行零密钥泄露**：`--via` 参数与进程列表中仅出现 `binding_id`，不包含 `reconnect_token` 或私钥。
- **`--via` 尾随参数兼容**：`herdr-relay connect dial <BINDING_ID> [REMOTE_CMD]` 接收 `herdr-core` 追加的远端命令（覆盖 `hc connect`、版本探测、`hc machine update` 安装脚本等），通过 E2EE `OPEN` 帧发送给 Host，并将本进程 `stdin`/`stdout`/`stderr` 与退出码透明桥接至远端。
- **精准触发 `needs_login` 状态**：对照 `herdr-core`（`machines.rs` 的 `wants_login` 逻辑），仅当 `herdr-relay connect dial` 收到自定义 WebSocket Close 码 `4001`/`4003` 或服务端/Host 明确返回 `client_revoked` / `auth_failed` 时，向 `stderr` 输出包含 `Permission denied (publickey)` 的错误行（例如 `Permission denied (publickey): client revoked; re-pair with herdr-relay connect add --replace`）并以退出码 **`255`** 退出；对网络黑洞、`host_offline`、`stream_timeout` 等瞬态故障绝不输出该前缀，防止 `hc` 误判为 `needs_login`。
- **原地重配对（`--replace`）、重复守卫与改名兼容**：因 `herdr-core` 禁止重复添加同一远端 `core.id`（会报 `already_added`），`connect add` 在消耗配对码前先检查同 `hpk` + 同 `relay_url` 已有绑定（无 `--replace` 与 `--name` 时本地直接拒绝，同时阻止跨主机 `--name --replace` 覆盖其他主机别名）以及非 `herdr-relay` 托管同名机器冲突；`--replace` 失败时先恢复原 `BindingFile` 再恢复原 `hc` 登记。此外，`connect status` 保持严格只读（展示外部 `hc machine rename` 后的实际名称与 `HOST` / `DETAIL`），若外部改名后继续对旧名执行 `connect rm` 或 `connect rename` 会明确拒绝并提示当前 `hc` 名称；`connect rename <OLD> <NEW>` 可同步更新 `hc` 与本地绑定。

### 5.3 被控端接入与保活

- **独立后台进程**：由 `herdr-relay host daemon` 独立运行维护多 Relay 连接池，不寄生在 `hc run --bg` 终端中，避免 `hc` 重启或终端清理导致中继断连；支持通过 `systemd --user` / `launchd` 开机自启，启动时自动从 `relays.json` 恢复所有连接。
- **跨平台桥接 `herdr-core`**：Host 收到加密 `OPEN { cmd }` 后，在非交互子进程中执行 `cmd`（Linux/macOS 使用 `sh -c`，Windows 使用 `cmd.exe /d /s /c`，不分配 PTY；若 `cmd` 为空则直接执行 `hc connect`）。该方式兼容 Linux / macOS / Windows，完全规避 `$XDG_RUNTIME_DIR` 缺失或 Named Pipe 差异问题。

---

## 6. CLI 命令规范

命令按角色划分为四个顶层入口：

```text
herdr-relay
├── serve     [--listen <ADDR>] [--token <TOKEN>] [--tls-cert <PATH> --tls-key <PATH>] [--no-tls]
├── relay
│   ├── enable  [--listen <ADDR>] [--token <TOKEN>] [--tls-cert <PATH> --tls-key <PATH>] [--no-tls]
│   ├── status  [--json]
│   └── disable
├── host
│   ├── login   <RELAY_URL> [--token <TOKEN>] [--name <NAME>] [--trust-fp <SHA256_HEX>] [--json]
│   ├── rename  <NEW_NAME> [--json]
│   ├── status  [--json]
│   ├── revoke  [CLIENT_ID] [--relay <RELAY_URL>] [--codes] [--all]
│   ├── stop
│   └── daemon
└── connect
    ├── add     <PAIRING_STRING> [--name <NAME>] [--replace] [--json]
    ├── status  [--json]
    ├── rename  <OLD_NAME> <NEW_NAME> [--json]
    ├── rm      <NAME>
    └── dial    <BINDING_ID> [REMOTE_CMD]      # 内部命令（隐藏），供 hc --via 调用
```

### 6.1 中继服务端：`herdr-relay serve` 与 `herdr-relay relay`

```text
Usage: herdr-relay serve [OPTIONS]

Options:
      --listen <ADDR>     监听地址 [default: 0.0.0.0:8787]
      --token <TOKEN>     固定 Host 注册 AccessToken（支持环境变量 HERDR_RELAY_TOKEN；省略时自动生成并保存）
      --tls-cert <PATH>   自定义 PEM 证书（须与 --tls-key 成对提供）
      --tls-key <PATH>    自定义 PEM 私钥
      --no-tls            禁用 TLS，供本机反向代理终结 TLS（仅允许 loopback，自动信任 X-Forwarded-For）
```

**启动输出示例**：
```text
$ herdr-relay serve
TLS SPKI SHA-256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Host AccessToken: <saved at ~/.local/state/herdr-relay/access_token>
Log file: ~/.local/state/herdr-relay/logs/relay.log
Listening on wss://0.0.0.0:8787
```

#### `herdr-relay relay enable | status | disable`
管理中继持久化系统服务（Linux `systemd` 系统/用户服务 `herdr-relay.service`；macOS `launchd` LaunchAgent/LaunchDaemon `dev.herdr.relay`；其他不支持的系统明确报错退出）。`relay enable` 接受与 `serve` 相同的监听/TLS/Token 参数，但 `access_token` 仅以 `0600` 写入 `<state_dir>/access_token`（绝不出现在 unit/plist 或命令行中），并设置 `HERDR_RELAY_STATE_DIR` 与 `HERDR_RELAY_LOG_NO_STDERR=1`。

```text
Usage: herdr-relay relay enable [OPTIONS]   # 选项同 serve
       herdr-relay relay status [--json]
       herdr-relay relay disable
```

### 6.2 被控端：`herdr-relay host`

#### `herdr-relay host login <RELAY_URL>`
若本地 `herdr-relay host daemon` 未运行，自动拉起后台进程。连接池以 `<RELAY_URL>` 为主键：首次连接注册新 Control WS；若已存在则直接复用连接增发新的一次性配对字符串，不中断已有 Client。传入 `--name <NAME>` 时校验合法机器名、持久化写入 `host.json` 并同步到所有已连接 Relay。

```text
Usage: herdr-relay host login [OPTIONS] <RELAY_URL>

Options:
      --token <TOKEN>          Relay AccessToken（支持环境变量 HERDR_RELAY_TOKEN；首次登录省略时交互输入，已登录自动复用）
      --name <NAME>            自定义并持久化被控机名称（写入 host.json、同步 Relay 并写入配对字符串）
      --trust-fp <SHA256_HEX>  非交互方式指定并校验 Relay TLS SPKI SHA-256 指纹（支持环境变量 HERDR_RELAY_TRUST_FP；若已 pin 且指纹不同则拒绝覆盖）
      --json                   输出 JSON 格式配对结果（含 pairing_string、exp、host_id、host_name）
```

**终端输出示例（首次连接自签名 Relay）**：
```text
$ herdr-relay host login wss://203.0.113.10:8787 --token <ACCESS_TOKEN> --name devbox
The authenticity of relay 'wss://203.0.113.10:8787' can't be established.
TLS SPKI SHA-256 fingerprint: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Trust this certificate and save fingerprint? [y/N] y

Connected to wss://203.0.113.10:8787 as 'devbox' (fingerprint saved)
One-time pairing token (expires in 10m):
  4K8mN2pQ9xR7v1...<Base62>

Run on your controller:
  herdr-relay connect add 4K8mN2pQ9xR7v1...<Base62>
```

#### `herdr-relay host rename <NEW_NAME>`
原子更新 `host.json` 中的 `host_name`：守护进程在线时向全部已连接 Relay 发送 `rename_host` 并即时生效（新配对的 Controller 自动获得 `<NEW_NAME>`）；守护进程离线时写入本地 `host.json` 并在下次启动 `register` 时同步。已有 Controller 可通过 `hc machine rename <OLD> <NEW>` 更新本地别名。

```text
Usage: herdr-relay host rename [--json] <NEW_NAME>
```

#### `herdr-relay host status`
展示当前主机名、守护进程运行状态（`DAEMON: running (pid ...)` / `stopped`）、被控机已连接的所有 Relay（含 `LAST ERROR`）、TLS 指纹缩略、剩余有效期的待用配对码、全部已授权 Client 的实时状态（`connected` / `offline` / `unregistered`）以及 `host.log` 路径。

```text
Usage: herdr-relay host status [--json]
```

```text
HOST: devbox (h_9f8a...c1d2)
DAEMON: running (pid 41234)

RELAYS
RELAY                     STATE      TLS PIN          HOST ID        PENDING      LAST ERROR
wss://203.0.113.10:8787   connected  9f86d081...0a08  h_9f8a...c1d2  1 (8m left)  -
wss://10.20.0.5:8787      connected  4b227777...e3a1  h_9f8a...c1d2  0            -

CLIENTS
CLIENT ID    CLIENT NAME     RELAY                    STATE      STREAMS  SINCE / LAST SEEN
c_3c4d5e6f   macbook-pro     wss://203.0.113.10:8787  connected  1        2026-12-04 18:10
c_8a9b0c1d   office-laptop   wss://203.0.113.10:8787  offline    0        last seen 14m ago

Log file: ~/.local/state/herdr-relay/logs/host.log
```

#### `herdr-relay host revoke`
本地优先吊销：立即终止目标 Client 的所有活跃 Stream 与子进程组并删除本地 `cpk` 授权，随后异步通知 Relay 清除对应记录（离线时待重连对账同步）。

```text
Usage: herdr-relay host revoke [OPTIONS] [CLIENT_ID]

Options:
      --relay <RELAY_URL> 断开并注销指定 Relay 及其下的全部 Client
      --codes             作废所有未使用的 pending 配对码
      --all               吊销全部 Relay 与 Client 授权
```

#### `herdr-relay host stop`
通过 IPC 向正在运行的后台守护进程发送优雅关闭指令；若守护进程未运行则幂等返回。

#### `herdr-relay host daemon`
前台运行被控机常驻守护进程（由 `DaemonLock` 文件锁保证单实例，供 `systemd` / `launchd` 托管，或由 `host login` 自动后台拉起）。

### 6.3 控制端：`herdr-relay connect`

#### `herdr-relay connect add <PAIRING_STRING>`
解码一次性 Base62 配对字符串，完成 E2EE 绑定、等待 `PairCommitted` 确认、保存本地凭证并注册至 `hc`（若 `hc machine add` 失败则先恢复原绑定再回滚）。

```text
Usage: herdr-relay connect add [OPTIONS] <PAIRING_STRING>

Options:
      --name <NAME>       本地机器别名（默认取配对 JSON 中的 host）
      --replace           机器名已存在时原地替换凭证并重连（用于被吊销后的重新配对；不允许跨主机覆盖其他别名）
      --json              输出 JSON 格式绑定信息
```

#### `herdr-relay connect status`
汇总 `$XDG_CONFIG_HOME/herdr-relay/bindings/*.json` 与本机 `hc machine ls --json` 状态（按 `--via` 中的 `binding_id` 匹配，严格只读展示外部 `hc machine rename` 后的名称、远端 `HOST` 及 `DETAIL`），展示当前控制端管理的所有中继机器与 `connect.log` 路径（若用户曾手动执行 `hc machine rm`，对应条目状态显示为 `detached`；`hc` 不可用时显示 `hc_unavailable`）。

```text
Usage: herdr-relay connect status [--json]
```

```text
NAME         HOST        STATE        RELAY                    TLS PIN          CLIENT ID    BINDING
devbox       devbox      connected    wss://203.0.113.10:8787  9f86d081...0a08  c_3c4d5e6f   b_1a2b3c4d
gpu-server   gpu-server  needs_login  wss://10.20.0.5:8787     4b227777...e3a1  c_9e8f7a6b   b_5e6f7a8b

Log file: ~/.local/state/herdr-relay/logs/connect.log
```

#### `herdr-relay connect rename <OLD_NAME> <NEW_NAME>`
同步将中继托管的机器在 `hc`（若在线存在）与本地 `BindingFile` 中重命名为 `<NEW_NAME>`（支持 `--json` 输出）；禁止覆盖非 `herdr-relay` 托管的同名机器，若用户此前已在 `hc` 外部改名则需以当前 `hc` 名称作为 `<OLD_NAME>`。

#### `herdr-relay connect rm <NAME>`
删除本地 `bindings/<binding_id>.json`、调用 `hc machine rm <NAME>`（若已不存在则忽略），并在网络可达时尽最大努力通知远端清理该 `client_id`。

```text
Usage: herdr-relay connect rm <NAME>
```

#### `herdr-relay connect dial <BINDING_ID> [REMOTE_CMD]`
隐藏内部命令，仅由 `hc machine add --via` 自动调用，负责读取本地绑定凭证、建立 E2EE 数据流并透传 `stdin`/`stdout`/`stderr` 与退出码。

---

## 7. 验收标准（Acceptance Criteria）

### 7.1 核心功能与端到端加密
1. **零配置 TLS 与类 SSH 指纹锁定**：无域名服务器运行 `herdr-relay serve` 自动生成自签名证书与固定 `access_token` 并打印完整指纹；Host 首次执行 `herdr-relay host login` 连接自签名 Relay 时交互提示 `[y/N]`（默认 `N`，非交互直接拒绝），输入 `y` 后锁定指纹；后续 Relay 更换证书时 Host 与 Controller 均立即拒绝握手；Controller 侧 `connect add` / `connect dial` 严格校验配对字符串中的完整 64 位指纹，不提示不降级。
2. **AccessToken 最小范围验证**：Host 缺少或使用错误 `access_token` 注册 `/v1/host/control` 时返回 `auth_failed`；Controller 执行 `connect add` 与后续 `hc` 全流程操作均无需配置 `access_token`。
3. **E2EE 机密性与防伪造验证**：
   - 在 Relay 侧抓包/打印所有转发的 Binary Frame，不得出现明文命令、终端输出、`hc` JSON-RPC 文本或文件内容；
   - 模拟恶意 Relay 截获 `code` 抢先发起 `open_stream(pair)`（无 `psk`），Host 必须拒绝绑定；
   - 模拟恶意 Relay 盗用 `reconnect_token` 发起 `open_stream(data)`（无 `csk`），`Noise_IK` 握手必须在 Host 侧失败且不得启动任何本地进程。
4. **一次性 Base62 配对字符串**：解码 `host login` 输出的 Base62 字符串得到合法 JSON；两个 Controller 并发执行 `herdr-relay connect add <PAIRING_STRING>` 时，严格至多 1 个成功，另一个返回 `code_invalid`；过期（10 分钟）后无法配对。
5. **M × N 并发与双端状态可观测**：同一台 Host 同时登录多个 Relay，多台 Controller 同时执行 `hc ls`、`hc attach`、`hc exec --on`、`hc file --on` 及 `hc put` 均正常工作；被控机 `herdr-relay host status` 与控制端 `herdr-relay connect status` 均准确反映连接状态、TLS 指纹及 `client_id` 对应关系。

### 7.2 稳定性、边界与吊销
6. **大帧边界与背压稳定**：传输完整 `16 MiB` 负载的 `herdr-core` Framed Mode 帧（总长度 `16 MiB + 9 B`）无损通过；在限速网络下持续传输 ≥100 MiB 文件时，Relay 进程常驻内存保持有界稳定。
7. **秒级吊销与重配对闭环**：在 Host 执行 `herdr-relay host revoke <CLIENT_ID>` 后，Host 本地 100ms 内终止对应子进程与数据流；正常 RTT 下 Controller 正在进行的 `hc attach` 在 1s 内断开且 `hc machine ls` / `herdr-relay connect status` 转为 `needs_login`（无法自动重连成功），其他 Relay 与 Client 不受影响；使用新配对字符串执行 `herdr-relay connect add --replace` 可原地更新凭证并立即恢复连接。
8. **异常恢复与离线同步**：
   - 重启 `herdr-relay serve` 进程后，已配对的 Host 与 Controller 自动恢复连接，无需重新配对；
   - 模拟断网 60s 恢复后，Control WS 自动重连且无僵尸流泄漏；
   - Host 离线期间本地执行 `host revoke`，Host 重新上线后 Relay 侧自动同步清除该 Client 绑定。
9. **凭证安全检查**：验证 `herdr-relay` 配置目录权限为 `0700`、凭证文件为 `0600`；`hc machine ls --json` 与常驻进程列表（`host daemon`、`connect dial`、默认启动的 `serve`）中不出现 `reconnect_token`、`csk` 或 `access_token`。
