# herdr-relay

[![CI](https://github.com/ninehills/herdr-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/ninehills/herdr-relay/actions/workflows/ci.yml)
[![Release](https://github.com/ninehills/herdr-relay/actions/workflows/release.yml/badge.svg)](https://github.com/ninehills/herdr-relay/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | 简体中文

`herdr-relay` 是 [`herdr-core`](https://github.com/herdrdev/herdr-core)（`hc`）的独立外挂 WSS 中继工具，用于在不具备公网 IP 或位于 NAT / 防火墙后的被控机与控制端之间建立端到端加密（E2EE）连接。

不修改 `herdr-core` 源码，通过 `hc machine add --via` 透明桥接，支持 **M 个 Relay × N 个 Controller** 并发远程控制：

- **不可信中继模型（E2EE）**：配对阶段使用 `Noise_IKpsk1`（本地一次性 PSK 不经 Relay），日常数据流使用 `Noise_IK`（1-RTT 双向公钥认证 + 32 KiB 分片），Relay 仅转发密文帧，无法解密内容或伪造身份。
- **零配置 TLS 与 256-bit SPKI 指纹锁定**：服务端默认自动生成 ECDSA P-256 自签名证书（支持裸 IP），被控端首次连接交互核对完整 64 位 SPKI SHA-256 指纹后锁定，控制端严格校验配对字符串内携带的指纹。
- **最小范围 AccessToken**：固定 `access_token` 仅用于被控端（Host）注册控制通道 `/v1/host/control`，控制端（Controller）全程不需要持有该 Token。
- **单字符串一次性配对**：生成纯 Base62 编码的一次性配对字符串（默认有效期 10 分钟，单次消费）。

![herdr-relay 架构图](docs/architecture.svg)

---

## 前置要求

- **被控端与控制端**：需已安装 [`herdr-core`](https://github.com/herdrdev/herdr-core)（`hc` 与 `herdr-core` 在 `PATH` 中；如需指定自定义路径，可设置环境变量 `HERDR_RELAY_HC_BIN`）。
- **编译环境（仅源码安装）**：Rust `1.88+`（Edition 2024）。
- **平台支持**：Linux（`x86_64`、`aarch64`）与 macOS（`arm64`、`x86_64`）完整支持中继服务端（`serve`、`relay`）、被控端（`host`）与控制端（`connect`）。预编译发布包面向 **Linux（`x86_64`、`aarch64`，静态链接 `musl`）** 与 **macOS（`arm64`、`x86_64`）**。

---

## 1. 安装

### 一键安装脚本（推荐）

安装脚本从 [GitHub Releases](https://github.com/ninehills/herdr-relay/releases) 下载对应平台（**Linux `x86_64` / `aarch64` 静态 `musl`** 或 **macOS `arm64` / `x86_64`**）的预编译二进制，并基于 `SHA256SUMS.txt` 严格校验 SHA-256 摘要。

```sh
curl -fsSL https://raw.githubusercontent.com/ninehills/herdr-relay/main/install.sh | sh
```

可选环境变量：

- `HERDR_RELAY_VERSION`：指定安装版本标签（如 `HERDR_RELAY_VERSION=v0.1.0`，默认安装最新版本）。
- `HERDR_RELAY_INSTALL_DIR`：指定安装目录（默认 `~/.local/bin`）。

### 从源码安装

```bash
# 在仓库目录内安装
cargo install --path .

# 或直接从 GitHub 仓库安装
cargo install --git https://github.com/ninehills/herdr-relay
```

### 本地交叉编译

在本地构建 4 个目标平台的发布归档——Linux 静态链接 `musl`（`x86_64` / `aarch64`）与 macOS（`arm64` / `x86_64`）——并输出至 `dist/`（需安装 `rustup`、`zig` 与 `cargo-zigbuild`）：

```bash
make setup && make dist
```

---

## 2. 启动中继服务端（`serve` / `relay`）

在公网服务器或内网可达节点上前台启动中继服务：

```bash
herdr-relay serve
```

默认行为：

- 监听 `0.0.0.0:8787`。
- 首次启动在 `${XDG_STATE_HOME:-~/.local/state}/herdr-relay/`（可通过 `HERDR_RELAY_STATE_DIR` 覆盖）下自动生成 ECDSA P-256 自签名证书（`tls/cert.pem`、`tls/key.pem`，有效期 10 年）和随机 `access_token`。
- 启动输出包含完整 64 位小写 Hex SPKI SHA-256 指纹、Token 文件路径（不打印明文 Token）及滚动日志文件路径：

```text
TLS SPKI SHA-256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Host AccessToken: <saved at ~/.local/state/herdr-relay/access_token>
Log file: ~/.local/state/herdr-relay/logs/relay.log
Listening on wss://0.0.0.0:8787
```

查看自动生成的 Host 注册 Token：

```bash
cat "${XDG_STATE_HOME:-$HOME/.local/state}/herdr-relay/access_token"
```

### 常用服务端选项

```bash
# 指定监听地址与固定 AccessToken（推荐通过环境变量传入，避免出现在进程参数中）
HERDR_RELAY_TOKEN="<YOUR_TOKEN>" herdr-relay serve --listen 0.0.0.0:8787

# 或通过参数显式指定 Token
herdr-relay serve --listen 0.0.0.0:8787 --token "<YOUR_TOKEN>"

# 使用自定义 PEM 证书与私钥（必须成对提供）
herdr-relay serve --listen 0.0.0.0:8787 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem

# 反向代理模式（由 Nginx / Caddy / Cloudflare 终结 TLS；强制仅允许绑定 127.0.0.1 或 ::1）
herdr-relay serve --no-tls --listen 127.0.0.1:8787
```

### 持久化中继服务（`relay`）

将中继服务端安装并托管为系统持久化服务（支持开机自启与异常重启）：

```bash
# 安装、启用并启动持久化中继服务（支持与 `serve` 相同的参数以及 `HERDR_RELAY_TOKEN`）
herdr-relay relay enable
herdr-relay relay enable --listen 0.0.0.0:8787 --token "<YOUR_TOKEN>"
herdr-relay relay enable --listen 0.0.0.0:8787 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
herdr-relay relay enable --no-tls --listen 127.0.0.1:8787

# 查看服务安装状态、运行状态、PID、SPKI 指纹与日志路径
herdr-relay relay status
herdr-relay relay status --json

# 停止、禁用并移除服务 unit / plist
herdr-relay relay disable
```

平台与安全说明：

- **Linux（`systemd`）**：管理 `herdr-relay.service`——以 `root` 运行时安装系统级服务（`/etc/systemd/system/`），非 `root` 用户安装用户级服务（`~/.config/systemd/user/`，若未开启 linger 会提示执行 `loginctl enable-linger`）。
- **macOS（`launchd`）**：管理 `dev.herdr.relay`——普通用户安装为 LaunchAgent（`~/Library/LaunchAgents/dev.herdr.relay.plist`），`root` 安装为 LaunchDaemon（`/Library/LaunchDaemons/dev.herdr.relay.plist`）。
- **不支持的系统**：直接返回明确的平台不支持错误并退出。
- **凭证与日志隔离**：`access_token` 仅持久化在 `0600` 文件（`<state_dir>/access_token`）中，不写入 systemd unit、launchd plist 或进程参数；服务配置自动设置 `HERDR_RELAY_LOG_NO_STDERR=1`，运行时日志仅写入滚动文件 `relay.log`，避免重复输出。

---

## 3. 被控端接入与配对（Host）

### 首次登录并生成一次性配对字符串

在被控机上执行 `host login`（建议省略 `--token` 在交互提示中隐式输入，或通过 `HERDR_RELAY_TOKEN` 环境变量传入）。可通过 `--name <NAME>` 指定并持久化自定义被控机名称（未指定时默认使用操作系统主机名）：

```bash
herdr-relay host login wss://<RELAY_HOST>:8787

# 可选：指定自定义被控机名称（持久化写入 host.json、注册到 Relay 并写入配对字符串）
herdr-relay host login wss://<RELAY_HOST>:8787 --name devbox
```

也可在脚本或测试场景显式传入环境变量或 `--token`：

```bash
HERDR_RELAY_TOKEN="<ACCESS_TOKEN>" HERDR_RELAY_TRUST_FP="<SHA256_HEX>" herdr-relay host login wss://<RELAY_HOST>:8787
# 或
herdr-relay host login wss://<RELAY_HOST>:8787 --token "<ACCESS_TOKEN>" --trust-fp "<SHA256_HEX>"
```

首次连接自签名中继时，可通过 `--trust-fp`（或环境变量 `HERDR_RELAY_TRUST_FP`）以非交互方式锁定 SPKI SHA-256 指纹；否则交互终端会打印完整 64 位指纹并请求确认（默认 `N`，非交互终端直接拒绝）。若中继已锁定指纹而传入不匹配的 `--trust-fp`，将直接拒绝并提示先执行 `herdr-relay host revoke --relay <RELAY_URL>`：

```text
The authenticity of relay 'wss://203.0.113.10:8787' can't be established.
TLS SPKI SHA-256 fingerprint: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Trust this certificate and save fingerprint? [y/N] y

Connected to wss://203.0.113.10:8787 as 'devbox' (fingerprint saved)
One-time pairing token (expires in 10m):
  4K8mN2pQ9xR7v1...<Base62>

Run on your controller:
  herdr-relay connect add 4K8mN2pQ9xR7v1...<Base62>
```

确认后会完成以下动作：

1. 将 Relay 指纹锁定写入 `relays.json`（后续若 Relay 证书指纹变更会立即阻断连接），若传入 `--name` 则持久化写入 `host.json`。
2. 自动在后台拉起 `herdr-relay host daemon` 维持长连接。
3. 签发携带当前主机名的一次性 Base62 配对字符串（有效期 10 分钟，单次使用即失效；可加 `--json` 输出 JSON）。

### 复用连接增发配对字符串 / 接入多个 Relay

- **为同一 Relay 增发新配对码**（自动复用已保存的指纹与 Token，不中断已连接的控制端）：

  ```bash
  herdr-relay host login wss://<RELAY_HOST>:8787
  ```

- **同时接入多个 Relay**：对第二个 Relay 地址执行同样的 `herdr-relay host login wss://<RELAY_2>:8787` 即可。

### 重命名被控机（`host rename`）

随时修改被控机持久化名称（守护进程在线与离线均支持）：

```bash
herdr-relay host rename prodbox
herdr-relay host rename prodbox --json
```

- 原子更新 `host.json` 并向全部已连接 Relay 同步注册信息（离线状态下会在下次守护进程启动时同步），新配对的控制端将自动获得 `prodbox` 作为默认机器名。
- 已配对的控制端无需重新配对，可按需更新本地 `hc` 机器别名：

  ```bash
  hc machine rename devbox prodbox
  ```

  `herdr-relay connect status`、`herdr-relay connect rm` 与 `herdr-relay connect add --replace` 均基于 `binding_id` 追踪本地 `hc` 条目，重命名后状态与管理操作持续生效，不会产生 `detached` 或孤立绑定。

### 查看与停止被控端守护进程（`host status` / `host stop`）

```bash
herdr-relay host status
herdr-relay host status --json
herdr-relay host stop
```

输出包含当前主机名与 `HOST ID`、守护进程状态（`DAEMON: running (pid ...)` / `stopped`）、已连接的 Relay 池（含 `LAST ERROR` 列）、TLS 指纹缩略、待消费配对码数量、全部已授权控制端（`CLIENT ID`、`connected` / `offline` / `unregistered` 状态、活跃流数量）以及 `host.log` 路径。`host stop` 可通过 IPC 优雅关闭后台守护进程（未运行时幂等返回）。

### 开机常驻守护进程（`host daemon`）

`herdr-relay host daemon` 在前台运行守护进程，启动时自动从 `relays.json` 恢复全部 Relay 连接，可直接交由 `systemd --user` 或 `launchd` 托管：

```ini
# ~/.config/systemd/user/herdr-relay-host.service
[Unit]
Description=herdr-relay host daemon
After=network-online.target

[Service]
ExecStart=%h/.local/bin/herdr-relay host daemon
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now herdr-relay-host.service
```

---

## 4. 控制端绑定与日常使用（Controller）

### 添加被控机

控制端**不需要**配置 `access_token`，直接使用被控端生成的 Base62 配对字符串即可：

```bash
herdr-relay connect add <PAIRING_STRING>

# 可选：自定义本地机器别名，或输出 JSON
herdr-relay connect add <PAIRING_STRING> --name devbox
herdr-relay connect add <PAIRING_STRING> --name devbox --json
```

该命令完成 `Noise_IKpsk1` 端到端绑定，将密钥保存在本地 `$XDG_CONFIG_HOME/herdr-relay/bindings/<binding_id>.json`，并自动向 `hc` 注册 `--via` 机器条目（命令行与 `hc` 配置中只含 `binding_id`，不含私钥或 Token）。

### 使用 `hc` 进行日常操作

绑定完成后直接使用原版 `hc` 命令：

```bash
# 查看已连接机器与会话
hc ls

# 远程执行命令
hc exec --on devbox -- uname -a

# 读写与编辑远端文件
hc file read --on devbox /etc/hostname
printf 'hello\n' | hc file write --on devbox /tmp/demo.txt
hc file edit --on devbox --old 'hello' --new 'world' /tmp/demo.txt

# 启动远端后台终端、上传文件并交互附着（Ctrl+\ 分离）
hc run --on devbox --bg -- bash
hc put devbox/<TERM_ID> ./local-file.tar.gz
hc attach devbox/<TERM_ID>
```

### 查看状态与重命名（`connect status` / `connect rename`）

```bash
herdr-relay connect status
herdr-relay connect status --json
herdr-relay connect rename <OLD_NAME> <NEW_NAME> [--json]
```

以严格只读方式汇总本地绑定凭证与 `hc machine ls` 状态（按 `binding_id` 匹配，同时展示远端 `HOST` 与 `DETAIL`，使用 `hc machine rename` 改名后仍准确展示最新名称与连接状态）并输出 `connect.log` 路径；若用户曾手动执行 `hc machine rm`，对应条目状态显示为 `detached`，`hc` 不可用时显示 `hc_unavailable`。`connect rename` 可同步修改 `hc` 机器别名与本地 `BindingFile`（并拒绝使用旧别名或非中继托管机器名）。

---

## 5. 吊销、原地重配对与清理

### 被控端吊销（Host）

吊销操作采用本地优先策略：在线时立即终止目标控制端的所有活跃流与本地子进程并通知 Relay 清理；守护进程离线时写入本地状态，下次重连 Relay 时通过 `reconcile` 自动同步清除。

```bash
# 吊销单个控制端（CLIENT_ID 可通过 herdr-relay host status 查看）
herdr-relay host revoke <CLIENT_ID>

# 作废全部未使用的待配对码（可附带 --relay 限定单个 Relay）
herdr-relay host revoke --codes
herdr-relay host revoke --codes --relay wss://<RELAY_HOST>:8787

# 断开并注销指定 Relay 及其下的全部控制端
herdr-relay host revoke --relay wss://<RELAY_HOST>:8787

# 吊销全部 Relay 与全部控制端授权
herdr-relay host revoke --all
```

控制端被吊销后，现有 `hc attach` 会立即断开，`hc machine ls` 与 `herdr-relay connect status` 状态转为 `needs_login`，无法自动重连恢复。

### 控制端原地重配对（`--replace`）

被吊销后，在被控端重新运行 `herdr-relay host login <RELAY_URL>` 获取新配对字符串，然后在控制端原地替换凭证并触发重连（保持原有 `binding_id` 与机器别名不变）：

```bash
herdr-relay connect add --replace --name devbox <NEW_PAIRING_STRING>
```

### 控制端移除绑定

```bash
herdr-relay connect rm devbox
```

删除本地绑定文件、调用 `hc machine rm devbox`，并在网络可达时通知远端清理对应 `client_id`。

---

## 6. 日志、安全边界与本地文件权限

### 日志与滚动策略

三端进程默认将结构化按大小滚动的日志写入 `${XDG_STATE_HOME:-~/.local/state}/herdr-relay/logs/`（可通过 `HERDR_RELAY_STATE_DIR` 覆盖状态目录）：

- `relay.log`：中继服务端生命周期、TLS 证书事件、控制通道、配对、数据流桥接统计（`bytes_c2h`、`bytes_h2c`、`duration_ms`）与吊销事件。
- `host.log`：被控端守护进程生命周期、Relay 控制连接、配对与远端会话事件。
- `connect.log`：控制端配对、`connect dial` 连接统计与绑定移除事件。

权限、滚动与标准输出行为：

- `logs/` 目录权限为 `0700`，活跃与归档日志文件权限均为 `0600`。
- 单文件上限 `10 MiB`，最多保留 `5` 个历史备份（`.1`–`.5`）。
- 任何敏感密钥（`access_token`、`code`、`psk`、`reconnect_token`、`csk` 及私钥）均不写入日志。
- 前台运行 `serve` 与 `host daemon` 时同时输出日志到 `stderr` 与日志文件；持久化服务模式（`relay enable`）自动设置 `HERDR_RELAY_LOG_NO_STDERR=1`，避免重复输出。
- `connect`（`add`、`status`、`rm`、`dial`）仅写入 `connect.log`，不向 `stdout`/`stderr` 输出日志，避免污染 `hc` 通信流。
- `serve` 启动信息、`relay status`、`host status` 与 `connect status` 均直接展示对应的 `Log file:` 路径。

### 本地凭证与状态目录

所有配置、状态与日志目录权限严格设为 `0700`，密钥、凭证、私钥、日志文件与 IPC socket 文件权限严格设为 `0600`（凭证采用原子重命名写入）：

- **被控端与控制端配置目录**（`${XDG_CONFIG_HOME:-~/.config}/herdr-relay/`）：
  - `host.json`：Host 静态 Ed25519 与 X25519 密钥对及可选持久化 `host_name`
  - `relays.json`：已锁定 Relay 池（SPKI 指纹、`access_token`）与已授权控制端公钥（`cpk`）
  - `daemon.sock`：Host 守护进程本地 IPC socket（Linux 优先 `$XDG_RUNTIME_DIR/herdr-relay/daemon.sock`）
  - `bindings/<binding_id>.json`：控制端单台被控机凭证（`relay_fp`、`hpk`、`csk`、`reconnect_token`）
- **状态与日志目录**（`${XDG_STATE_HOME:-~/.local/state}/herdr-relay/`，或 `HERDR_RELAY_STATE_DIR`）：
  - `tls/cert.pem`、`tls/key.pem`：自动生成的自签名证书与私钥
  - `access_token`：固定 Host 注册密钥（`0600`）
  - `state.json`：持久化中继绑定表（仅存 `host_auth_pk`、`host_name` 与 `reconnect_token` 的 SHA-256 哈希）
  - `logs/relay.log`、`logs/host.log`、`logs/connect.log`：按大小滚动的运行时日志（`0600`）

### 协议、安全规范与混沌测试

- 完整的威胁模型、密码学原语、Wire Protocol v1、E2EE 子帧格式、`HERDR_RELAY_*_MS` 超时环境变量覆盖及验收标准见 [spec.md](spec.md)。
- 基于真实容器与真实 `hc` / `herdr-core` 的 Docker 混沌测试可执行 `make chaos`（或 `CHAOS_PYTHON="conda run -n dev python3" make chaos`），详细设计与实测结果见 [chaos/REPORT.md](chaos/REPORT.md)。

---

## 7. 开源协议

本项目采用 [MIT License](LICENSE) 开源。
