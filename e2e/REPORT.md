# Herdr Relay (`herdr-relay`) 端到端验收测试报告

本报告记录针对 `/Users/cynic/src/ninehills/herdr-relay` 编译产物 `target/debug/herdr-relay` 与隔离 `hc 0.1.23` 实例执行 [E2E.md](file:///Users/cynic/src/ninehills/herdr-relay/e2e/E2E.md) 全部场景（`E2E-00`–`E2E-12`）的实测结果。

---

## 1. 测试环境

| 项目 | 观测值 |
| :--- | :--- |
| 操作系统 | `macOS 26.6` (`BuildVersion: 25G72`, ARM64) |
| Rust 工具链 | `rustc 1.99.1 (58cf8f9c3 2026-10-13) (Homebrew)` / `cargo 1.99.1 (5f94df478 2026-08-27) (Homebrew)` |
| 被测二进制 | `/Users/cynic/src/ninehills/herdr-relay/target/debug/herdr-relay` |
| `hc` / `herdr-core` | `/Users/cynic/.local/bin/hc`（`hc 0.1.23`）、`/Users/cynic/.local/bin/herdr-core` |
| Python 运行环境 | conda `dev`（`Python 3.12.16`，`OpenSSL 3.6.5 29 Sep 2026`，仅使用标准库） |
| 沙箱隔离边界 | `E2E-00`–`E2E-10` 置于 `/tmp/hcr-e2e`，`E2E-11` 置于 `/tmp/hcr-e2e11`，`E2E-12` 置于 `/tmp/hcr-e2e12`，`SSH_CONNECTION="127.0.0.1 1 127.0.0.1 2"`，未读写用户真实 `~/.config/herdr-relay`、`~/.local/state/herdr-relay` 及 `~/Library/LaunchAgents/dev.herdr.relay.plist` |

---

## 2. 工作区基线检查

在最新代码（包含三端结构化滚动日志、持久化中继服务、`host login --name` / `host rename`、Linux + macOS 四目标发布裁剪及跨 crate 集成测试）上执行工作区全量基线检查，全部通过：

| 检查命令 | 退出码 | 结果明细 |
| :--- | :---: | :--- |
| `cargo fmt --all -- --check` | `0` | 格式检查通过 |
| `cargo clippy --workspace --all-targets -- -D warnings` | `0` | 零警告 |
| `cargo test --workspace` | `0` | **85 passed; 0 failed**（`integration`: 18，`herdr-relay-connect`: 17，`herdr-relay-core`: 21，`herdr-relay-host`: 11，`herdr-relay-server`: 18 [`server_integration`: 11 + `logging_and_service`: 7]） |
| `cargo build` | `0` | `target/debug/herdr-relay` 构建成功 |

---

## 3. `E2E-00`–`E2E-12` 验收结果汇总

| 场景编号 | 对应 AC / 范围 | 核心验证项 | 结果 | 关键观测数据与证据 |
| :--- | :---: | :--- | :---: | :--- |
| `E2E-00` | Preflight | 构建、隐藏 `dial`、`hc 0.1.23` 多实例隔离 | **PASS** | `connect --help` 隐藏 `dial` 且 `connect dial --help` 可用；3 个独立 `core.id`（`H`: `9bc4ca5b...`、`C1`: `84825c1f...`、`C2`: `159ea781...`），无 `/tmp/hcr-e2e` 关联 `hc-launchd` |
| `E2E-01` | AC #1 | 零配置 TLS、TOFU `[y/N]`、证书轮换阻断、`--no-tls` 限 loopback | **PASS** | `R1` SPKI `a599a768ba4b0f19c8c00f669e342a73a4d448bed6b9226c19b9305b196041b7`（64-hex），日志仅打印 `<saved at ...>` 无明文 Token；非交互/空回车/`N` 均拒且不写 `relays.json`；`y` 锁定指纹；`R_ROT` 轮换前后指纹 `aa3ed2fb...0498` -> `b266e637...10fc`，Host 无二次提示拒连、`connect add` 拒连、`connect dial` 退出码 `255`；`--no-tls --listen 0.0.0.0:18799` 拒绝启动 |
| `E2E-02` | AC #2 | 错/缺 Token 拒绝、Controller 零 Token 全流程 | **PASS** | 错 `--token` 返回 `auth_failed` 且不保存 `R2`；非交互缺 Token 失败；`C1` 在 `HERDR_RELAY_TOKEN` unset 且配置目录零 `R1_TOKEN` 下完成 `connect add` 与 `hc exec --on ac2box` |
| `E2E-03` | AC #3 | TLS 抓包零明文、恶意 Relay 劫持与防重放零子进程 | **PASS** | TLS 终结抓包代理（`18791 -> 18790`）捕获 `binary_frames=36`、`total_binary_bytes=8992`，`SECRET_E2EE_CANARY_9911` / `SECRET_FILE_BODY_4422` / `tap_secret.txt` / `jsonrpc` / `server.status` 均零泄露；`ac3_malicious_relay_pair_hijack_and_stolen_reconnect_token` 通过（1 passed） |
| `E2E-04` | AC #4 | Base62 8 字段解码、并发 1 胜 1 败、过期 `code_expired` | **PASS** | Base62 大端解码含且仅含 `v:1, url, fp, code, hpk, psk, host, exp` 8 字段；`C1`/`C2` 并发兑换严格 1 胜 1 败（`C2` 胜，`C1` 返回 `code_invalid`）；过期串触发 `code_expired`；`ac4_base62_one_time_race_and_expiry` 通过（1 passed） |
| `E2E-05` | AC #5 | 2 Relay × 2 Controller 并发全量 `hc` + 双端 `status` | **PASS** | `C1`（经 `R1` `18787`）与 `C2`（经 `R2` `18788`）并发完成 `hc ls`/`exec`/`file write`/`file edit`/`file read`/`run --bg`/`put`/`attach`（校验 `ATTACH_READY_c1`/`c2` 并 `Ctrl+\` 分离退出码 `0`）/`kill`；双端 `host status` 与 `connect status`（文本 + `--json`）状态、指纹、`client_id`、`binding_id` 完全一致 |
| `E2E-06` | AC #6 | `16 MiB + 9 B` Framed、8 MiB `file/put`、100 MiB 背压 RSS | **PASS** | `16,777,225` B Framed Mode `server.status` 无损往返（`id==42`，响应 `461` B）；8 MiB (`8,388,608` B) `hc file write` 与 `hc put` SHA-256 完全一致；`104,857,600` B（100 MiB）限速传输 SHA-256 一致（`rc=0`），`R1` 基线 RSS `16576 KiB`、峰值 RSS `16688 KiB`、增量 RSS `112 KiB`（远低于 128 MiB / 64 MiB 阈值） |
| `E2E-07` | AC #7 | 秒级吊销、`hc attach <1s`、`needs_login`、双路径 `--replace` | **PASS** | `host revoke` 后独立 `dial` 断开 `18.8ms`、`hc attach` PTY 断线通知 `[line to host-r1 lost; reconnecting...]` 耗时 `18.8ms`（`< 1s`）；`ac7_fast_local_revoke_isolation_and_replace` 通过（1 passed）；`C1` 转为 `needs_login` 且 `hc exec` 失败，同时 `C2` 经 `R2` 正常；非交互与 TTY `--replace` 均保持 `binding_id=b_deecb5778b4b486a` 不变并恢复 `connected` |
| `E2E-08` | AC #8 | Relay 重启、60s 断网无僵尸流、离线 `revoke` 对账 | **PASS** | `R1` `SIGTERM` 重启后 `H` 与 `C1` 免重配自动恢复；`18793->18792` TCP 代理真实阻断 60s 后恢复，`H` 重连耗时 `55.9s`、`cutbox` `hc exec` 恢复耗时 `62.7s`，`active_streams=1`（零僵尸流泄漏）；停机离线 `host revoke` 输出 `Revoked offline: 1 client(s)...`，重启 daemon 对账后 `C2` `connect dial` 返回 `Permission denied (publickey)`（退出码 `255`）并转为 `needs_login` |
| `E2E-09` | AC #9 | `0700`/`0600` 权限、`argv` 与 `hc machine ls` 零密钥 | **PASS** | `r1/herdr-relay`、`r1/herdr-relay/tls`、`h/c/herdr-relay`、`c1/c/herdr-relay`、`bindings` 目录严格 `700`；`key.pem`、`access_token`、`state.json`、`host.json`、`relays.json`、`daemon.sock`、`bindings/*.json` 严格 `600`；4 个存活进程（`serve`/`host daemon`/`connect dial`）`ps -ww -eo pid=,args=` 与 `hc machine ls --json` 均零密钥泄露 |
| `E2E-10` | Teardown | `detached` 状态、`connect rm`、全量清理无残留 | **PASS** | `C2` 手动 `hc machine rm` 后 `connect status --json` 返回 `detached`；`C1`/`C2` 执行 `connect rm` 清空绑定、`hc` 机器记录与 Host 侧 `clients`；全量停止进程并删除 `/tmp/hcr-e2e`，验证残留进程数 `= 0` 且 `/tmp/hcr-e2e` 不存在 |
| `E2E-11` | README 补齐 | `HERDR_RELAY_TOKEN`、`--token`、`--tls-cert/key`、交互密码、二次复用、默认名、`--codes/--relay/--all`、`HERDR_RELAY_HC_BIN` | **PASS** | `R11A`（`HERDR_RELAY_TOKEN`）与 `R11B`（`--token`）日志均输出 `<configured via flag/env>` 且无明文、`ps -ww` 无明文；`R11C`（`--tls-cert/key`）SPKI `8024b13f28605700cead89294aea02c01fda168171a1dc61bc2535cb67abec84` 与 `openssl x509` 一致，首次无 `--token` PTY 触发 `Relay AccessToken:` 并登录成功；`connect add` 省略 `--name`/`--json` 生成规范化默认名 `taodemacbook-air.local` 并可执行 `hc exec`；活跃流运行中二次 `host login` 不中断既有流且 `box-a2` 新配对成功；`host revoke --codes --relay`、`--codes`、`--relay`（仅踢 `R11A`/`box-a`，`R11B`/`box-b` 正常）、`--all` 均生效；`PATH=/usr/bin:/bin` + `HERDR_RELAY_HC_BIN=/Users/cynic/.local/bin/hc` 返回 `needs_login`；清理 `/tmp/hcr-e2e11` 及残留 `host daemon` 后进程数 `= 0` |
| `E2E-12` | 新特性全链路 | 三端滚动日志与零密钥脱敏、`host login --name`、`host rename`、`hc machine rename` 兼容、`relay` 持久化服务 | **PASS** | `relay.log` / `host.log` / `connect.log` 严格 `0600`（`logs/` `0700`），`serve` Banner / `host status` / `connect status` 展示精确 `Log file:`，完整记录 `started`/`host_registered`/`code_issued`/`pair_ready`/`pair_committed`/`bridge_closed`（`bytes_c2h=186 bytes_h2c=72 duration_ms=11`）/`host_renamed`/`client_revoked` 等事件且 11 项密钥零泄露；`connect dial` stdout 仅 `E12_DIAL_PURE\n` 且 stderr 为空；`host login --name devbox-a`（`host_id=h_7fded690f3fe7a4bbbca18026cd4d3fd`）注册并自动绑定 `C1`（`binding_id=b_721f155abe004616`），`host rename prodbox-b --json` 同步 `host.json`/`state.json` 并使 `C2` 默认绑定为 `prodbox-b`；`C1` 执行 `hc machine rename devbox-a prodbox-b` 后 `connect status` 保持 `connected`、`hc exec --on prodbox-b` 通过且 `connect rm prodbox-b` 彻底清除 `bindings/` 与 `hc` 条目；隔离 `relay status --json` 返回 `installed: false`（`platform: launchd`），`HERDR_RELAY_STATE_DIR` + `HERDR_RELAY_LOG_NO_STDERR=1` stderr 为空，`macos_relay_service_enable_status_disable` 通过（1 passed）；清理 `/tmp/hcr-e2e12` 后零残留且未触碰用户 `~/Library/LaunchAgents/dev.herdr.relay.plist` |

上述 `E2E-00`–`E2E-12` 全部通过，已实现 [README.md](file:///Users/cynic/src/ninehills/herdr-relay/README.md) 与 [README.zh-CN.md](file:///Users/cynic/src/ninehills/herdr-relay/README.zh-CN.md) 全部用户命令、参数与环境变量的 100% 端到端覆盖（见 [E2E.md](file:///Users/cynic/src/ninehills/herdr-relay/e2e/E2E.md)《README ↔ E2E 覆盖对照表》）。

---

## 4. 执行期发现的缺陷与测试脚本适配说明

### 4.1 实测发现并已修复的 `herdr-relay` 缺陷（复测通过）

- **缺陷现象**：首轮执行 `E2E-01` 步骤 5（`herdr-relay connect dial "$ROT_BIND" "echo rot-before" | grep -qx "rot-before"`）时，进程在远端命令退出后无限挂起。
- **根因定位**：`lsof` 与 `sample` 采样确认主线程阻塞于 `main.rs` 的 `tokio::runtime::Runtime::drop` -> `BlockingPool::shutdown`；原因是 `crates/herdr-relay-connect/src/dial.rs` 将 `tokio::io::stdin()` 传入 `dial_with_io`，当 stdin 为开放 TTY 或未关闭管道时，Tokio 阻塞线程池中的 `read(0)` 不会因远端 `SubFrame::Exit` 结束而退出。
- **修复与复测**：在开发成员修复 `crates/herdr-relay-connect/src/dial.rs`（改为独立 `std::thread` 读取 `std::io::stdin` 并由 `connect_dial` 返回时中止桥接任务）及 `src/main.rs`（`runtime.shutdown_timeout(Duration::from_millis(100))`）并增加开放 stdin 回归集成测试后，重跑全部 57 项工作区测试及 `E2E-00`–`E2E-10` 全部通过。

### 4.2 `e2e/E2E.md` 辅助脚本适配与后续同步记录

首轮执行 `E2E-00`–`E2E-10` 时在不降低任何协议或安全断言强度的前提下，在临时执行脚本中对 `e2e/E2E.md` 原辅助片段的以下 4 处细节进行了等价适配（随后 [E2E.md](file:///Users/cynic/src/ninehills/herdr-relay/e2e/E2E.md) 已同步修订上述 4 处并补充 `E2E-11`）：

1. **TLS 1.3 Python 环境（`E2E-03` §1 `ws_tls_tap.py`）**：macOS 系统自带 `/usr/bin/python3` 链接 `LibreSSL 2.8.3`（不支持 TLS 1.3），而 `herdr-relay` 严格强制 TLS 1.3（与 `rustls` 握手报 `HandshakeFailure`）。使用 conda `dev` 环境的 `python3`（`OpenSSL 3.6.5`，仍仅用标准库）执行后，`ws_tls_tap.py` 正常完成 TLS 1.3 握手并抓取全部 Binary Frame。
2. **`python3 -c` f-string 引号转义（`E2E-05` L738、`E2E-06` L868、`E2E-07` L968）**：原文在 bash 单引号 `'...'` 内部使用 `d[\"id\"]` 导致 Python `SyntaxError`；执行时替换为等价表达式 `d.get('id')`。
3. **`hc connect` Framed Mode 握手格式（`E2E-06` L819）**：`hc connect`（`0.1.23`）要求标准 JSON-RPC 2.0 请求，原文 `hello {"framed":true}\n` 会被 `hc connect` 返回 `-32700 parse_error` 且不进入 Framed Mode；执行时发送标准 JSON-RPC 请求 `{"jsonrpc":"2.0","id":1,"method":"hello","params":{"framed":true}}\n` 并校验返回 `result.framed == true`，随后完成精确 `16,777,225` B Framed Mode 无损往返。
4. **`hc attach` 断线表现（`E2E-07` L1024–1035）**：实测 `hc 0.1.23` 的 `hc attach` 在远端通道断开时不会主动退出进程，而是在 `18.8ms`（另有单测采样 `22.8ms`）内向 PTY 输出 `\x18\r\x1b[0m\x1b[2K[line to host-r1 lost; reconnecting...]` 并保持界面等待重连或 `Ctrl+\` 分离；同时独立 `connect dial` 流在 `18.8ms` 内退出且 `hc machine ls` 立即转为 `needs_login`。执行时改为在 1s 内校验 PTY 收到 `lost` 断线通知后发送 `\x1c` 干净分离。
5. **`E2E-11` 清理观察（L1944–1955）**：执行 `host revoke --all` 后 `herdr-relay host daemon`（仅余 CLI 参数 `herdr-relay host daemon`，无 `/tmp/hcr-e2e11` 字串）未被 `lsof +D /tmp/hcr-e2e11` 与 `pkill -f /tmp/hcr-e2e11` 命中；同时 `bash` `set -e` 下 `! pgrep -f "$BIN"` 返回非零不触发 `errexit`。已显式终止该 `host daemon` 进程并确认全部隔离进程清零。
6. **`E2E-12` 管道 stdin 与 heredoc 适配（L2277、L2397）**：原脚本 `cmd | "$PY3" - ... <<'PY'` 中 `<<'PY'` 会覆盖管道 `stdin` 导致 `json.load(sys.stdin)` 读到 EOF；执行时在不修改任何断言的前提下改用变量捕获 `stdout` 后通过 `sys.argv` 传参，全部断言均一次通过。
