# herdr-relay Docker 容器混沌测试报告

## 1. 测试架构与环境配置

本混沌测试基于真实容器化分布式拓扑运行，未使用任何 mock SSH 或简化桩进程，所有端到端链路均使用真实编译产出的 Linux ARM64 静态 `herdr-relay` 二进制文件与真实 `hc 0.1.23` / `herdr-core 0.1.23`。

- **容器编排**：6 个独立 Debian Bookworm ARM64 容器接入隔离 Docker 桥接网络 `herdr-chaos-net`，具备 `NET_ADMIN` 权限：
  - 中继节点：`relay-1`、`relay-2`
  - 被控节点：`host-1`（主机名 `Host_Alpha.BOX!`）、`host-2`（主机名 `Host_Beta.2`）
  - 控制节点：`ctrl-1`、`ctrl-2`
- **被测产物**：`target/aarch64-unknown-linux-musl/release/herdr-relay`（`cargo zigbuild --release --locked --target aarch64-unknown-linux-musl` 构建，静态链接 musl）。
- **故障注入手段**：
  - `iptables` `INPUT`/`OUTPUT DROP`（静默网络黑洞，无 TCP RST）；
  - `tc netem`（延迟、抖动、丢包）与 `tc tbf`（1 Mbit/s 令牌桶限速）；
  - `docker pause` / `docker unpause`（冻结进程调度与网络栈收发）；
  - `docker network disconnect` / `connect`（网卡断连与重新接入）；
  - `kill -9`（强制杀死守护进程残留 socket 后并发抢占拉起）。
- **加速故障窗口环境变量**（`chaos/run_chaos.py` 通过 `CHAOS_TIMING_ENV` 注入，避免盲等 15 秒默认心跳）：
  - `HERDR_RELAY_PING_INTERVAL_MS=1500`
  - `HERDR_RELAY_PONG_TIMEOUT_MS=1500`
  - `HERDR_RELAY_RECONNECT_INITIAL_MS=200`
  - `HERDR_RELAY_RECONNECT_MAX_MS=1500`
  - `HERDR_RELAY_STREAM_TIMEOUT_MS=2000`
  - `HERDR_RELAY_LOG_NO_STDERR=1`

---

## 2. 架构缺陷修复与混沌测试发现的问题

在实现与真实容器混沌验证过程中，共定位并修复以下五类关键问题：

### 2.1 机器改名、手动 `hc` 改名/删除与冲突防护
- **主机改名实时同步**：新增控制消息 `HostRenamed` 与子帧 `SubFrame::HostMeta`，支持 `host rename` 在线同步至所有已连接中继并向活跃会话控制端推送最新 `host_name`；离线改名后在中继重连或后续打开流时自动收敛。
- **主机名默认规范化**：当本地主机名包含非法字符或末尾符号（如 `Host_Alpha.BOX!`）时，自动规范化并截断为合法名称（`host_alpha.box-`）。
- **手动 `hc` 改名与只读状态**：`connect status` 改为严格只读（新增 `HOST` / `DETAIL` 列及 `hc_unavailable` / `detached` 状态），按 `binding_id` 查询真实 `hc machine ls --json` 名称，不篡改本地 `BindingFile`。当用户在外部执行 `hc machine rename` 后，`connect rm` 与 `connect rename` 若继续使用旧名称将被显式拒绝并提示当前 `hc` 名称；`connect rename` 同步更新 `hc` 与 `BindingFile`（同名时仅修正本地记录）。
- **重复配对与冲突防护**：`connect add` 增加同 `hpk` + 同 `relay_url` 重复配对守卫（无 `--replace` 与 `--name` 时本地直接拦截，不消耗一次性配对码），并增加跨主机 `--name --replace` 保护，防止误覆盖其他主机正在使用的别名；对非 `herdr-relay` 托管的同名 `hc` 机器拒绝覆盖。
- **配对与 `--replace` 事务原子性**：引入两阶段提交子帧 `SubFrame::PairCommitted`（Host 落盘后确认，未提交连接在 Server 侧被拒绝并由 HC/GC 清理）；`hc machine add` 失败回滚时严格先恢复原 `BindingFile` 再恢复 `hc` 机器登记。

### 2.2 掉线、静默黑洞与假死探活
- **快速失效检测与探活**：优化默认心跳与重连参数（`ping_interval=15s`、`pong_timeout=10s`、`reconnect=1s..15s`、`ipc_timeout=20s`）；当控制端新建流在 `stream_timeout` 超时时，Server 向被控端控制通道下发 `ProbeLiveness` 触发即时心跳探活。
- **精确关闭码分级防止误判 `needs_login`**：协议定义自定义 WebSocket Close 码 `4001`（鉴权失败）、`4003`（客户端已吊销）、`4009`（主机离线）并经由 Server 桥接透传给控制端；仅当确认发生鉴权失败或客户端被吊销时输出 `Permission denied (publickey)`，确保网络黑洞、Relay 重启或被控端暂停期间 `hc` 只判定为 `unreachable`，永不误入 `needs_login`。

### 2.3 并发启动与子进程组清理（混沌定位关键缺陷）
- **守护进程单实例 `flock` 与安全停止**：在 `ipc.rs` 引入基于持久化锁文件的 `DaemonLock`（`File::try_lock`）与 `HostDaemonRequest::Shutdown`（对应 `herdr-relay host stop`），消除 `kill -9` 遗留 stale `daemon.sock` 后 5 路并发 `host login` 拉起多守护进程的竞争问题。
- **修复 Linux `procps-ng kill` 缺少 `--` 导致的守护进程误杀与孙进程逃逸**：真实 Debian 容器运行 `procps-ng 4.0.2 /usr/bin/kill` 时，`kill -9 -<pgid>` 若不带 `--` 会将负进程组参数（例如 `-190`、`-1135`）解析为命令行选项，向主守护进程自身发送 `SIGKILL` 造成无日志猝死，或对某些 PID 直接返回失败而遗留 `sleep 300 | cat` 孙进程。修复为先过滤 `pid > 1 && pid != std::process::id()` 并执行 `kill -9 -- -<pid>`，随后补充 `child.start_kill()` 与有界等待；同时会话子进程使用 `process_group(0)` 隔离，确保清理会话树时不误伤独立会话运行的 `herdr-core`。

### 2.4 慢消费与限速背压保活
- **控制帧优先级队列**：在 `dial.rs`、`session.rs` 与 `server/stream.rs` 将发送通道拆分为控制通道（`Ping`/`Pong`）与数据通道（`Binary`），并在 `tokio::select!` 中启用 `biased;` 优先调度控制帧，避免 1 Mbit/s 限速队列积压时 `Pong` 帧在用户态通道中排队数秒。
- **非阻塞管道读取与双向活跃保活**：`session.rs` 移除管道读任务对发送端 `await` 的阻塞改用 `try_send` + `pending_out` 挂起背压；`dial.rs` 修正 `prepare_schedule` 仅在 stdout 背压暂停 WS 读取时发送非请求 RFC 6455 `Pong`；同时三端在接收合法 `Message::Binary` 帧时均刷新对端心跳活跃时间（`on_pong` / `pong_in_tx`），消除高吞吐单向/双向上行拥塞导致的误判 `heartbeat_timeout`。

### 2.5 离线撤销、状态清空与凭据安全
- **重连全量对账（`Reconciled`）**：Server 控制通道在主控端重连时下发 `Reconciled { active_clients, revoked_clients, missing_clients }`：离线期间被 `connect rm` 的客户端与因 Server `state.json` 清空而丢失的客户端被标记为 `unregistered`；离线期间被 `host revoke` 的客户端在 Server 侧即时清理，控制端拨号返回 `Permission denied`。
- **证书与 Token 安全边界**：新增 `host login --trust-fp`（及环境变量 `HERDR_RELAY_TRUST_FP`），重复登录同一中继若传入不匹配的 `--trust-fp` 直接拒绝并提示先执行 `host revoke --relay`；登录鉴权失败保持原子性，不污染本地 `host_name` 或已 pin 指纹；中继证书轮换后拒绝自动 re-TOFU 并在 `host status` `LAST ERROR` 暴露原因；黑洞条件下 `host revoke --relay` 通过有界 `unbind` 超时迅速完成本地吊销；全链路日志审计未记录任何密钥或一次性配对凭证。

---

## 3. 混沌测试场景实测结果（C01–C08）

测试命令：`conda run -n dev python3 chaos/run_chaos.py --scenarios C01,C02,C03,C04,C05,C06,C07,C08 --json-out /tmp/herdr_chaos_last.json`

| 场景 | 覆盖重点 | 结果 | 耗时 | 实测关键指标 |
| :--- | :--- | :--- | :--- | :--- |
| **C01** | 主机名规范化、在线/离线 `host rename` + `HostMeta` 推送、外部 `hc machine rename` 只读隔离、`connect rename`、同 `hpk` 重复配对守卫、非中继 SSH 冲突拦截 | **PASS** | 16.78s | `normalized_host="host_alpha.box-"`, `reused_binding_id="b_7f9f8ed25acf0628"`, `secret_leaks=0` |
| **C02** | `iptables DROP` 静默黑洞下主动探活与快速切入 `reconnecting`、后台终端 `hc run --bg` 存活、解除黑洞恢复及零误报 `needs_login` | **PASS** | 10.64s | `detect_s=2.72`, `recover_s=0.91`, `false_needs_login=0` |
| **C03** | `docker pause`（4.2s 超过 `3.0s` 心跳窗口）假死恢复、`docker network disconnect/connect` 跨断网恢复与 `hc` 重连 | **PASS** | 15.17s | `unpause_recover_s=0.06`, `net_switch_recover_s=0.31`, `ip_before="192.168.97.4"`, `ip_after="192.168.97.4"` |
| **C04** | `kill -9` 破坏性杀死守护进程后 5 路并发 `host login` `flock` 单实例收敛、`host revoke` 毫秒级整组清理 `sleep 300 \| cat` 且不影响 `herdr-core`、`host stop` 幂等 | **PASS** | 7.72s | `concurrent_logins_ok=5`, `daemon_count=1`, `revoke_pg_kill_ms=80.2`, `herdr_core_survived=true` |
| **C05** | `tc netem delay/loss` + `1mbit tbf` 限速与慢速消费读取（1.5 MiB SHA-256 端到端校验）、无误报 `heartbeat_timeout` 与低内存驻留 | **PASS** | 20.69s | `bytes=1572864`, `duration_s=14.0`, `relay_rss_mb=7.6`, `host_rss_mb=7.7` |
| **C06** | 配对中断无残留绑定、离线 `connect rm` 与服务端 `state.json` 清空重连对账（`unregistered`）、离线 `host revoke` 对账裁剪、Token/证书轮换原子性与 re-TOFU 拒绝、黑洞快速 `revoke --relay`、`hc_unavailable` 与 `hc add` 失败事务回滚 | **PASS** | 31.53s | `blackhole_revoke_ms=29.6`, `secret_leaks=0` |
| **C07** | M×N×R 随机混沌风暴（2×Relay × 2×Host × 2×Controller，22s 随机注入 `iptables`/暂停/强杀重启中继/`host rename`/`tc netem`），全量自愈收敛 | **PASS** | 37.12s | `seed=42`, `faults_injected=9`, `ops_ok=170`, `ops_err=25`, `secret_leaks=0` |
| **C08** | 全 CLI 参数矩阵与异常测试：`serve --no-tls`/环境变量、`host login` 非法/重复/`--trust-fp` 冲突/`--name` 同步、`host rename`、`host revoke` 冲突/幂等/`--codes`/`--all`、`connect add`/`rename`/`rm`/`status`、跨主机 `--replace` 防护、外部 `hc` 改名/删除判定、`dial` 退出码/stderr 隔离 | **PASS** | 13.43s | `cli_checks=50`, `secret_leaks=0` |

### 密钥与日志安全审计结论
所有场景均执行了容器内全量日志与凭据比对扫描：提取每个容器的配对字符串、`AccessToken`、`reconnect_token`、`csk`、`host_auth_sk`、`host_noise_sk` 及 `psk`，验证在 `relay.log`、`host.log`、`connect.log` 及标准输出/错误日志中的泄露数量全部为 **0**。

---

## 4. 复现方式

```bash
# 运行完整构建（静态 Linux ARM64 二进制 + 构建混沌测试镜像 + 执行 C01–C08）
make chaos

# 若使用非默认 Python 环境（如 conda dev 环境）
CHAOS_PYTHON="conda run -n dev python3" make chaos

# 仅运行指定场景或保留失败现场容器
conda run -n dev python3 chaos/run_chaos.py --scenarios C01,C04,C08 --keep-on-fail
```
