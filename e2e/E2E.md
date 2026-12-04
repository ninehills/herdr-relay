# Herdr Relay (`herdr-relay`) 端到端测试规范（E2E）

本文档是面向测试执行器的可执行端到端验收规范，对应 [spec.md](../spec.md) §5、§6、§7 的全部 9 项验收标准（AC #1–#9）及前置构建与清理流程。测试直接运行编译后的真实 `herdr-relay` 二进制与隔离的真实 `herdr-core`（`hc` `0.1.23`）被控端/控制端实例。

---

## 0. 环境约束与全局隔离基座

### 0.1 强制安全与隔离规则

1. **禁止触碰用户真实配置与状态目录**：全流程不得读写 `~/.config/herdr-core`、`~/.local/state/herdr-core`、`~/.config/herdr-relay`、`~/.local/state/herdr-relay`。
2. **使用短路径 `/tmp/hcr-e2e`**：macOS 对 `hc` socket 限制为 103 字节（Unix `sockaddr_un` 限制 104 字节），禁止使用默认 `$TMPDIR`（`/var/folders/...`）。所有临时目录、XDG 目录与 `HC_SESSION` 均保持短名称。
3. **绕过 macOS `launchd`**：所有隔离 `hc` 命令与 `herdr-relay host` 进程必须携带 `SSH_CONNECTION="127.0.0.1 1 127.0.0.1 2"`，强制 `hc server start` 直接启动 `hc serve` 而不注册 `launchd`。
4. **保留 `hc` / `herdr-core` PATH**：隔离环境必须保留 `/Users/cynic/.local/bin` 在 `PATH` 中，使 `hc --via` 远端探测脚本（`command -v herdr-core || $HOME/.local/bin/herdr-core`）可找到真实 `herdr-core`。
5. **仅使用 Python 3 标准库（TLS 1.3 需 OpenSSL 3.x）**：所有辅助脚本（PTY 交互、Base62 编解码、TLS 抓包代理、TCP 断网代理、`16 MiB + 9 B` Framed Mode 探针、限速背压流）仅使用 Python 3 标准库，不安装任何第三方包。由于 macOS 系统自带 `/usr/bin/python3` 链接 `LibreSSL 2.8.3` 不支持 TLS 1.3，统一使用 conda `dev` 环境的 `python3`（`PY3`，链接 `OpenSSL 3.x` 支持 TLS 1.3）。

### 0.2 沙箱目录与端口分配

| 角色 / 实例 | 路径 / 端口 | 说明 |
| :--- | :--- | :--- |
| 测试根目录 | `ROOT=/tmp/hcr-e2e` | 每次执行前重建，结束时彻底清理 |
| 主 Relay 1 (`R1`) | `127.0.0.1:18787`，`XDG_STATE_HOME=$ROOT/r1` | 自动自签名 TLS，贯穿 E2E-01 ~ E2E-10 |
| 主 Relay 2 (`R2`) | `127.0.0.1:18788`，`XDG_STATE_HOME=$ROOT/r2` | M×N 并发与隔离验证 |
| 证书轮换临时 Relay (`R_ROT`) | `127.0.0.1:18789`，`XDG_STATE_HOME=$ROOT/rrot` | 仅 E2E-01 使用，测完即停 |
| 抓包明文 Relay (`R_TAP`) | `127.0.0.1:18790`（`--no-tls`），代理 `127.0.0.1:18791` | 仅 E2E-03 机密性抓包使用 |
| 断网恢复 Relay (`R_CUT`) | `127.0.0.1:18792`，TCP 代理 `127.0.0.1:18793` | 仅 E2E-08 60s 断网测试使用 |
| 被控端 Host (`H`) | `HOME=$ROOT/h`，`XDG_{CONFIG,STATE,RUNTIME}=$ROOT/h/{c,s,r}`，`HC_SESSION=h1` | `hc` socket 长度 35B，`daemon.sock` 长度 40B |
| 控制端 1 (`C1`) | `HOME=$ROOT/c1`，`XDG_{CONFIG,STATE,RUNTIME}=$ROOT/c1/{c,s,r}`，`HC_SESSION=c1` | `HERDR_RELAY_TOKEN` 始终 unset |
| 控制端 2 (`C2`) | `HOME=$ROOT/c2`，`XDG_{CONFIG,STATE,RUNTIME}=$ROOT/c2/{c,s,r}`，`HC_SESSION=c2` | `HERDR_RELAY_TOKEN` 始终 unset |
| 临时 Host (`HT`) | `HOME=$ROOT/ht`，`XDG_{CONFIG,STATE,RUNTIME}=$ROOT/ht/{c,s,r}`，`HC_SESSION=ht` | 仅 E2E-01 证书轮换使用 |

### 0.3 公共 Shell 辅助函数与工具脚本

执行测试前在当前 shell 初始化以下环境与辅助函数（或在分步执行时通过 `source /tmp/hcr-e2e/env.sh` 复用）：

```bash
rm -rf /tmp/hcr-e2e
mkdir -p /tmp/hcr-e2e/{r1,r2,rrot,rtap,rcut,pids} \
         /tmp/hcr-e2e/{h,c1,c2,ht}/{c,s,r}

cat <<'EOF' > /tmp/hcr-e2e/env.sh
export REPO="/Users/cynic/src/ninehills/herdr-relay"
export BIN="$REPO/target/debug/herdr-relay"
export ROOT="/tmp/hcr-e2e"
export BASE_PATH="/Users/cynic/.local/bin:$PATH"
export SSH_CONN="127.0.0.1 1 127.0.0.1 2"
export PY3="${PY3:-$(conda run -n dev which python3 2>/dev/null || echo /Users/cynic/miniforge3/envs/dev/bin/python3)}"

run_h() {
  env -u HERDR_RELAY_TOKEN \
    HOME="$ROOT/h" XDG_CONFIG_HOME="$ROOT/h/c" XDG_STATE_HOME="$ROOT/h/s" \
    XDG_RUNTIME_DIR="$ROOT/h/r" HC_SESSION="h1" \
    SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
}

run_ht() {
  env -u HERDR_RELAY_TOKEN \
    HOME="$ROOT/ht" XDG_CONFIG_HOME="$ROOT/ht/c" XDG_STATE_HOME="$ROOT/ht/s" \
    XDG_RUNTIME_DIR="$ROOT/ht/r" HC_SESSION="ht" \
    SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
}

run_c1() {
  env -u HERDR_RELAY_TOKEN \
    HOME="$ROOT/c1" XDG_CONFIG_HOME="$ROOT/c1/c" XDG_STATE_HOME="$ROOT/c1/s" \
    XDG_RUNTIME_DIR="$ROOT/c1/r" HC_SESSION="c1" \
    SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
}

run_c2() {
  env -u HERDR_RELAY_TOKEN \
    HOME="$ROOT/c2" XDG_CONFIG_HOME="$ROOT/c2/c" XDG_STATE_HOME="$ROOT/c2/s" \
    XDG_RUNTIME_DIR="$ROOT/c2/r" HC_SESSION="c2" \
    SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
}

wait_log_pattern() {
  local logfile="$1" pattern="$2" timeout_s="${3:-10}"
  python3 - "$logfile" "$pattern" "$timeout_s" <<'PY'
import sys, time, pathlib
log, pat, timeout = pathlib.Path(sys.argv[1]), sys.argv[2], float(sys.argv[3])
deadline = time.monotonic() + timeout
while time.monotonic() < deadline:
    if log.exists() and pat in log.read_text(errors="replace"):
        sys.exit(0)
    time.sleep(0.1)
sys.stderr.write(f"timeout waiting for {pat!r} in {log}\n")
if log.exists():
    sys.stderr.write(log.read_text(errors="replace"))
sys.exit(1)
PY
}
EOF
source /tmp/hcr-e2e/env.sh
```

同时写入通用 PTY 执行器 `/tmp/hcr-e2e/pty_run.py`（用于 `host login` 交互提示、`hc attach` 和 TTY 版 `connect add --replace`）：

```bash
cat <<'PY' > /tmp/hcr-e2e/pty_run.py
#!/usr/bin/env python3
"""Run a command inside a PTY; optionally wait for trigger text and send input."""
import os, pty, select, signal, subprocess, sys, time, json

def main():
    # Usage: pty_run.py <timeout_s> <trigger_or_empty> <send_hex_or_empty> -- <cmd...>
    sep = sys.argv.index("--")
    timeout_s = float(sys.argv[1])
    trigger = sys.argv[2].encode()
    send_bytes = bytes.fromhex(sys.argv[3]) if sys.argv[3] else b""
    cmd = sys.argv[sep + 1:]

    master_fd, slave_fd = pty.openpty()
    proc = subprocess.Popen(
        cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True
    )
    os.close(slave_fd)

    buf = bytearray()
    sent = not bool(send_bytes)
    deadline = time.monotonic() + timeout_s
    t_trigger = None

    try:
        while time.monotonic() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.05)
            if master_fd in r:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
                buf.extend(chunk)
                if not sent and (not trigger or trigger in buf):
                    t_trigger = time.monotonic()
                    os.write(master_fd, send_bytes)
                    sent = True
            if proc.poll() is not None:
                # drain remaining output
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if master_fd not in r2:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                break
        else:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    finally:
        os.close(master_fd)

    rc = proc.wait()
    out = {"rc": rc, "output": buf.decode("utf-8", errors="replace"), "sent": sent}
    print(json.dumps(out))

if __name__ == "__main__":
    main()
PY
chmod +x /tmp/hcr-e2e/pty_run.py
```

---

## E2E-00：前置检查、构建与隔离 `hc` 集群初始化

**目标**：确认编译产物、CLI 子命令结构（含隐藏 `connect dial`）、真实 `hc` / `herdr-core` 可用性，并启动 3 个相互隔离的 `hc` 服务端（Host `H`、Controller `C1`、Controller `C2`）。

### 执行步骤

1. 构建 `herdr-relay`：
   ```bash
   cd "$REPO" && cargo build
   test -x "$BIN"
   ```
2. 验证 CLI `--help` 与隐藏命令：
   ```bash
   "$BIN" --help
   "$BIN" serve --help
   "$BIN" host --help
   CONNECT_HELP="$("$BIN" connect --help)"
   printf '%s\n' "$CONNECT_HELP"
   # connect --help 中必须包含 add/status/rm，不得列出 dial；但 connect dial --help 可直接调用
   echo "$CONNECT_HELP" | grep -qw "add"
   echo "$CONNECT_HELP" | grep -qw "status"
   echo "$CONNECT_HELP" | grep -qw "rm"
   ! echo "$CONNECT_HELP" | grep -Eq '^\s+dial\b'
   "$BIN" connect dial --help
   ```
3. 验证 `hc`、`herdr-core` 与 TLS 1.3 `PY3` 运行环境：
   ```bash
   PATH="$BASE_PATH" which hc
   PATH="$BASE_PATH" which herdr-core
   PATH="$BASE_PATH" hc --version
   "$PY3" -c "import ssl; print(ssl.OPENSSL_VERSION); assert ssl.HAS_TLSv1_3"
   ```
4. 启动隔离的 Host `H`、Controller `C1`、Controller `C2` 三个 `hc` 实例并核对各自 `core.id`：
   ```bash
   run_h  hc server start
   run_c1 hc server start
   run_c2 hc server start
   ```
   ```bash
   python3 - <<'PY'
   import json, pathlib
   ids = {}
   for name, p in [
       ("H",  "/tmp/hcr-e2e/h/s/herdr-core/h1/core.json"),
       ("C1", "/tmp/hcr-e2e/c1/s/herdr-core/c1/core.json"),
       ("C2", "/tmp/hcr-e2e/c2/s/herdr-core/c2/core.json"),
   ]:
       data = json.loads(pathlib.Path(p).read_text())
       ids[name] = data["id"]
       assert len(data["id"]) == 32, f"{name} invalid core.id: {data}"
   assert len(set(ids.values())) == 3, f"duplicate core.id: {ids}"
   print("Isolated hc core.ids:", ids)
   PY
   ```

### 判定标准（Pass / Fail）

- `cargo build` 退出码 `0`，`$BIN` 存在且可执行。
- `herdr-relay connect --help` 不显示 `dial`，`herdr-relay connect dial --help` 返回 `0`。
- `hc` 与 `herdr-core` 均在 `/Users/cynic/.local/bin` 下可执行，版本为 `hc 0.1.23`。
- `H`、`C1`、`C2` 三个隔离 `hc` 均成功启动且拥有 3 个互不相同的 32 位 Hex `core.id`；`ps aux | grep hc-launchd` 不包含本次 `/tmp/hcr-e2e` 进程。

---

## E2E-01：零配置 TLS 与类 SSH SPKI 指纹锁定（对应 AC #1）

**目标**：验证自动生成证书与 `access_token`、启动日志不泄露明文 Token、非交互拒绝、交互 `[y/N]` 拒绝与接受锁定、证书轮换时 Host/Controller 均拒绝且不降级、以及 `--no-tls` 拒绝非 loopback 地址。

### 执行步骤

1. **启动 `R1` 并校验自动生成产物与启动 Banner**：
   ```bash
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/r1" \
     "$BIN" serve --listen 127.0.0.1:18787 > "$ROOT/r1.log" 2>&1 &
   echo $! > "$ROOT/pids/r1.pid"
   wait_log_pattern "$ROOT/r1.log" "Listening on wss://127.0.0.1:18787" 10
   cat "$ROOT/r1.log"

   test -f "$ROOT/r1/herdr-relay/tls/cert.pem"
   test -f "$ROOT/r1/herdr-relay/tls/key.pem"
   test -f "$ROOT/r1/herdr-relay/access_token"
   R1_TOKEN="$(tr -d '\r\n' < "$ROOT/r1/herdr-relay/access_token")"
   R1_FP="$(sed -n 's/^TLS SPKI SHA-256: //p' "$ROOT/r1.log" | head -n1)"
   test "${#R1_FP}" -eq 64
   grep -q "Host AccessToken: <saved at $ROOT/r1/herdr-relay/access_token>" "$ROOT/r1.log"
   ! grep -Fq "$R1_TOKEN" "$ROOT/r1.log"
   ```
2. **非交互 `host login` 拒绝且不写入 `relays.json`**：
   ```bash
   ! run_h "$BIN" host login wss://127.0.0.1:18787 --token "$R1_TOKEN" < /dev/null \
     > "$ROOT/e01_nontty.out" 2> "$ROOT/e01_nontty.err"
   cat "$ROOT/e01_nontty.err"
   test ! -f "$ROOT/h/c/herdr-relay/relays.json"
   ```
3. **交互 PTY 回答空回车（默认 `N`）与 `N` 均拒绝且不保存**：
   ```bash
   for reply_hex in "0a" "4e0a"; do
     OUT="$(run_h "$ROOT/pty_run.py" 10 "[y/N]" "$reply_hex" -- \
       "$BIN" host login wss://127.0.0.1:18787 --token "$R1_TOKEN")"
     python3 - "$OUT" "$R1_FP" <<'PY'
     import json, sys
     res = json.loads(sys.argv[1])
     fp = sys.argv[2]
     assert res["rc"] != 0, f"expected refusal, got {res}"
     assert "The authenticity of relay 'wss://127.0.0.1:18787' can't be established." in res["output"]
     assert f"TLS SPKI SHA-256 fingerprint: {fp}" in res["output"]
     assert "Trust this certificate and save fingerprint? [y/N]" in res["output"]
   PY
     test ! -f "$ROOT/h/c/herdr-relay/relays.json"
   done
   ```
4. **交互 PTY 核对 64-hex SPKI 指纹并输入 `y` 锁定保存**：
   ```bash
   OUT="$(run_h "$ROOT/pty_run.py" 15 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18787 --token "$R1_TOKEN")"
   python3 - "$OUT" "$R1_FP" "$ROOT/h/c/herdr-relay/relays.json" <<'PY'
   import json, pathlib, sys
   res, fp, rpath = json.loads(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
   assert res["rc"] == 0, f"login failed: {res}"
   assert f"TLS SPKI SHA-256 fingerprint: {fp}" in res["output"]
   assert "Connected to wss://127.0.0.1:18787 (fingerprint saved)" in res["output"]
   assert "herdr-relay connect add " in res["output"]
   relays = json.loads(rpath.read_text())
   assert relays["relays"]["wss://127.0.0.1:18787"]["relay_fp"] == fp
   PY
   test -S "$ROOT/h/c/herdr-relay/daemon.sock"
   ```
5. **证书轮换验证（独立临时 Relay `R_ROT` + `HT`，避免污染 `R1`）**：
   ```bash
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/rrot" \
     "$BIN" serve --listen 127.0.0.1:18789 > "$ROOT/rrot1.log" 2>&1 &
   echo $! > "$ROOT/pids/rrot.pid"
   wait_log_pattern "$ROOT/rrot1.log" "Listening on wss://127.0.0.1:18789" 10
   ROT_TOKEN="$(tr -d '\r\n' < "$ROOT/rrot/herdr-relay/access_token")"
   ROT_FP_OLD="$(sed -n 's/^TLS SPKI SHA-256: //p' "$ROOT/rrot1.log" | head -n1)"

   # HT 首次登录并锁定旧指纹，随后生成两个旧指纹配对串（1 个立即配对，1 个留作轮换后测 connect add）
   run_ht "$ROOT/pty_run.py" 15 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18789 --token "$ROT_TOKEN" --json > "$ROOT/rot_l1.json"
   PAIR_ROT_1="$(python3 -c 'import json,sys; s=json.loads(open(sys.argv[1]).read())["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$ROOT/rot_l1.json")"
   PAIR_ROT_2="$(run_ht "$BIN" host login wss://127.0.0.1:18789 --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"

   # C1 先用旧证书绑定 rotbox（使用 connect dial 验证无需 hc 也可直连，同时用 connect add 校验真实 hc 路径）
   run_ht hc server start
   ROT_BIND="$(run_c1 "$BIN" connect add "$PAIR_ROT_1" --name rotbox --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["binding_id"])')"
   run_c1 "$BIN" connect dial "$ROT_BIND" "echo rot-before" | grep -qx "rot-before"

   # 停止 R_ROT，删除证书并重启生成新证书
   kill -TERM "$(cat "$ROOT/pids/rrot.pid")" && wait "$(cat "$ROOT/pids/rrot.pid")" 2>/dev/null || true
   rm -f "$ROOT/rrot/herdr-relay/tls/cert.pem" "$ROOT/rrot/herdr-relay/tls/key.pem"
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/rrot" \
     "$BIN" serve --listen 127.0.0.1:18789 > "$ROOT/rrot2.log" 2>&1 &
   echo $! > "$ROOT/pids/rrot.pid"
   wait_log_pattern "$ROOT/rrot2.log" "Listening on wss://127.0.0.1:18789" 10
   ROT_FP_NEW="$(sed -n 's/^TLS SPKI SHA-256: //p' "$ROOT/rrot2.log" | head -n1)"
   test "$ROT_FP_OLD" != "$ROT_FP_NEW"

   # Host 再次 login（即使在 PTY 下）必须直接因指纹不匹配失败，且不得再次弹出 [y/N]
   ROT_HOST_OUT="$(run_ht "$ROOT/pty_run.py" 10 "" "" -- "$BIN" host login wss://127.0.0.1:18789)"
   python3 - "$ROT_HOST_OUT" <<'PY'
   import json, sys
   res = json.loads(sys.argv[1])
   assert res["rc"] != 0, f"host must reject rotated cert: {res}"
   assert "[y/N]" not in res["output"], f"host must not re-prompt on cert rotation: {res}"
   PY

   # Controller 使用携带旧指纹的 PAIR_ROT_2 执行 connect add 必须立即拒绝
   ! run_c1 "$BIN" connect add "$PAIR_ROT_2" --name rotbox2 < /dev/null 2> "$ROOT/rot_add.err"
   cat "$ROOT/rot_add.err"

   # Controller 已绑定 rotbox 执行 connect dial 必须立即以 255 拒绝握手
   set +e
   run_c1 "$BIN" connect dial "$ROT_BIND" "echo should-fail" < /dev/null > /dev/null 2> "$ROOT/rot_dial.err"
   DIAL_RC=$?
   set -e
   test "$DIAL_RC" -eq 255
   cat "$ROOT/rot_dial.err"

   # 清理临时 R_ROT / HT / rotbox
   run_c1 "$BIN" connect rm rotbox
   HT_DAEMON_PID="$(lsof -t "$ROOT/ht/c/herdr-relay/daemon.sock" 2>/dev/null || true)"
   [ -n "$HT_DAEMON_PID" ] && kill -TERM "$HT_DAEMON_PID" 2>/dev/null || true
   run_ht hc server stop 2>/dev/null || true
   kill -TERM "$(cat "$ROOT/pids/rrot.pid")" 2>/dev/null || true
   rm -f "$ROOT/pids/rrot.pid"
   ```
6. **验证 `--no-tls` 拒绝非 loopback 地址**：
   ```bash
   ! env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/r_bad" \
     "$BIN" serve --no-tls --listen 0.0.0.0:18799 2> "$ROOT/notls_bad.err"
   grep -qi "loopback" "$ROOT/notls_bad.err"
   ```

### 判定标准（Pass / Fail）

- `R1` 自动创建 `tls/cert.pem`、`tls/key.pem`、`access_token`，Banner 打印 64 位小写 Hex SPKI 与 `<saved at ...>`，无明文 Token。
- 非交互及 PTY 回答空回车 / `N` 均退出非零且不生成 `relays.json`；输入 `y` 后 `relays.json` 锁定与 `R1` 一致的完整 64 位指纹。
- 证书轮换后（`ROT_FP_NEW != ROT_FP_OLD`），Host 不再弹出 `[y/N]` 直接失败，Controller `connect add` 与 `connect dial`（退出码 `255`）均拒绝连接。
- `--no-tls --listen 0.0.0.0:18799` 启动即报错退出，提示仅允许 loopback。

---

## E2E-02：AccessToken 最小范围验证（对应 AC #2）

**目标**：验证 Host 错 Token 返回 `auth_failed`、缺 Token 失败，且 Controller 全程不配置 `HERDR_RELAY_TOKEN`（环境变量与本地文件均不含 `access_token`）仍可完成配对与 `hc` 远程执行。

### 执行步骤

1. **启动 `R2`**：
   ```bash
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/r2" \
     "$BIN" serve --listen 127.0.0.1:18788 > "$ROOT/r2.log" 2>&1 &
   echo $! > "$ROOT/pids/r2.pid"
   wait_log_pattern "$ROOT/r2.log" "Listening on wss://127.0.0.1:18788" 10
   R2_TOKEN="$(tr -d '\r\n' < "$ROOT/r2/herdr-relay/access_token")"
   R2_FP="$(sed -n 's/^TLS SPKI SHA-256: //p' "$ROOT/r2.log" | head -n1)"
   ```
2. **Host 使用错误 `--token` 登录 `R2` 必须返回 `auth_failed` 且不持久化 `R2`**：
   ```bash
   BAD_TOK_OUT="$(run_h "$ROOT/pty_run.py" 10 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18788 --token wrong-access-token)"
   python3 - "$BAD_TOK_OUT" "$ROOT/h/c/herdr-relay/relays.json" <<'PY'
   import json, pathlib, sys
   res = json.loads(sys.argv[1])
   assert res["rc"] != 0, f"expected auth failure: {res}"
   assert "auth_failed" in res["output"], f"expected auth_failed in output: {res}"
   relays = json.loads(pathlib.Path(sys.argv[2]).read_text())
   assert "wss://127.0.0.1:18788" not in relays["relays"], "failed login must not save relay"
   PY
   ```
3. **非交互缺少 Token 必须失败**：
   ```bash
   ! run_h "$BIN" host login wss://127.0.0.1:18788 < /dev/null 2> "$ROOT/e02_notok.err"
   cat "$ROOT/e02_notok.err"
   ```
4. **Controller 零 Token 验证**：
   - 使用 `H` 已登录的 `R1` 签发配对串（免重复输入 Token）：
     ```bash
     PAIR_AC2="$(run_h "$BIN" host login wss://127.0.0.1:18787 --json \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"
     ```
   - 在 `HERDR_RELAY_TOKEN` 明确 unset 的 `C1` 中完成 `connect add` 并执行真实 `hc exec --on`：
     ```bash
     ADD_AC2="$(run_c1 "$BIN" connect add "$PAIR_AC2" --name ac2box --json)"
     printf '%s\n' "$ADD_AC2"
     run_c1 hc exec --on ac2box -- sh -c "echo zero-token-ok" | grep -qx "zero-token-ok"
     # 检查 C1 整个配置目录不含 R1_TOKEN
     ! grep -RFq "$R1_TOKEN" "$ROOT/c1/c/herdr-relay"
     # 清理临时绑定（避免后续 E2E-05 同 core.id 冲突）
     run_c1 "$BIN" connect rm ac2box
     ```

### 判定标准（Pass / Fail）

- 错误 `--token` 返回非零且输出包含 `auth_failed`，`relays.json` 未写入 `R2`。
- 非交互缺 Token 失败退出。
- `C1` 在 `HERDR_RELAY_TOKEN` 未设置且配置目录零 Token 的情况下，`connect add` 与 `hc exec --on` 全部成功。

---

## E2E-03：E2EE 机密性与防伪造（对应 AC #3）

**目标**：
1. **机密性**：在真实 `--no-tls` Relay 前部署本地 TLS 终结抓包代理，捕获所有经 Relay 转发的 WebSocket Binary Frame 明文字节，验证经真实 `hc exec --on` 与 `hc file write --on` 传输的敏感负载及 `jsonrpc` 明文均零泄露。
2. **防伪造**：验证恶意 Relay 无 `psk` 劫持配对流被 Host 拒绝、盗用 `reconnect_token` 无 `csk` 发起数据流在 Host 握手失败且零子进程派生。

### 执行步骤

1. **启动 `R_TAP`（`--no-tls`）与 Python TLS 终结抓包代理（复用 `R1` 自动生成的 ECDSA P-256 证书）**：
   ```bash
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/rtap" \
     "$BIN" serve --no-tls --listen 127.0.0.1:18790 > "$ROOT/rtap.log" 2>&1 &
   echo $! > "$ROOT/pids/rtap.pid"
   wait_log_pattern "$ROOT/rtap.log" "Listening on ws://127.0.0.1:18790" 10
   TAP_TOKEN="$(tr -d '\r\n' < "$ROOT/rtap/herdr-relay/access_token")"

   cat <<'PY' > "$ROOT/ws_tls_tap.py"
   #!/usr/bin/env python3
   """TLS-terminating TCP proxy to --no-tls Relay that extracts all WS Binary Frame payloads."""
   import json, os, socket, ssl, struct, sys, threading

   CERT, KEY = sys.argv[1], sys.argv[2]
   LISTEN_PORT, UPSTREAM_PORT = int(sys.argv[3]), int(sys.argv[4])
   DUMP_BIN, META_JSON = sys.argv[5], sys.argv[6]

   lock = threading.Lock()
   stats = {"binary_frames": 0, "total_binary_bytes": 0}
   dump_f = open(DUMP_BIN, "wb")

   def parse_ws_stream(data_buf, state):
       """Incremental RFC 6455 frame parser; unmasks masked frames and dumps opcode 0x2."""
       if not state["upgraded"]:
           idx = data_buf.find(b"\r\n\r\n")
           if idx == -1:
               return
           del data_buf[:idx + 4]
           state["upgraded"] = True
       while True:
           if len(data_buf) < 2:
               return
           b0, b1 = data_buf[0], data_buf[1]
           opcode = b0 & 0x0F
           masked = bool(b1 & 0x80)
           plen = b1 & 0x7F
           off = 2
           if plen == 126:
               if len(data_buf) < 4:
                   return
               plen = struct.unpack("!H", data_buf[2:4])[0]
               off = 4
           elif plen == 127:
               if len(data_buf) < 10:
                   return
               plen = struct.unpack("!Q", data_buf[2:10])[0]
               off = 10
           mask_len = 4 if masked else 0
           if len(data_buf) < off + mask_len + plen:
               return
           mask_key = bytes(data_buf[off:off + 4]) if masked else b""
           payload = bytearray(data_buf[off + mask_len:off + mask_len + plen])
           del data_buf[:off + mask_len + plen]
           if masked:
               for i in range(len(payload)):
                   payload[i] ^= mask_key[i & 3]
           if opcode == 0x2:
               with lock:
                   dump_f.write(payload)
                   dump_f.flush()
                   stats["binary_frames"] += 1
                   stats["total_binary_bytes"] += len(payload)
                   with open(META_JSON, "w") as mf:
                       json.dump(stats, mf)

   def pipe(src, dst):
       buf = bytearray()
       state = {"upgraded": False}
       try:
           while True:
               chunk = src.recv(65536)
               if not chunk:
                   break
               dst.sendall(chunk)
               buf.extend(chunk)
               parse_ws_stream(buf, state)
       except OSError:
           pass
       finally:
           try:
               dst.shutdown(socket.SHUT_WR)
           except OSError:
               pass

   def handle(conn, ctx):
       try:
           tls_conn = ctx.wrap_socket(conn, server_side=True)
           up = socket.create_connection(("127.0.0.1", UPSTREAM_PORT), timeout=10)
       except OSError:
           conn.close()
           return
       t1 = threading.Thread(target=pipe, args=(tls_conn, up), daemon=True)
       t2 = threading.Thread(target=pipe, args=(up, tls_conn), daemon=True)
       t1.start(); t2.start()
       t1.join(); t2.join()
       tls_conn.close(); up.close()

   def main():
       ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
       ctx.load_cert_chain(CERT, KEY)
       srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
       srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
       srv.bind(("127.0.0.1", LISTEN_PORT))
       srv.listen(64)
       print(f"TAP_PROXY_READY 127.0.0.1:{LISTEN_PORT}", flush=True)
       while True:
           conn, _ = srv.accept()
           threading.Thread(target=handle, args=(conn, ctx), daemon=True).start()

   if __name__ == "__main__":
       main()
   PY

   "$PY3" "$ROOT/ws_tls_tap.py" \
     "$ROOT/r1/herdr-relay/tls/cert.pem" "$ROOT/r1/herdr-relay/tls/key.pem" \
     18791 18790 "$ROOT/tap_frames.bin" "$ROOT/tap_meta.json" > "$ROOT/tap_proxy.log" 2>&1 &
   echo $! > "$ROOT/pids/tap_proxy.pid"
   wait_log_pattern "$ROOT/tap_proxy.log" "TAP_PROXY_READY" 10
   ```
2. **通过抓包代理配对并执行含金丝雀明文的真实 `hc exec --on` 与 `hc file write --on`**：
   ```bash
   TAP_LOGIN="$(run_h "$ROOT/pty_run.py" 15 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18791 --token "$TAP_TOKEN" --json)"
   PAIR_TAP="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1])["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$TAP_LOGIN")"

   run_c1 "$BIN" connect add "$PAIR_TAP" --name tapbox --json
   run_c1 hc exec --on tapbox -- sh -c "echo SECRET_E2EE_CANARY_9911" \
     | grep -qx "SECRET_E2EE_CANARY_9911"
   printf 'SECRET_FILE_BODY_4422\n' | run_c1 hc file write --on tapbox "$ROOT/tap_secret.txt" --json
   grep -qx "SECRET_FILE_BODY_4422" "$ROOT/tap_secret.txt"
   ```
3. **断言抓取到的 Binary Frame 非空且不含任何明文**：
   ```bash
   python3 - "$ROOT/tap_frames.bin" "$ROOT/tap_meta.json" <<'PY'
   import json, pathlib, sys
   raw = pathlib.Path(sys.argv[1]).read_bytes()
   meta = json.loads(pathlib.Path(sys.argv[2]).read_text())
   assert meta["binary_frames"] > 0 and meta["total_binary_bytes"] > 0, f"no binary frames tapped: {meta}"
   for needle in [b"SECRET_E2EE_CANARY_9911", b"SECRET_FILE_BODY_4422", b"tap_secret.txt", b"jsonrpc", b"server.status"]:
       assert needle not in raw, f"PLAINTEXT LEAKED in relayed binary frames: {needle!r}"
   print("E2EE wire tap verified:", meta)
   PY
   ```
   清理临时抓包通道与 `tapbox`：
   ```bash
   run_c1 "$BIN" connect rm tapbox
   run_h "$BIN" host revoke --relay wss://127.0.0.1:18791
   kill -TERM "$(cat "$ROOT/pids/tap_proxy.pid")" "$(cat "$ROOT/pids/rtap.pid")" 2>/dev/null || true
   rm -f "$ROOT/pids/tap_proxy.pid" "$ROOT/pids/rtap.pid"
   ```
4. **恶意 Relay 防伪造验证（无 `psk` 抢注配对 + 盗用 `reconnect_token` 无 `csk` 零子进程派生）**：
   ```bash
   cd "$REPO" && cargo test --test integration ac3_malicious_relay_pair_hijack_and_stolen_reconnect_token -- --nocapture
   ```

### 判定标准（Pass / Fail）

- `hc exec --on tapbox` 返回 `SECRET_E2EE_CANARY_9911`，`hc file write --on tapbox` 写入 `SECRET_FILE_BODY_4422`。
- 抓包代理捕获 `binary_frames > 0` 且 `tap_frames.bin` 中上述全部明文与 `jsonrpc` 出现次数均为 `0`。
- `ac3_malicious_relay_pair_hijack_and_stolen_reconnect_token` 通过（证明恶意 Relay 无 `psk` 抢注被 Host 拒绝并发送 `revoke_client`，盗用 `reconnect_token` 发起数据流在 Host 握手失败且派生 `0` 个本地子进程）。

---

## E2E-04：一次性 Base62 配对字符串（对应 AC #4）

**目标**：验证 Base62 解码字段完整性、两台 Controller 并发兑换同一配对字符串严格至多 1 台成功（另一台返回 `code_invalid`）、以及过期配对字符串拒绝（客户端 `code_expired` + 服务端 TTL 过期校验）。

### 执行步骤

1. **生成配对字符串并在 Python 中按 `0-9A-Za-z` 大端解码校验全部字段**：
   ```bash
   LOGIN_E04="$(run_h "$BIN" host login wss://127.0.0.1:18787 --json)"
   PAIR_RACE="$(python3 - "$LOGIN_E04" "$R1_FP" <<'PY'
   import json, sys, time
   ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
   def b62_decode(s):
       n = 0
       for ch in s:
           idx = ALPHABET.find(ch)
           assert idx >= 0, f"non-base62 char: {ch!r}"
           n = n * 62 + idx
       length = (n.bit_length() + 7) // 8
       return n.to_bytes(max(length, 1), "big")

   data = json.loads(sys.argv[1])
   fp = sys.argv[2]
   token = data["pairing_string"]
   payload = json.loads(b62_decode(token).decode("utf-8"))
   required = {"v", "url", "fp", "code", "hpk", "psk", "host", "exp"}
   assert set(payload.keys()) == required, f"unexpected keys: {payload.keys()}"
   assert payload["v"] == 1
   assert payload["url"] == "wss://127.0.0.1:18787"
   assert payload["fp"] == fp
   assert payload["exp"] > int(time.time())
   print(token)
   PY
   )"
   ```
2. **并发竞态：`C1` 与 `C2` 同时执行 `connect add "$PAIR_RACE"`**：
   ```bash
   run_c1 "$BIN" connect add "$PAIR_RACE" --name racebox --json > "$ROOT/race_c1.out" 2> "$ROOT/race_c1.err" &
   P_C1=$!
   run_c2 "$BIN" connect add "$PAIR_RACE" --name racebox --json > "$ROOT/race_c2.out" 2> "$ROOT/race_c2.err" &
   P_C2=$!
   set +e
   wait "$P_C1"; RC1=$?
   wait "$P_C2"; RC2=$?
   set -e
   python3 - "$RC1" "$RC2" "$ROOT/race_c1.err" "$ROOT/race_c2.err" <<'PY'
   import pathlib, sys
   rc1, rc2 = int(sys.argv[1]), int(sys.argv[2])
   e1, e2 = pathlib.Path(sys.argv[3]).read_text(), pathlib.Path(sys.argv[4]).read_text()
   assert (rc1 == 0) ^ (rc2 == 0), f"expected strictly 1 winner: rc1={rc1} ({e1}), rc2={rc2} ({e2})"
   loser_err = e2 if rc1 == 0 else e1
   assert "code_invalid" in loser_err, f"loser must fail with code_invalid, got: {loser_err}"
   print(f"Race passed: winner={'C1' if rc1 == 0 else 'C2'}, loser_err={loser_err.strip()}")
   PY
   # 清理竞态获胜方的临时绑定
   if [ "$RC1" -eq 0 ]; then run_c1 "$BIN" connect rm racebox; else run_c2 "$BIN" connect rm racebox; fi
   ```
3. **构造过期 Base62 配对字符串（`exp = now - 60`）验证 `code_expired`，并执行服务端短 TTL 过期集成校验**：
   ```bash
   PAIR_EXPIRED="$(python3 - "$PAIR_RACE" <<'PY'
   import json, sys, time
   ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
   def b62_decode(s):
       n = 0
       for ch in s: n = n * 62 + ALPHABET.index(ch)
       return n.to_bytes(max((n.bit_length() + 7) // 8, 1), "big")
   def b62_encode(b):
       n = int.from_bytes(b, "big")
       chars = []
       while n:
           n, r = divmod(n, 62)
           chars.append(ALPHABET[r])
       return "".join(reversed(chars)) or "0"
   p = json.loads(b62_decode(sys.argv[1]).decode())
   p["exp"] = int(time.time()) - 60
   print(b62_encode(json.dumps(p, separators=(",", ":")).encode()))
   PY
   )"
   ! run_c1 "$BIN" connect add "$PAIR_EXPIRED" --name expbox 2> "$ROOT/exp.err"
   grep -q "code_expired" "$ROOT/exp.err"

   cd "$REPO" && cargo test --test integration ac4_base62_one_time_race_and_expiry -- --nocapture
   ```

### 判定标准（Pass / Fail）

- Base62 解码包含且仅包含 `v:1, url, fp, code, hpk, psk, host, exp` 8 个字段。
- 并发竞态严格 1 胜 1 败，失败方错误含 `code_invalid`。
- 过期配对字符串客户端返回 `code_expired`，服务端 TTL 过期集成测试通过。

---

## E2E-05：M × N 并发与双端状态可观测（对应 AC #5）

**目标**：同一台 Host `H` 同时登录 `R1`（`18787`）与 `R2`（`18788`）；`C1` 经 `R1`、`C2` 经 `R2` 并发执行真实 `hc ls`、`hc exec --on`、`hc file write/read/edit --on`、`hc run --on --bg`、`hc put`、`hc attach`（PTY 校验输出并 `Ctrl+\` 分离）、`hc kill`；同时核对双端 `host status` 与 `connect status`（文本与 `--json`）。

### 执行步骤

1. **Host `H` 登录 `R2`（保留已有 `R1` 连接），分别签发配对串给 `C1` 与 `C2`**：
   ```bash
   # H 首次交互登录 R2
   R2_LOGIN="$(run_h "$ROOT/pty_run.py" 15 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18788 --token "$R2_TOKEN" --json)"
   PAIR_C2="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1])["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$R2_LOGIN")"

   # H 在已连接的 R1 上增发配对串给 C1
   PAIR_C1="$(run_h "$BIN" host login wss://127.0.0.1:18787 --json \
     | python3 -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"

   C1_ADD="$(run_c1 "$BIN" connect add "$PAIR_C1" --name host-r1 --json)"
   C2_ADD="$(run_c2 "$BIN" connect add "$PAIR_C2" --name host-r2 --json)"
   printf '%s\n' "$C1_ADD" > "$ROOT/c1_add.json"
   printf '%s\n' "$C2_ADD" > "$ROOT/c2_add.json"

   C1_CID="$(python3 -c 'import json; print(json.load(open("/tmp/hcr-e2e/c1_add.json"))["client_id"])')"
   C1_BID="$(python3 -c 'import json; print(json.load(open("/tmp/hcr-e2e/c1_add.json"))["binding_id"])')"
   C2_CID="$(python3 -c 'import json; print(json.load(open("/tmp/hcr-e2e/c2_add.json"))["client_id"])')"
   C2_BID="$(python3 -c 'import json; print(json.load(open("/tmp/hcr-e2e/c2_add.json"))["binding_id"])')"
   ```
2. **并发执行全量真实 `hc` 远程操作（`C1` via `R1` & `C2` via `R2`）**：
   ```bash
   printf 'put-payload-c1\n' > "$ROOT/put_c1.txt"
   printf 'put-payload-c2\n' > "$ROOT/put_c2.txt"

   run_hc_suite() {
     local fn="$1" m="$2" tag="$3" putfile="$4"
     "$fn" hc ls --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert any(x['name']=='$m' and x['state']=='connected' for x in d['machines']), d"
     "$fn" hc exec --on "$m" -- sh -c "echo hello-from-host-$tag && uname -s" | grep -q "hello-from-host-$tag"
     printf 'line1-%s\nline2-old\n' "$tag" | "$fn" hc file write --on "$m" "$ROOT/f_${tag}.txt" --json
     "$fn" hc file edit --on "$m" --old "line2-old" --new "line2-new-$tag" "$ROOT/f_${tag}.txt" --json
     "$fn" hc file read --on "$m" "$ROOT/f_${tag}.txt" --json | grep -q "line2-new-$tag"

     local run_json tid
     run_json="$("$fn" hc run --on "$m" --bg --json -- sh -c "echo ATTACH_READY_${tag}; sleep 30")"
     tid="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("address") or "{}/{}".format(sys.argv[2], d.get("id")))' "$run_json" "$m")"
     "$fn" hc put "$tid" "$putfile" --json | grep -q "put_${tag}.txt"

     # PTY 附加验证实时屏幕输出并用 Ctrl+\ (\x1c) 干净分离
     local att_out
     att_out="$("$fn" "$ROOT/pty_run.py" 10 "ATTACH_READY_${tag}" "1c" -- hc attach "$tid")"
     python3 - "$att_out" "ATTACH_READY_${tag}" <<'PY'
     import json, sys
     res = json.loads(sys.argv[1])
     assert sys.argv[2] in res["output"], f"attach missing screen output: {res}"
     assert res["rc"] == 0, f"attach detach rc != 0: {res}"
   PY
     "$fn" hc kill "$tid" --json
   }

   run_hc_suite run_c1 host-r1 c1 "$ROOT/put_c1.txt" > "$ROOT/suite_c1.log" 2>&1 &
   S1=$!
   run_hc_suite run_c2 host-r2 c2 "$ROOT/put_c2.txt" > "$ROOT/suite_c2.log" 2>&1 &
   S2=$!
   wait "$S1"
   wait "$S2"
   ```
3. **验证双端状态可观测性（文本表格与 `--json`）**：
   ```bash
   run_h  "$BIN" host status
   run_c1 "$BIN" connect status
   run_c2 "$BIN" connect status

   HOST_ST="$(run_h "$BIN" host status --json)"
   C1_ST="$(run_c1 "$BIN" connect status --json)"
   C2_ST="$(run_c2 "$BIN" connect status --json)"

   python3 - "$HOST_ST" "$C1_ST" "$C2_ST" "$R1_FP" "$R2_FP" "$C1_CID" "$C1_BID" "$C2_CID" "$C2_BID" <<'PY'
   import json, sys
   hs, c1s, c2s = json.loads(sys.argv[1]), json.loads(sys.argv[2]), json.loads(sys.argv[3])
   r1_fp, r2_fp, c1_cid, c1_bid, c2_cid, c2_bid = sys.argv[4:]

   assert hs["daemon_running"] is True
   relays = {r["relay_url"]: r for r in hs["relays"]}
   assert relays["wss://127.0.0.1:18787"]["state"] == "connected"
   assert relays["wss://127.0.0.1:18787"]["relay_fp"] == r1_fp
   assert relays["wss://127.0.0.1:18788"]["state"] == "connected"
   assert relays["wss://127.0.0.1:18788"]["relay_fp"] == r2_fp

   clients = {c["client_id"]: c for c in hs["clients"]}
   assert clients[c1_cid]["state"] == "connected" and clients[c1_cid]["active_streams"] >= 1
   assert clients[c2_cid]["state"] == "connected" and clients[c2_cid]["active_streams"] >= 1

   m1 = {m["name"]: m for m in c1s["machines"]}["host-r1"]
   assert m1["state"] == "connected" and m1["relay_fp"] == r1_fp and m1["client_id"] == c1_cid and m1["binding_id"] == c1_bid
   m2 = {m["name"]: m for m in c2s["machines"]}["host-r2"]
   assert m2["state"] == "connected" and m2["relay_fp"] == r2_fp and m2["client_id"] == c2_cid and m2["binding_id"] == c2_bid
   print("Dual-side M x N status verified.")
   PY
   ```

### 判定标准（Pass / Fail）

- `C1` 与 `C2` 并发套件均以退出码 `0` 完成（`ls`、`exec --on`、`file write/edit/read --on`、`run --on --bg`、`put`、`attach` 输出 `ATTACH_READY_*` 并干净分离、`kill` 全部通过）。
- `host status --json` 中两台 Relay 均为 `connected`、指纹匹配，两个 Client 均为 `connected` 且 `active_streams >= 1`；文本输出包含 `RELAYS` / `CLIENTS` 表格与缩略指纹。
- `C1` / `C2` 的 `connect status --json` 均为 `connected`，且 `relay_fp`、`client_id`、`binding_id` 与 Host 侧完全一致。

---

## E2E-06：`16 MiB + 9 B` Framed Mode 边界与 ≥100 MiB 背压 RSS（对应 AC #6）

**目标**：验证单帧精确 `16 MiB + 9 B` 的真实 `hc connect` Framed Mode 无损往返、真实 `hc` 8 MiB `file write` / `put` 传输，以及限速消费者下 ≥100 MiB 持续传输时 Relay 进程常驻内存（RSS）保持有界稳定。

### 执行步骤

1. **精确 `16 MiB + 9 B`（`16,777,225` B）真实 `hc connect` Framed Mode 往返**：
   ```bash
   run_c1 python3 - "$BIN" "$C1_BID" <<'PY'
   import json, struct, subprocess, sys

   bin_path, binding_id = sys.argv[1], sys.argv[2]
   # 不传 REMOTE_CMD，由 Host 默认执行真实隔离 hc connect
   proc = subprocess.Popen(
       [bin_path, "connect", "dial", binding_id],
       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
   )
   proc.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"hello","params":{"framed":true}}\n')
   proc.stdin.flush()
   hello_reply = proc.stdout.readline()
   assert hello_reply, f"empty hello reply, stderr={proc.stderr.read().decode(errors='replace')}"
   hello_json = json.loads(hello_reply.decode("utf-8"))
   assert hello_json.get("result", {}).get("framed") is True, f"framed mode not negotiated: {hello_json}"
   print("hc connect hello reply:", hello_reply.decode().strip())

   rpc = b'{"jsonrpc":"2.0","id":42,"method":"server.status","params":{}}'
   payload = rpc + b' ' * (16 * 1024 * 1024 - len(rpc))
   header = struct.pack("<IBI", 0, 0, len(payload))
   assert len(header) + len(payload) == 16 * 1024 * 1024 + 9

   proc.stdin.write(header)
   proc.stdin.write(payload)
   proc.stdin.flush()

   def read_exact(stream, n):
       chunks = bytearray()
       while len(chunks) < n:
           part = stream.read(n - len(chunks))
           if not part:
               raise EOFError(f"short read {len(chunks)}/{n}")
           chunks.extend(part)
       return bytes(chunks)

   r_hdr = read_exact(proc.stdout, 9)
   ch, kind, r_len = struct.unpack("<IBI", r_hdr)
   r_body = read_exact(proc.stdout, r_len)
   resp = json.loads(r_body.decode("utf-8"))
   assert ch == 0 and kind == 0, f"unexpected frame header: {(ch, kind, r_len)}"
   assert resp.get("id") == 42 and "result" in resp, f"unexpected rpc reply: {resp}"
   proc.stdin.close()
   rc = proc.wait(timeout=10)
   assert rc == 0, f"dial exit={rc}, stderr={proc.stderr.read().decode(errors='replace')}"
   print("16 MiB + 9 B Framed Mode roundtrip passed.")
   PY
   ```
2. **真实 `hc` 8 MiB `file write --on`（单 Framed RPC ~11.18 MiB）与 8 MiB 随机二进制 `hc put`**：
   ```bash
   python3 - "$ROOT/big8m.txt" "$ROOT/rand8m.bin" <<'PY'
   import os, pathlib, sys
   pathlib.Path(sys.argv[1]).write_bytes((b"A" * 1023 + b"\n") * 8192)  # exact 8,388,608 B
   pathlib.Path(sys.argv[2]).write_bytes(os.urandom(8 * 1024 * 1024))   # exact 8,388,608 B
   PY

   run_c1 hc file write --on host-r1 "$ROOT/remote_big8m.txt" --json < "$ROOT/big8m.txt" \
     | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["bytes"] == 8388608, d'
   test "$(shasum -a 256 "$ROOT/big8m.txt" | awk '{print $1}')" = "$(shasum -a 256 "$ROOT/remote_big8m.txt" | awk '{print $1}')"

   RUN_PUT="$(run_c1 hc run --on host-r1 --bg --json -- sh -c "sleep 30")"
   TID_PUT="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("address") or "host-r1/{}".format(d.get("id")))' "$RUN_PUT")"
   PUT_RES="$(run_c1 hc put "$TID_PUT" "$ROOT/rand8m.bin" --json)"
   REMOTE_PUT_PATH="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert d["bytes"]==8388608; print(d["path"])' "$PUT_RES")"
   test "$(shasum -a 256 "$ROOT/rand8m.bin" | awk '{print $1}')" = "$(shasum -a 256 "$REMOTE_PUT_PATH" | awk '{print $1}')"
   run_c1 hc kill "$TID_PUT" --json
   ```
3. **≥100 MiB（`104,857,600` B）慢消费者背压流与 Relay RSS 采样**：
   ```bash
   R1_PID="$(cat "$ROOT/pids/r1.pid")"
   run_c1 python3 - "$BIN" "$C1_BID" "$R1_PID" <<'PY'
   import hashlib, os, subprocess, sys, threading, time

   bin_path, binding_id, relay_pid = sys.argv[1], sys.argv[2], sys.argv[3]
   TOTAL = 100 * 1024 * 1024  # 104,857,600 B
   CHUNK = 256 * 1024

   def sample_rss_kib(pid):
       out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)]).decode().strip()
       return int(out)

   baseline_kib = sample_rss_kib(relay_pid)
   rss_samples = [baseline_kib]
   stop_ev = threading.Event()

   def monitor():
       while not stop_ev.is_set():
           try:
               rss_samples.append(sample_rss_kib(relay_pid))
           except Exception:
               break
           stop_ev.wait(0.5)

   mon = threading.Thread(target=monitor, daemon=True)
   mon.start()

   proc = subprocess.Popen(
       [bin_path, "connect", "dial", binding_id, "cat"],
       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
   )
   tx_hash = hashlib.sha256()
   block = os.urandom(CHUNK)

   def writer():
       remaining = TOTAL
       while remaining > 0:
           n = min(remaining, CHUNK)
           data = block[:n]
           tx_hash.update(data)
           proc.stdin.write(data)
           remaining -= n
       proc.stdin.flush()
       proc.stdin.close()

   wt = threading.Thread(target=writer)
   wt.start()

   # 慢消费者读取：每 256 KiB 暂停 12ms (~21 MiB/s) 触发下游背压
   rx_hash = hashlib.sha256()
   received = 0
   while True:
       data = proc.stdout.read(CHUNK)
       if not data:
           break
       rx_hash.update(data)
       received += len(data)
       time.sleep(0.012)

   wt.join()
   rc = proc.wait(timeout=15)
   stop_ev.set()
   mon.join()

   peak_kib = max(rss_samples)
   growth_kib = peak_kib - baseline_kib
   print(f"100 MiB stream done: rx={received} B, baseline_rss={baseline_kib} KiB, peak_rss={peak_kib} KiB, growth={growth_kib} KiB")
   assert rc == 0, f"dial cat failed rc={rc}: {proc.stderr.read().decode(errors='replace')}"
   assert received == TOTAL, f"byte mismatch: {received} != {TOTAL}"
   assert tx_hash.hexdigest() == rx_hash.hexdigest(), "SHA-256 mismatch"
   assert peak_kib < 128 * 1024, f"Relay peak RSS exceeded 128 MiB: {peak_kib} KiB"
   assert growth_kib < 64 * 1024, f"Relay RSS growth exceeded 64 MiB: {growth_kib} KiB"
   PY
   ```

### 判定标准（Pass / Fail）

- `16,777,225` B Framed Mode 请求无损通过并返回 `id == 42` 的合法 `server.status` 帧。
- 8 MiB `hc file write` 与 8 MiB `hc put` 校验 SHA-256 完全一致。
- 100 MiB 限速往返 SHA-256 一致、退出码 `0`，且 Relay 峰值 RSS < 128 MiB、RSS 增量 < 64 MiB。

---

## E2E-07：秒级吊销、状态转 `needs_login`、故障隔离与 `--replace` 闭环（对应 AC #7）

**目标**：验证 `host revoke <C1_CLIENT_ID>` 后本地流/子进程 100ms 内终止、`C1` 正在进行的 `hc attach` 在 1s 内断开、`C1` 转为 `needs_login` 且无法自动恢复、`C2`（经 `R2`）不受影响；以及非交互与 TTY 两种 `connect add --replace` 路径均保持 `binding_id` 不变并立即恢复 `connected`。

### 执行步骤

1. **在 `C1` 上启动活跃远端终端（`hc attach`）与独立活跃流，随后执行 `host revoke` 并计时**：
   ```bash
   RUN_REV="$(run_c1 hc run --on host-r1 --bg --json -- sh -c 'echo REV_READY; sleep 60')"
   TID_REV="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("address") or "host-r1/{}".format(d.get("id")))' "$RUN_REV")"

   python3 - "$BIN" "$C1_CID" "$C1_BID" "$TID_REV" <<'PY'
   import json, os, pty, select, subprocess, sys, time

   bin_path, c1_cid, c1_bid, tid_rev = sys.argv[1:5]
   base_path = f"/Users/cynic/.local/bin:{os.environ['PATH']}"
   ssh_conn = "127.0.0.1 1 127.0.0.1 2"

   def mk_env(role, sess):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({
           "HOME": f"/tmp/hcr-e2e/{role}",
           "XDG_CONFIG_HOME": f"/tmp/hcr-e2e/{role}/c",
           "XDG_STATE_HOME": f"/tmp/hcr-e2e/{role}/s",
           "XDG_RUNTIME_DIR": f"/tmp/hcr-e2e/{role}/r",
           "HC_SESSION": sess,
           "SSH_CONNECTION": ssh_conn,
           "PATH": base_path,
       })
       return e

   env_h, env_c1 = mk_env("h", "h1"), mk_env("c1", "c1")

   # 1) 启动一个独立 dial 长连接用于精确测量本地子进程/流终止延迟 (<100ms)
   dial_p = subprocess.Popen(
       [bin_path, "connect", "dial", c1_bid, "echo STREAM_UP; sleep 60"],
       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_c1
   )
   line = dial_p.stdout.readline()
   assert line == b"STREAM_UP\n", f"stream not ready: {line}"

   # 2) 在 PTY 中启动 hc attach，等待 REV_READY
   mfd, sfd = pty.openpty()
   att_p = subprocess.Popen(
       ["hc", "attach", tid_rev], stdin=sfd, stdout=sfd, stderr=sfd, env=env_c1, close_fds=True
   )
   os.close(sfd)
   buf = bytearray()
   t0_wait = time.monotonic()
   while time.monotonic() - t0_wait < 10:
       r, _, _ = select.select([mfd], [], [], 0.05)
       if mfd in r:
           buf.extend(os.read(mfd, 4096))
           if b"REV_READY" in buf:
               break
   assert b"REV_READY" in buf, f"attach did not show REV_READY: {buf!r}"

   # 3) 执行 host revoke <C1_CID> 并分别记录 dial 与 hc attach 断开耗时
   t_revoke = time.monotonic()
   rev_res = subprocess.run(
       [bin_path, "host", "revoke", c1_cid], env=env_h, capture_output=True, text=True, check=True
   )
   dial_p.wait(timeout=5)
   dt_dial_ms = (time.monotonic() - t_revoke) * 1000.0

   # 等待 hc attach 在 PTY 中输出断线通知（例如 "[line to host-r1 lost; reconnecting...]"）或进程退出
   att_buf = bytearray()
   dt_att_ms = None
   while time.monotonic() - t_revoke < 5:
       r, _, _ = select.select([mfd], [], [], 0.01)
       if mfd in r:
           try:
               chunk = os.read(mfd, 4096)
           except OSError:
               chunk = b""
           if not chunk:
               dt_att_ms = (time.monotonic() - t_revoke) * 1000.0
               break
           att_buf.extend(chunk)
           if b"lost" in att_buf.lower():
               dt_att_ms = (time.monotonic() - t_revoke) * 1000.0
               # 发送 Ctrl+\ (\x1c) 从等待重连界面干净分离
               os.write(mfd, b"\x1c")
               break
       if att_p.poll() is not None:
           dt_att_ms = (time.monotonic() - t_revoke) * 1000.0
           break
   assert dt_att_ms is not None, f"hc attach did not report disconnect: {att_buf!r}"
   att_p.wait(timeout=3)
   os.close(mfd)

   print(f"Revoke output: {rev_res.stdout.strip()} | dial_drop={dt_dial_ms:.1f}ms | hc_attach_drop={dt_att_ms:.1f}ms")
   assert dt_dial_ms < 250.0, f"local stream drop too slow (IPC + drop): {dt_dial_ms:.1f}ms"
   assert dt_att_ms < 1000.0, f"hc attach disconnect exceeded 1s: {dt_att_ms:.1f}ms"
   PY
   ```
   > 说明：若需测量 Host 进程内部纯本地 `revoke_client_fast` 延迟 `< 100ms`（排除外部 CLI 进程冷启动开销），同步确认 `cargo test --test integration ac7_fast_local_revoke_isolation_and_replace -- --nocapture`。
2. **验证 `C1` 状态转为 `needs_login`、无法自动恢复，且 `C2`（经 `R2`）不受影响**：
   ```bash
   python3 - <<'PY'
   import json, subprocess, time, os

   def run_c(role, sess, *args):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({
           "HOME": f"/tmp/hcr-e2e/{role}",
           "XDG_CONFIG_HOME": f"/tmp/hcr-e2e/{role}/c",
           "XDG_STATE_HOME": f"/tmp/hcr-e2e/{role}/s",
           "XDG_RUNTIME_DIR": f"/tmp/hcr-e2e/{role}/r",
           "HC_SESSION": sess,
           "SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 2",
           "PATH": f"/Users/cynic/.local/bin:{os.environ['PATH']}",
       })
       return subprocess.run(args, env=e, capture_output=True, text=True)

   # 等待 hc 重试触发 connect dial 返回 Permission denied (publickey) + exit 255
   deadline = time.monotonic() + 10
   state = None
   while time.monotonic() < deadline:
       r = run_c("c1", "c1", "hc", "machine", "ls", "--json")
       ms = json.loads(r.stdout)["machines"]
       state = next(m["state"] for m in ms if m["name"] == "host-r1")
       if state == "needs_login":
           break
       time.sleep(0.2)
   assert state == "needs_login", f"expected hc state=needs_login, got {state}"

   st = json.loads(run_c("c1", "c1", "/Users/cynic/src/ninehills/herdr-relay/target/debug/herdr-relay", "connect", "status", "--json").stdout)
   assert st["machines"][0]["state"] == "needs_login", st

   # 验证 C1 执行 hc exec --on 失败且不会自动恢复
   ex = run_c("c1", "c1", "hc", "exec", "--on", "host-r1", "--", "echo", "nope")
   assert ex.returncode != 0, "revoked C1 must fail hc exec"

   # 验证 C2 (经 R2) 持续正常
   ex2 = run_c("c2", "c2", "hc", "exec", "--on", "host-r2", "--", "echo", "c2-unaffected")
   assert ex2.returncode == 0 and ex2.stdout.strip() == "c2-unaffected", ex2
   print("Revoke isolation & needs_login verified.")
   PY
   ```
3. **验证 `connect add --replace` 两条路径（非交互 + PTY TTY `hc machine login`）**：
   - **路径 A（非交互）**：
     ```bash
     PAIR_REP_1="$(run_h "$BIN" host login wss://127.0.0.1:18787 --json \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"
     REP1_JSON="$(run_c1 "$BIN" connect add --replace --name host-r1 "$PAIR_REP_1" --json < /dev/null)"
     C1_CID_REP1="$(python3 - "$REP1_JSON" "$C1_BID" <<'PY'
     import json, sys
     d = json.loads(sys.argv[1])
     assert d["binding_id"] == sys.argv[2], f"binding_id changed: {d}"
     print(d["client_id"])
   PY
     )"
     run_c1 hc exec --on host-r1 -- echo recovered-nontty | grep -qx "recovered-nontty"
     run_c1 "$BIN" connect status --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["machines"][0]["state"] == "connected"'
     ```
   - **路径 B（交互 PTY，触发原地 `hc machine login`）**：
     ```bash
     run_h "$BIN" host revoke "$C1_CID_REP1"
     # 等待再次转为 needs_login
     python3 - <<'PY'
     import json, os, subprocess, time
     e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
     e.update({"HOME":"/tmp/hcr-e2e/c1","XDG_CONFIG_HOME":"/tmp/hcr-e2e/c1/c","XDG_STATE_HOME":"/tmp/hcr-e2e/c1/s","XDG_RUNTIME_DIR":"/tmp/hcr-e2e/c1/r","HC_SESSION":"c1","SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
     for _ in range(50):
         ms = json.loads(subprocess.check_output(["hc","machine","ls","--json"], env=e))["machines"]
         if ms[0]["state"] == "needs_login": break
         time.sleep(0.2)
     assert ms[0]["state"] == "needs_login"
   PY
     PAIR_REP_2="$(run_h "$BIN" host login wss://127.0.0.1:18787 --json \
       | python3 -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"
     REP2_PTY="$(run_c1 "$ROOT/pty_run.py" 20 "" "" -- \
       "$BIN" connect add --replace --name host-r1 "$PAIR_REP_2" --json)"
     C1_CID="$(python3 - "$REP2_PTY" "$C1_BID" <<'PY'
     import json, sys
     res = json.loads(sys.argv[1])
     assert res["rc"] == 0, f"TTY replace failed: {res}"
     out = res["output"]
     d = json.loads(out[out.index("{"):])
     assert d["binding_id"] == sys.argv[2], f"binding_id changed on TTY replace: {d}"
     print(d["client_id"])
   PY
     )"
     run_c1 hc exec --on host-r1 -- echo recovered-tty | grep -qx "recovered-tty"
     run_c1 "$BIN" connect status --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["machines"][0]["state"] == "connected"'
     ```

### 判定标准（Pass / Fail）

- `host revoke` 后本地活跃流快速终止，`hc attach` 在 `< 1s` 内断开。
- `C1` 在 `hc machine ls --json` 与 `connect status --json` 中均转为 `needs_login` 且 `hc exec --on` 失败；`C2` 在 `R2` 上保持正常。
- 非交互与 PTY 两种 `connect add --replace` 均保持 `binding_id` 与吊销前一致，立即恢复 `connected` 并可执行 `hc exec --on`。

---

## E2E-08：Relay 重启恢复、60s 断网重连与离线吊销对账（对应 AC #8）

**目标**：验证 `R1` 重启后免重配自动恢复、60s 断网恢复后 Control WS 自动重连且无僵尸流泄漏、以及 Host daemon 停机期间离线 `host revoke` 在重启后自动同步至 Relay。

### 执行步骤

1. **重启 `R1` 验证免重配恢复**：
   ```bash
   kill -TERM "$(cat "$ROOT/pids/r1.pid")"
   wait "$(cat "$ROOT/pids/r1.pid")" 2>/dev/null || true

   # 同状态目录、同端口重启 R1
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/r1" \
     "$BIN" serve --listen 127.0.0.1:18787 > "$ROOT/r1_restarted.log" 2>&1 &
   echo $! > "$ROOT/pids/r1.pid"
   wait_log_pattern "$ROOT/r1_restarted.log" "Listening on wss://127.0.0.1:18787" 10

   # 等待 Host 自动重连 R1，并验证 C1 无需重配即可执行 hc exec --on
   python3 - <<'PY'
   import json, os, subprocess, time
   def run_role(role, sess, *args):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({"HOME":f"/tmp/hcr-e2e/{role}","XDG_CONFIG_HOME":f"/tmp/hcr-e2e/{role}/c","XDG_STATE_HOME":f"/tmp/hcr-e2e/{role}/s","XDG_RUNTIME_DIR":f"/tmp/hcr-e2e/{role}/r","HC_SESSION":sess,"SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
       return subprocess.run(args, env=e, capture_output=True, text=True)

   bin_p = "/Users/cynic/src/ninehills/herdr-relay/target/debug/herdr-relay"
   deadline = time.monotonic() + 25
   while time.monotonic() < deadline:
       hs = json.loads(run_role("h", "h1", bin_p, "host", "status", "--json").stdout)
       if any(r["relay_url"] == "wss://127.0.0.1:18787" and r["state"] == "connected" for r in hs["relays"]):
           break
       time.sleep(0.5)
   else:
       raise AssertionError("Host did not reconnect to restarted R1")

   # 等待 C1 hc 持久通道自动恢复
   deadline = time.monotonic() + 25
   while time.monotonic() < deadline:
       r = run_role("c1", "c1", "hc", "exec", "--on", "host-r1", "--", "echo", "after-r1-restart")
       if r.returncode == 0 and r.stdout.strip() == "after-r1-restart":
           print("Relay restart auto-recovery passed.")
           break
       time.sleep(0.5)
   else:
       raise AssertionError("C1 did not auto-recover after R1 restart")
   PY
   ```
2. **60s 断网重连与零僵尸流泄漏（独立 `R_CUT` + Python 可控 TCP 转发器）**：
   ```bash
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$ROOT/rcut" \
     "$BIN" serve --listen 127.0.0.1:18792 > "$ROOT/rcut.log" 2>&1 &
   echo $! > "$ROOT/pids/rcut.pid"
   wait_log_pattern "$ROOT/rcut.log" "Listening on wss://127.0.0.1:18792" 10
   CUT_TOKEN="$(tr -d '\r\n' < "$ROOT/rcut/herdr-relay/access_token")"

   cat <<'PY' > "$ROOT/tcp_cut_proxy.py"
   #!/usr/bin/env python3
   """Raw TCP forwarder that cuts all connections when a control file exists."""
   import os, pathlib, socket, sys, threading, time

   LISTEN_PORT, UPSTREAM_PORT = int(sys.argv[1]), int(sys.argv[2])
   CUT_FLAG = pathlib.Path(sys.argv[3])
   active = []
   lock = threading.Lock()

   def pipe(a, b):
       try:
           while True:
               data = a.recv(65536)
               if not data:
                   break
               b.sendall(data)
       except OSError:
           pass
       finally:
           for s in (a, b):
               try: s.close()
               except OSError: pass

   def watcher():
       while True:
           if CUT_FLAG.exists():
               with lock:
                   for s in active:
                       try: s.shutdown(socket.SHUT_RDWR)
                       except OSError: pass
                       try: s.close()
                       except OSError: pass
                   active.clear()
           time.sleep(0.1)

   def main():
       threading.Thread(target=watcher, daemon=True).start()
       srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
       srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
       srv.bind(("127.0.0.1", LISTEN_PORT))
       srv.listen(64)
       print(f"CUT_PROXY_READY 127.0.0.1:{LISTEN_PORT}", flush=True)
       while True:
           c, _ = srv.accept()
           if CUT_FLAG.exists():
               c.close()
               continue
           try:
               u = socket.create_connection(("127.0.0.1", UPSTREAM_PORT), timeout=5)
           except OSError:
               c.close()
               continue
           with lock:
               active.extend([c, u])
           threading.Thread(target=pipe, args=(c, u), daemon=True).start()
           threading.Thread(target=pipe, args=(u, c), daemon=True).start()

   if __name__ == "__main__":
       main()
   PY

   rm -f "$ROOT/net_cut.flag"
   python3 "$ROOT/tcp_cut_proxy.py" 18793 18792 "$ROOT/net_cut.flag" > "$ROOT/cut_proxy.log" 2>&1 &
   echo $! > "$ROOT/pids/cut_proxy.pid"
   wait_log_pattern "$ROOT/cut_proxy.log" "CUT_PROXY_READY" 10

   CUT_LOGIN="$(run_h "$ROOT/pty_run.py" 15 "[y/N]" "790a" -- \
     "$BIN" host login wss://127.0.0.1:18793 --token "$CUT_TOKEN" --json)"
   PAIR_CUT="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1])["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$CUT_LOGIN")"

   # 使用临时隔离 Controller 绑定 cutbox，先跑一条长流再断网 60s
   mkdir -p "$ROOT/ccut"/{c,s,r}
   run_ccut() {
     env -u HERDR_RELAY_TOKEN HOME="$ROOT/ccut" XDG_CONFIG_HOME="$ROOT/ccut/c" \
       XDG_STATE_HOME="$ROOT/ccut/s" XDG_RUNTIME_DIR="$ROOT/ccut/r" HC_SESSION="cc" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }
   run_ccut hc server start
   CUT_ADD="$(run_ccut "$BIN" connect add "$PAIR_CUT" --name cutbox --json)"
   CUT_CID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["client_id"])' "$CUT_ADD")"
   CUT_BID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["binding_id"])' "$CUT_ADD")"
   run_ccut hc exec --on cutbox -- echo before-cut | grep -qx "before-cut"

   # 启动一个额外流，然后断开 TCP 代理持续 60 秒
   run_ccut "$BIN" connect dial "$CUT_BID" "sleep 120" < /dev/null > /dev/null 2>&1 &
   ZOMBIE_DIAL=$!
   sleep 1
   touch "$ROOT/net_cut.flag"
   sleep 60
   rm -f "$ROOT/net_cut.flag"
   wait "$ZOMBIE_DIAL" 2>/dev/null || true

   # 注意：默认 reconnect_max = 60s，恢复后最多等待 75s 以覆盖完整退避周期
   python3 - "$BIN" "$CUT_CID" <<'PY'
   import json, os, subprocess, time, sys
   bin_p, cut_cid = sys.argv[1], sys.argv[2]
   def mk_env(role, sess):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({"HOME":f"/tmp/hcr-e2e/{role}","XDG_CONFIG_HOME":f"/tmp/hcr-e2e/{role}/c","XDG_STATE_HOME":f"/tmp/hcr-e2e/{role}/s","XDG_RUNTIME_DIR":f"/tmp/hcr-e2e/{role}/r","HC_SESSION":sess,"SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
       return e

   deadline = time.monotonic() + 75
   while time.monotonic() < deadline:
       hs = json.loads(subprocess.check_output([bin_p, "host", "status", "--json"], env=mk_env("h", "h1")))
       if any(r["relay_url"] == "wss://127.0.0.1:18793" and r["state"] == "connected" for r in hs["relays"]):
           break
       time.sleep(1.0)
   else:
       raise AssertionError("Host did not reconnect within 75s after 60s cut")

   deadline = time.monotonic() + 30
   while time.monotonic() < deadline:
       r = subprocess.run(["hc", "exec", "--on", "cutbox", "--", "echo", "after-60s-cut"], env=mk_env("ccut", "cc"), capture_output=True, text=True)
       if r.returncode == 0 and r.stdout.strip() == "after-60s-cut":
           break
       time.sleep(0.5)
   else:
       raise AssertionError("cutbox hc exec did not recover after 60s cut")

   # 核对无僵尸流泄漏（仅剩 hc serve 自身的 1 条持久流，而不是 >=2）
   hs = json.loads(subprocess.check_output([bin_p, "host", "status", "--json"], env=mk_env("h", "h1")))
   c_entry = next(c for c in hs["clients"] if c["client_id"] == cut_cid)
   assert c_entry["active_streams"] <= 1, f"leaked zombie streams: {c_entry}"
   print("60s network cut recovery & zero zombie streams verified:", c_entry)
   PY

   # 清理 R_CUT 与 ccut
   run_ccut "$BIN" connect rm cutbox
   run_ccut hc server stop
   run_h "$BIN" host revoke --relay wss://127.0.0.1:18793
   kill -TERM "$(cat "$ROOT/pids/cut_proxy.pid")" "$(cat "$ROOT/pids/rcut.pid")" 2>/dev/null || true
   rm -f "$ROOT/pids/cut_proxy.pid" "$ROOT/pids/rcut.pid"
   ```
3. **离线吊销对账（Offline Revoke Reconcile）**：
   ```bash
   # 找到并停止 Host daemon
   HOSTD_PID="$(pgrep -f "herdr-relay host daemon" | while read -r p; do
     lsof -p "$p" 2>/dev/null | grep -Fq "$ROOT/h/c/herdr-relay" && echo "$p"
   done | head -n1)"
   test -n "$HOSTD_PID"
   kill -TERM "$HOSTD_PID"
   sleep 1

   # 离线状态下执行 host revoke <C2_CID>
   OFFLINE_REV="$(run_h "$BIN" host revoke "$C2_CID")"
   printf '%s\n' "$OFFLINE_REV"
   echo "$OFFLINE_REV" | grep -q "Revoked offline"

   # 重启 Host daemon，等待重连 R1/R2 并完成 reconcile 对账
   run_h "$BIN" host daemon > "$ROOT/hostd_restarted.log" 2>&1 &
   echo $! > "$ROOT/pids/hostd.pid"

   python3 - "$BIN" "$C2_BID" <<'PY'
   import json, os, subprocess, time, sys
   bin_p, c2_bid = sys.argv[1], sys.argv[2]
   def mk_env(role, sess):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({"HOME":f"/tmp/hcr-e2e/{role}","XDG_CONFIG_HOME":f"/tmp/hcr-e2e/{role}/c","XDG_STATE_HOME":f"/tmp/hcr-e2e/{role}/s","XDG_RUNTIME_DIR":f"/tmp/hcr-e2e/{role}/r","HC_SESSION":sess,"SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
       return e

   deadline = time.monotonic() + 20
   while time.monotonic() < deadline:
       hs = json.loads(subprocess.check_output([bin_p, "host", "status", "--json"], env=mk_env("h", "h1")))
       if hs["daemon_running"] and all(r["state"] == "connected" for r in hs["relays"]):
           break
       time.sleep(0.3)
   else:
       raise AssertionError("restarted host daemon did not reconnect")

   # C2 直连 dial 必须收到 client_revoked -> Permission denied (publickey) + exit 255
   time.sleep(0.5)
   d = subprocess.run([bin_p, "connect", "dial", c2_bid, "echo nope"], env=mk_env("c2", "c2"), capture_output=True, text=True)
   assert d.returncode == 255 and "Permission denied (publickey)" in d.stderr, f"unexpected dial result: {d}"

   # 等待 C2 hc 侧状态同步为 needs_login
   deadline = time.monotonic() + 15
   while time.monotonic() < deadline:
       st = json.loads(subprocess.check_output([bin_p, "connect", "status", "--json"], env=mk_env("c2", "c2")))
       if st["machines"][0]["state"] == "needs_login":
           break
       time.sleep(0.3)
   assert st["machines"][0]["state"] == "needs_login", st
   print("Offline revoke reconcile verified.")
   PY
   ```

### 判定标准（Pass / Fail）

- `R1` 重启后 `H` 与 `C1` 自动恢复，`hc exec --on host-r1` 成功且无需重新配对。
- 60s 断网恢复后 `H` 自动重连、`hc exec --on cutbox` 恢复正常，且 `host status --json` 显示无僵尸流泄漏（`active_streams <= 1`）。
- Host daemon 离线期间 `host revoke` 输出 `Revoked offline`，daemon 重启完成 `reconcile` 后 `C2` 立即被 Relay 拒绝（`Permission denied (publickey)` / `exit 255`）并转为 `needs_login`。

---

## E2E-09：凭证权限与进程/配置零密钥泄露检查（对应 AC #9）

**目标**：验证服务端、Host、Controller 所有目录权限为 `0700`、凭证/私钥/socket 文件权限为 `0600`，且 `hc machine ls --json` 与常驻进程命令行（`serve`、`host daemon`、`connect dial`）均不含任何敏感密钥。

### 执行步骤

1. **校验目录 `0700` 与文件 `0600` 权限（macOS `stat -f '%Lp'`）**：
   ```bash
   for d in \
     "$ROOT/r1/herdr-relay" \
     "$ROOT/r1/herdr-relay/tls" \
     "$ROOT/h/c/herdr-relay" \
     "$ROOT/c1/c/herdr-relay" \
     "$ROOT/c1/c/herdr-relay/bindings"; do
     mode="$(stat -f '%Lp' "$d")"
     test "$mode" = "700" || { echo "FAIL dir $d mode=$mode"; exit 1; }
   done

   for f in \
     "$ROOT/r1/herdr-relay/tls/key.pem" \
     "$ROOT/r1/herdr-relay/access_token" \
     "$ROOT/r1/herdr-relay/state.json" \
     "$ROOT/h/c/herdr-relay/host.json" \
     "$ROOT/h/c/herdr-relay/relays.json" \
     "$ROOT/h/c/herdr-relay/daemon.sock" \
     "$ROOT/c1/c/herdr-relay/bindings/"*.json; do
     mode="$(stat -f '%Lp' "$f")"
     test "$mode" = "600" || { echo "FAIL file $f mode=$mode"; exit 1; }
   done
   echo "All 0700/0600 permissions verified."
   ```
2. **校验 `hc machine ls --json` 与常驻进程 `argv` 零密钥泄露**：
   ```bash
   python3 - "$ROOT" <<'PY'
   import glob, json, os, pathlib, subprocess, sys

   root = pathlib.Path(sys.argv[1])
   secrets = []
   for tok_path in [root / "r1/herdr-relay/access_token", root / "r2/herdr-relay/access_token"]:
       secrets.append(tok_path.read_text().strip())

   host_json = json.loads((root / "h/c/herdr-relay/host.json").read_text())
   for k in ("host_auth_sk", "host_noise_sk"):
       if isinstance(host_json.get(k), str) and host_json[k]:
           secrets.append(host_json[k])

   for bf in glob.glob(str(root / "c1/c/herdr-relay/bindings/*.json")):
       b = json.loads(pathlib.Path(bf).read_text())
       for k in ("reconnect_token", "csk"):
           if isinstance(b.get(k), str) and b[k]:
               secrets.append(b[k])

   assert len(secrets) >= 4, f"failed to collect secrets: {len(secrets)}"

   # 1) 检查所有运行中的 herdr-relay 进程完整命令行（serve / host daemon / connect dial）
   ps_out = subprocess.check_output(["ps", "-ww", "-eo", "pid=,args="]).decode()
   relay_lines = [ln for ln in ps_out.splitlines() if "herdr-relay" in ln]
   assert any(" serve " in ln for ln in relay_lines), f"no serve process found: {relay_lines}"
   assert any(" host daemon" in ln for ln in relay_lines), f"no host daemon process found: {relay_lines}"
   assert any(" connect dial " in ln for ln in relay_lines), f"no connect dial process found: {relay_lines}"
   for ln in relay_lines:
       for s in secrets:
           assert s not in ln, f"SECRET LEAKED in argv: {ln}"

   # 2) 检查 C1 hc machine ls --json
   e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
   e.update({"HOME":"/tmp/hcr-e2e/c1","XDG_CONFIG_HOME":"/tmp/hcr-e2e/c1/c","XDG_STATE_HOME":"/tmp/hcr-e2e/c1/s","XDG_RUNTIME_DIR":"/tmp/hcr-e2e/c1/r","HC_SESSION":"c1","SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
   hc_ls = subprocess.check_output(["hc", "machine", "ls", "--json"], env=e).decode()
   for s in secrets:
       assert s not in hc_ls, "SECRET LEAKED in hc machine ls --json"
   print(f"Zero secrets verified across {len(relay_lines)} processes and hc machine ls.")
   PY
   ```

### 判定标准（Pass / Fail）

- 所有目标目录权限严格为 `700`，所有目标文件与 `daemon.sock` 权限严格为 `600`。
- `serve`、`host daemon`、`connect dial` 进程 `ps -ww -o args=` 以及 `hc machine ls --json` 中均不出现 `access_token`、`reconnect_token`、`csk`、`host_auth_sk`、`host_noise_sk`。

---

## E2E-10：`detached` 状态、`connect rm` 清理与全量 Teardown

**目标**：验证手动 `hc machine rm` 后 `connect status` 显示 `detached`、`connect rm` 完整清理本地与远端状态，并彻底停止所有测试进程、清除 `/tmp/hcr-e2e`。

### 执行步骤

1. **验证 `detached` 状态与 `connect rm` 清理**：
   ```bash
   # 在 C2 上手动执行 hc machine rm，检查 herdr-relay connect status 变为 detached
   run_c2 hc machine rm host-r2 --json
   run_c2 "$BIN" connect status --json \
     | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["machines"][0]["state"] == "detached", d'
   run_c2 "$BIN" connect rm host-r2
   test -z "$(ls -A "$ROOT/c2/c/herdr-relay/bindings" 2>/dev/null)"

   # 在 C1 上正常执行 connect rm host-r1，验证本地绑定、hc 机器记录与远端授权清理
   run_c1 "$BIN" connect rm host-r1
   test -z "$(ls -A "$ROOT/c1/c/herdr-relay/bindings" 2>/dev/null)"
   run_c1 hc machine ls --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["machines"] == []'
   # 确认 Host 侧 C1_CID 已被远端解绑移除
   sleep 0.5
   run_h "$BIN" host status --json | python3 -c 'import json,sys; assert json.load(sys.stdin)["clients"] == []'
   ```
2. **全量停止所有隔离服务与辅助进程并删除 `/tmp/hcr-e2e`**：
   ```bash
   # 停止隔离 hc 服务端
   run_c1 hc server stop 2>/dev/null || true
   run_c2 hc server stop 2>/dev/null || true
   run_h  hc server stop 2>/dev/null || true

   # 停止所有记录的 Relay / 代理 / Host daemon PID
   for pf in "$ROOT"/pids/*.pid; do
     [ -f "$pf" ] || continue
     kill -TERM "$(cat "$pf")" 2>/dev/null || true
   done
   # 兜底清理仍打开 /tmp/hcr-e2e 下 socket/文件的全部进程（含自动拉起的 host daemon）
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -TERM $LSOF_PIDS 2>/dev/null || true
   pkill -TERM -f "/tmp/hcr-e2e" 2>/dev/null || true
   sleep 1
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -KILL $LSOF_PIDS 2>/dev/null || true
   pkill -KILL -f "/tmp/hcr-e2e" 2>/dev/null || true

   # 删除全部测试临时文件
   rm -rf /tmp/hcr-e2e
   test ! -e /tmp/hcr-e2e
   ```
3. **验证无残留测试进程**：
   ```bash
   ! ps -ww -eo pid=,args= | grep -F "/tmp/hcr-e2e" | grep -v grep
   ! pgrep -f "$BIN"
   ```

### 判定标准（Pass / Fail）

- 手动 `hc machine rm` 后 `connect status --json` 返回 `state == "detached"`；`connect rm` 删除 `bindings/*.json` 与 `hc` 记录，且在线时通知远端清除 Host 侧客户端记录。
- 所有隔离 `hc`、`herdr-relay serve`、`herdr-relay host daemon` 及 Python 代理进程全部退出，`/tmp/hcr-e2e` 不存在，用户真实 `~/.config` / `~/.local/state` 未受任何影响。

---

## E2E-11：README 全操作链路补齐验收

**目标**：在独立沙箱 `/tmp/hcr-e2e11` 中覆盖 [README.md](../README.md) 全部剩余用户命令、选项与环境变量路径：`HERDR_RELAY_TOKEN`（`serve` 与 `host login`）、`serve --token`、`serve --tls-cert --tls-key`、首次 `host login` 省略 `--token` 的交互隐式输入、活跃流存在时二次 `host login` 无中断增发、`connect add` 省略 `--name`/`--json` 的默认命名与文本输出、`host revoke --codes` / `--codes --relay` / `--relay` / `--all`、`HERDR_RELAY_HC_BIN` 覆盖及全量清理。

### 执行步骤

1. **初始化独立沙箱 `/tmp/hcr-e2e11`、辅助函数与多步控制终端 PTY 驱动**：
   ```bash
   rm -rf /tmp/hcr-e2e11
   mkdir -p /tmp/hcr-e2e11/{ra,rb,rc,pids} \
            /tmp/hcr-e2e11/{h,ca,cb}/{c,s,r}

   cat <<'EOF' > /tmp/hcr-e2e11/env11.sh
   export REPO="/Users/cynic/src/ninehills/herdr-relay"
   export BIN="$REPO/target/debug/herdr-relay"
   export R11="/tmp/hcr-e2e11"
   export BASE_PATH="/Users/cynic/.local/bin:$PATH"
   export SSH_CONN="127.0.0.1 1 127.0.0.1 2"
   export PY3="${PY3:-$(conda run -n dev which python3 2>/dev/null || echo /Users/cynic/miniforge3/envs/dev/bin/python3)}"

   run_h11() {
     env -u HERDR_RELAY_TOKEN \
       HOME="$R11/h" XDG_CONFIG_HOME="$R11/h/c" XDG_STATE_HOME="$R11/h/s" \
       XDG_RUNTIME_DIR="$R11/h/r" HC_SESSION="e11h" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   run_h11_tok() {
     local tok="$1"; shift
     env HERDR_RELAY_TOKEN="$tok" \
       HOME="$R11/h" XDG_CONFIG_HOME="$R11/h/c" XDG_STATE_HOME="$R11/h/s" \
       XDG_RUNTIME_DIR="$R11/h/r" HC_SESSION="e11h" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   run_ca() {
     env -u HERDR_RELAY_TOKEN \
       HOME="$R11/ca" XDG_CONFIG_HOME="$R11/ca/c" XDG_STATE_HOME="$R11/ca/s" \
       XDG_RUNTIME_DIR="$R11/ca/r" HC_SESSION="e11a" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   run_cb() {
     env -u HERDR_RELAY_TOKEN \
       HOME="$R11/cb" XDG_CONFIG_HOME="$R11/cb/c" XDG_STATE_HOME="$R11/cb/s" \
       XDG_RUNTIME_DIR="$R11/cb/r" HC_SESSION="e11b" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   wait_log11() {
     local logfile="$1" pattern="$2" timeout_s="${3:-10}"
     "$PY3" - "$logfile" "$pattern" "$timeout_s" <<'PY'
   import pathlib, sys, time
   log, pat, timeout = pathlib.Path(sys.argv[1]), sys.argv[2], float(sys.argv[3])
   deadline = time.monotonic() + timeout
   while time.monotonic() < deadline:
       if log.exists() and pat in log.read_text(errors="replace"):
           sys.exit(0)
       time.sleep(0.1)
   sys.stderr.write(f"timeout waiting for {pat!r} in {log}\n")
   sys.exit(1)
   PY
   }
   EOF
   source /tmp/hcr-e2e11/env11.sh

   # 多步控制终端 PTY 驱动（setsid + TIOCSCTTY 确保 rpassword 读取 /dev/tty 正常）
   cat <<'PY' > "$R11/pty_seq.py"
   #!/usr/bin/env python3
   """Run command in a controlling PTY and reply sequentially to trigger prompts."""
   import fcntl, json, os, pty, select, signal, subprocess, sys, termios, time

   def main():
       # Usage: pty_seq.py <timeout_s> <steps_json> -- <cmd...>
       # steps_json: [["[y/N]", "y\n"], ["Relay AccessToken:", "secret\n"]]
       sep = sys.argv.index("--")
       timeout_s = float(sys.argv[1])
       steps = [(t.encode(), s.encode()) for t, s in json.loads(sys.argv[2])]
       cmd = sys.argv[sep + 1:]

       mfd, sfd = pty.openpty()
       def setup_ctty():
           os.setsid()
           fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)

       proc = subprocess.Popen(
           cmd, stdin=sfd, stdout=sfd, stderr=sfd, close_fds=True, preexec_fn=setup_ctty
       )
       os.close(sfd)

       buf = bytearray()
       step_idx = 0
       deadline = time.monotonic() + timeout_s
       try:
           while time.monotonic() < deadline:
               r, _, _ = select.select([mfd], [], [], 0.05)
               if mfd in r:
                   try:
                       chunk = os.read(mfd, 4096)
                   except OSError:
                       chunk = b""
                   if not chunk:
                       break
                   buf.extend(chunk)
                   while step_idx < len(steps):
                       trig, reply = steps[step_idx]
                       if not trig or trig in buf:
                           os.write(mfd, reply)
                           step_idx += 1
                           time.sleep(0.05)
                       else:
                           break
               if proc.poll() is not None:
                   while True:
                       r2, _, _ = select.select([mfd], [], [], 0.05)
                       if mfd not in r2:
                           break
                       try:
                           chunk = os.read(mfd, 4096)
                       except OSError:
                           break
                       if not chunk:
                           break
                       buf.extend(chunk)
                   break
           else:
               proc.send_signal(signal.SIGTERM)
               try:
                   proc.wait(timeout=2)
               except subprocess.TimeoutExpired:
                   proc.kill()
                   proc.wait()
       finally:
           os.close(mfd)

       rc = proc.wait()
       print(json.dumps({"rc": rc, "steps_sent": step_idx, "output": buf.decode("utf-8", errors="replace")}))

   if __name__ == "__main__":
       main()
   PY
   chmod +x "$R11/pty_seq.py"

   run_h11 hc server start
   run_ca  hc server start
   run_cb  hc server start
   ```

2. **`HERDR_RELAY_TOKEN` 环境变量启动 `serve` & `host login`，以及 `serve --token` 参数**：
   ```bash
   TOK_ENV="tok_env_e2e11_secret_01"
   TOK_FLAG="tok_flag_e2e11_secret_02"

   # R11A: 通过 HERDR_RELAY_TOKEN 启动（日志与 ps argv 均不得出现明文 Token）
   env HERDR_RELAY_TOKEN="$TOK_ENV" XDG_STATE_HOME="$R11/ra" \
     "$BIN" serve --listen 127.0.0.1:18801 > "$R11/ra.log" 2>&1 &
   echo $! > "$R11/pids/ra.pid"
   wait_log11 "$R11/ra.log" "Listening on wss://127.0.0.1:18801" 10
   grep -q "Host AccessToken: <configured via flag/env>" "$R11/ra.log"
   ! grep -Fq "$TOK_ENV" "$R11/ra.log"
   ! ps -ww -o args= -p "$(cat "$R11/pids/ra.pid")" | grep -Fq "$TOK_ENV"
   test ! -f "$R11/ra/herdr-relay/access_token"

   # R11B: 通过 --token 启动（日志不得打印明文 Token）
   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$R11/rb" \
     "$BIN" serve --listen 127.0.0.1:18802 --token "$TOK_FLAG" > "$R11/rb.log" 2>&1 &
   echo $! > "$R11/pids/rb.pid"
   wait_log11 "$R11/rb.log" "Listening on wss://127.0.0.1:18802" 10
   grep -q "Host AccessToken: <configured via flag/env>" "$R11/rb.log"
   ! grep -Fq "$TOK_FLAG" "$R11/rb.log"

   # Host 错 Token 被拒，随后通过 HERDR_RELAY_TOKEN 登录 R11A 成功
   BAD_ENV="$(run_h11_tok "wrong-tok" "$R11/pty_seq.py" 10 '[["[y/N]","y\n"]]' -- \
     "$BIN" host login wss://127.0.0.1:18801)"
   "$PY3" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["rc"]!=0 and "auth_failed" in r["output"], r' "$BAD_ENV"

   OK_ENV="$(run_h11_tok "$TOK_ENV" "$R11/pty_seq.py" 15 '[["[y/N]","y\n"]]' -- \
     "$BIN" host login wss://127.0.0.1:18801 --json)"
   PAIR_A1="$("$PY3" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["rc"]==0, r; s=r["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$OK_ENV")"
   ```

3. **自定义 PEM 证书（`serve --tls-cert --tls-key`）、首次 `host login` 交互隐式输入 Token、`connect add` 省略 `--name`/`--json`**：
   ```bash
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
     -keyout "$R11/custom_key.pem" -out "$R11/custom_cert.pem" -days 7 \
     -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" 2>/dev/null
   CUSTOM_FP="$(openssl x509 -in "$R11/custom_cert.pem" -pubkey -noout \
     | openssl pkey -pubin -outform der | shasum -a 256 | awk '{print $1}')"
   test "${#CUSTOM_FP}" -eq 64

   env -u HERDR_RELAY_TOKEN XDG_STATE_HOME="$R11/rc" \
     "$BIN" serve --listen 127.0.0.1:18803 \
     --tls-cert "$R11/custom_cert.pem" --tls-key "$R11/custom_key.pem" \
     > "$R11/rc.log" 2>&1 &
   echo $! > "$R11/pids/rc.pid"
   wait_log11 "$R11/rc.log" "Listening on wss://127.0.0.1:18803" 10
   RC_FP="$(sed -n 's/^TLS SPKI SHA-256: //p' "$R11/rc.log" | head -n1)"
   test "$RC_FP" = "$CUSTOM_FP"
   RC_TOK="$(tr -d '\r\n' < "$R11/rc/herdr-relay/access_token")"

   # 首次登录 R11C 省略 --token 与 HERDR_RELAY_TOKEN，通过 PTY 交互确认指纹并输入 Relay AccessToken
   STEPS_JSON="$("$PY3" -c 'import json,sys; print(json.dumps([["[y/N]","y\n"],["Relay AccessToken:", sys.argv[1]+"\n"]]))' "$RC_TOK")"
   PROMPT_OUT="$(run_h11 "$R11/pty_seq.py" 15 "$STEPS_JSON" -- \
     "$BIN" host login wss://127.0.0.1:18803 --json)"
   PAIR_CUSTOM="$("$PY3" - "$PROMPT_OUT" "$CUSTOM_FP" "$R11/h/c/herdr-relay/relays.json" <<'PY'
   import json, pathlib, sys
   res, fp, rpath = json.loads(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
   assert res["rc"] == 0 and res["steps_sent"] == 2, f"interactive token login failed: {res}"
   assert "Relay AccessToken:" in res["output"], f"missing password prompt: {res}"
   relays = json.loads(rpath.read_text())
   assert relays["relays"]["wss://127.0.0.1:18803"]["relay_fp"] == fp
   out = res["output"]
   print(json.loads(out[out.index("{"):])["pairing_string"])
   PY
   )"

   # connect add 省略 --name 与 --json：校验默认规范化机器名、文本输出与 hc exec --on
   ADD_TEXT="$(run_ca "$BIN" connect add "$PAIR_CUSTOM")"
   printf '%s\n' "$ADD_TEXT"
   DEF_NAME="$("$PY3" - "$ADD_TEXT" <<'PY'
   import re, sys
   line = sys.argv[1].strip()
   m = re.search(r"Added machine '([^']+)' \(host '[^']+'\) via wss://127\.0\.0\.1:18803", line)
   assert m, f"unexpected connect add text output: {line}"
   name = m.group(1)
   assert 1 <= len(name) <= 32 and re.match(r"^[a-z0-9][a-z0-9._-]*$", name), f"invalid normalized name: {name}"
   assert not re.match(r"^t[1-9][0-9]*[b-z]?$", name), f"name collides with terminal id: {name}"
   print(name)
   PY
   )"
   run_ca hc exec --on "$DEF_NAME" -- echo custom-tls-default-name-ok | grep -qx "custom-tls-default-name-ok"

   # 清理 R11C 临时绑定，释放 C11A 用于后续 R11A 测试
   run_ca  "$BIN" connect rm "$DEF_NAME"
   run_h11 "$BIN" host revoke --relay wss://127.0.0.1:18803
   kill -TERM "$(cat "$R11/pids/rc.pid")" 2>/dev/null || true
   rm -f "$R11/pids/rc.pid"
   ```

4. **活跃流存在时二次 `host login` 复用连接无中断增发**：
   ```bash
   CA_ADD="$(run_ca "$BIN" connect add "$PAIR_A1" --name box-a --json)"
   CA_BID="$("$PY3" -c 'import json,sys; print(json.loads(sys.argv[1])["binding_id"])' "$CA_ADD")"
   run_ca hc exec --on box-a -- echo box-a-ready | grep -qx "box-a-ready"

   # 启动活跃长流，确认建立后在 Host 上二次执行 host login（无 --token、非交互）
   "$PY3" - "$BIN" "$CA_BID" <<'PY'
   import json, os, subprocess, sys, time

   bin_p, ca_bid = sys.argv[1], sys.argv[2]
   def mk_env(role, sess):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({"HOME":f"/tmp/hcr-e2e11/{role}","XDG_CONFIG_HOME":f"/tmp/hcr-e2e11/{role}/c","XDG_STATE_HOME":f"/tmp/hcr-e2e11/{role}/s","XDG_RUNTIME_DIR":f"/tmp/hcr-e2e11/{role}/r","HC_SESSION":sess,"SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
       return e

   env_h, env_ca, env_cb = mk_env("h", "e11h"), mk_env("ca", "e11a"), mk_env("cb", "e11b")
   stream = subprocess.Popen(
       [bin_p, "connect", "dial", ca_bid, "echo UP; sleep 3; echo STILL_ALIVE"],
       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_ca
   )
   assert stream.stdout.readline() == b"UP\n"

   # 二次 host login 复用已有 R11A 连接增发新配对串
   login2 = subprocess.run(
       [bin_p, "host", "login", "wss://127.0.0.1:18801", "--json"],
       env=env_h, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True
   )
   pair2 = json.loads(login2.stdout)["pairing_string"]
   assert stream.poll() is None, "existing stream was interrupted by second host login"

   # 新配对串在 C11B 正常绑定并执行，同时旧流完整读出 STILL_ALIVE 且以 0 退出
   subprocess.run([bin_p, "connect", "add", pair2, "--name", "box-a2", "--json"], env=env_cb, check=True)
   ex = subprocess.run(["hc", "exec", "--on", "box-a2", "--", "echo", "second-login-ok"], env=env_cb, capture_output=True, text=True, check=True)
   assert ex.stdout.strip() == "second-login-ok"

   rest = stream.stdout.read()
   rc = stream.wait(timeout=10)
   assert rc == 0 and rest == b"STILL_ALIVE\n", f"existing stream failed: rc={rc}, rest={rest!r}"
   subprocess.run([bin_p, "connect", "rm", "box-a2"], env=env_cb, check=True)
   print("Second host login non-disruptive reuse verified.")
   PY
   ```

5. **`host revoke --codes --relay`、`host revoke --codes`、`host revoke --relay` 与 `host revoke --all`**：
   ```bash
   # Host 登录 R11B（使用 --token 方式），并绑定 C11B -> box-b
   OK_B="$(run_h11 "$R11/pty_seq.py" 15 '[["[y/N]","y\n"]]' -- \
     "$BIN" host login wss://127.0.0.1:18802 --token "$TOK_FLAG" --json)"
   PAIR_B1="$("$PY3" -c 'import json,sys; r=json.loads(sys.argv[1]); assert r["rc"]==0, r; s=r["output"]; print(json.loads(s[s.index("{"):])["pairing_string"])' "$OK_B")"
   run_cb "$BIN" connect add "$PAIR_B1" --name box-b --json
   run_cb hc exec --on box-b -- echo box-b-ready | grep -qx "box-b-ready"

   # 5a) host revoke --codes --relay 与 host revoke --codes
   PAIR_PEND_A="$(run_h11 "$BIN" host login wss://127.0.0.1:18801 --json | "$PY3" -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"
   PAIR_PEND_B="$(run_h11 "$BIN" host login wss://127.0.0.1:18802 --json | "$PY3" -c 'import json,sys; print(json.load(sys.stdin)["pairing_string"])')"

   run_h11 "$BIN" host revoke --codes --relay wss://127.0.0.1:18801
   run_h11 "$BIN" host status --json | "$PY3" -c '
   import json, sys
   rs = {r["relay_url"]: r for r in json.load(sys.stdin)["relays"]}
   assert rs["wss://127.0.0.1:18801"]["pending_codes"] == 0, rs
   assert rs["wss://127.0.0.1:18802"]["pending_codes"] >= 1, rs
   '
   ! run_ca "$BIN" connect add "$PAIR_PEND_A" --name bad-a 2> "$R11/code_a.err"
   grep -q "code_invalid" "$R11/code_a.err"

   run_h11 "$BIN" host revoke --codes
   run_h11 "$BIN" host status --json | "$PY3" -c '
   import json, sys
   for r in json.load(sys.stdin)["relays"]:
       assert r["pending_codes"] == 0, r
   '
   ! run_cb "$BIN" connect add "$PAIR_PEND_B" --name bad-b 2> "$R11/code_b.err"
   grep -q "code_invalid" "$R11/code_b.err"

   # 5b) host revoke --relay 仅断开 R11A 及其下 C11A，R11B/C11B 保持正常
   run_h11 "$BIN" host revoke --relay wss://127.0.0.1:18801
   run_h11 "$BIN" host status --json | "$PY3" -c '
   import json, sys
   hs = json.load(sys.stdin)
   urls = [r["relay_url"] for r in hs["relays"]]
   assert "wss://127.0.0.1:18801" not in urls and "wss://127.0.0.1:18802" in urls, hs
   '
   "$PY3" - "$BIN" <<'PY'
   import json, os, subprocess, sys, time
   bin_p = sys.argv[1]
   def mk_env(role, sess):
       e = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
       e.update({"HOME":f"/tmp/hcr-e2e11/{role}","XDG_CONFIG_HOME":f"/tmp/hcr-e2e11/{role}/c","XDG_STATE_HOME":f"/tmp/hcr-e2e11/{role}/s","XDG_RUNTIME_DIR":f"/tmp/hcr-e2e11/{role}/r","HC_SESSION":sess,"SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
       return e
   eca, ecb = mk_env("ca", "e11a"), mk_env("cb", "e11b")
   deadline = time.monotonic() + 10
   while time.monotonic() < deadline:
       st = json.loads(subprocess.check_output([bin_p, "connect", "status", "--json"], env=eca))
       if st["machines"][0]["state"] == "needs_login":
           break
       time.sleep(0.2)
   assert st["machines"][0]["state"] == "needs_login", st
   assert subprocess.run(["hc", "exec", "--on", "box-a", "--", "echo", "no"], env=eca).returncode != 0
   ex_b = subprocess.run(["hc", "exec", "--on", "box-b", "--", "echo", "r11b-alive"], env=ecb, capture_output=True, text=True, check=True)
   assert ex_b.stdout.strip() == "r11b-alive"
   print("host revoke --relay isolation verified.")
   PY

   # 5c) host revoke --all 清空全部 Relay 与 Client，C11B 转为 needs_login
   run_h11 "$BIN" host revoke --all
   run_h11 "$BIN" host status --json | "$PY3" -c '
   import json, sys
   hs = json.load(sys.stdin)
   assert hs["relays"] == [] and hs["clients"] == [], hs
   '
   "$PY3" - "$BIN" <<'PY'
   import json, os, subprocess, sys, time
   bin_p = sys.argv[1]
   ecb = {k: v for k, v in os.environ.items() if k != "HERDR_RELAY_TOKEN"}
   ecb.update({"HOME":"/tmp/hcr-e2e11/cb","XDG_CONFIG_HOME":"/tmp/hcr-e2e11/cb/c","XDG_STATE_HOME":"/tmp/hcr-e2e11/cb/s","XDG_RUNTIME_DIR":"/tmp/hcr-e2e11/cb/r","HC_SESSION":"e11b","SSH_CONNECTION":"127.0.0.1 1 127.0.0.1 2","PATH":f"/Users/cynic/.local/bin:{os.environ['PATH']}"})
   deadline = time.monotonic() + 10
   while time.monotonic() < deadline:
       st = json.loads(subprocess.check_output([bin_p, "connect", "status", "--json"], env=ecb))
       if st["machines"][0]["state"] == "needs_login":
           break
       time.sleep(0.2)
   assert st["machines"][0]["state"] == "needs_login", st
   assert subprocess.run(["hc", "exec", "--on", "box-b", "--", "echo", "no"], env=ecb).returncode != 0
   print("host revoke --all verified.")
   PY
   ```

6. **`HERDR_RELAY_HC_BIN` 环境变量覆盖验证（剥离 `PATH` 中的 `hc`）**：
   ```bash
   # 将 PATH 缩窄为 /usr/bin:/bin（不含 /Users/cynic/.local/bin），仅通过 HERDR_RELAY_HC_BIN 指定 hc
   # 若 HERDR_RELAY_HC_BIN 生效，connect status 读取真实 hc 返回 needs_login（否则会回退为 detached）
   env -u HERDR_RELAY_TOKEN \
     HOME="$R11/ca" XDG_CONFIG_HOME="$R11/ca/c" XDG_STATE_HOME="$R11/ca/s" \
     XDG_RUNTIME_DIR="$R11/ca/r" HC_SESSION="e11a" \
     SSH_CONNECTION="$SSH_CONN" PATH="/usr/bin:/bin" \
     HERDR_RELAY_HC_BIN="/Users/cynic/.local/bin/hc" \
     "$BIN" connect status --json \
     | "$PY3" -c 'import json,sys; d=json.load(sys.stdin); assert d["machines"][0]["state"] == "needs_login", d; print("HERDR_RELAY_HC_BIN verified:", d["machines"][0]["state"])'
   ```

7. **清理 `/tmp/hcr-e2e11` 及全部进程**：
   ```bash
   run_ca  "$BIN" connect rm box-a 2>/dev/null || true
   run_cb  "$BIN" connect rm box-b 2>/dev/null || true
   run_ca  hc server stop 2>/dev/null || true
   run_cb  hc server stop 2>/dev/null || true
   run_h11 hc server stop 2>/dev/null || true

   for pf in "$R11"/pids/*.pid; do
     [ -f "$pf" ] || continue
     kill -TERM "$(cat "$pf")" 2>/dev/null || true
   done
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e11 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -TERM $LSOF_PIDS 2>/dev/null || true
   pkill -TERM -f "/tmp/hcr-e2e11" 2>/dev/null || true
   sleep 1
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e11 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -KILL $LSOF_PIDS 2>/dev/null || true
   pkill -KILL -f "/tmp/hcr-e2e11" 2>/dev/null || true

   rm -rf /tmp/hcr-e2e11
   test ! -e /tmp/hcr-e2e11
   ! ps -ww -eo pid=,args= | grep -F "/tmp/hcr-e2e11" | grep -v grep
   ! pgrep -f "$BIN"
   ```

### 判定标准（Pass / Fail）

- `HERDR_RELAY_TOKEN` 与 `--token` 启动 `serve` 均在日志打印 `<configured via flag/env>` 且不泄露明文；环境变量模式 `ps -ww` 无明文 Token。
- `--tls-cert` / `--tls-key` 启动打印的 SPKI 与 `openssl x509` 计算值完全一致，Host 与 Controller 端到端联通。
- 首次无 `--token` 的 PTY `host login` 触发 `Relay AccessToken:` 交互提示并成功登录；已有活跃流时二次 `host login` 不断开既有流且新配对码可用。
- `connect add` 省略 `--name` 与 `--json` 输出人类可读结果、生成合法默认名称且 `hc exec --on` 成功。
- `host revoke --codes --relay`、`--codes`、`--relay`（不波及另一 Relay）、`--all` 均按预期生效。
- `HERDR_RELAY_HC_BIN` 在 `PATH` 不含 `hc` 时正确定位并调用 `/Users/cynic/.local/bin/hc`。
- `/tmp/hcr-e2e11` 清理彻底，无残留进程。

---

## E2E-12：日志滚动、持久化服务、`host login --name`、`host rename` 与客户端 `hc machine rename`

**目标**：在独立沙箱 `/tmp/hcr-e2e12` 中（使用真实编译产物 `target/debug/herdr-relay` 与隔离的真实 `hc 0.1.23`，零触碰用户 `~/.config`、`~/.local/state` 及 `~/Library/LaunchAgents/dev.herdr.relay.plist`）端到端验证：
1. **三端结构化日志、权限与零密钥脱敏**：`relay.log`、`host.log`、`connect.log` 权限 `0600`（`logs/` `0700`）、`serve` 启动 Banner / `host status` / `connect status` 展示精确 `Log file:` 路径、完整生命周期与字节/耗时统计事件、零密钥泄露，以及 `connect dial` 零日志污染 `stdout`/`stderr`。
2. **`host login --name`、`host rename` 与客户端 `hc machine rename`**：首次 `--name devbox-a` 写入 `host.json` 与 Relay `state.json` 并作为 Controller 默认机器名；`host rename prodbox-b --json` 同步更新 `host.json`、Relay `state.json`、`relay.log`（`event=host_renamed`）与新 Controller `C2` 默认名称；旧 Controller `C1` 执行真实 `hc machine rename devbox-a prodbox-b` 后 `connect status` 维持 `connected`（非 `detached`）、`hc exec --on prodbox-b` 正常、`connect rm prodbox-b` 彻底删除对应 `bindings/<id>.json`。
3. **持久化中继服务与隔离环境变量**：`relay --help`、`relay enable --help`、`relay status --json`（未安装时 `installed: false`）、`HERDR_RELAY_STATE_DIR` + `HERDR_RELAY_LOG_NO_STDERR=1` 静默 stderr 验证，以及真实 macOS `launchd` 集成测试 `macos_relay_service_enable_status_disable`。
4. **全量清理**：彻底停止 `/tmp/hcr-e2e12` 内全部进程并删除沙箱，零残留。

### 执行步骤

1. **初始化独立沙箱 `/tmp/hcr-e2e12`、PTY 驱动与隔离 `hc` 实例**：
   ```bash
   rm -rf /tmp/hcr-e2e12
   mkdir -p /tmp/hcr-e2e12/{r12,r12s,svc_home,pids} \
            /tmp/hcr-e2e12/{h,c1,c2}/{c,s,r}

   cat <<'EOF' > /tmp/hcr-e2e12/env12.sh
   export REPO="/Users/cynic/src/ninehills/herdr-relay"
   export BIN="$REPO/target/debug/herdr-relay"
   export R12="/tmp/hcr-e2e12"
   export BASE_PATH="/Users/cynic/.local/bin:$PATH"
   export SSH_CONN="127.0.0.1 1 127.0.0.1 2"
   export PY3="${PY3:-$(conda run -n dev which python3 2>/dev/null || echo /Users/cynic/miniforge3/envs/dev/bin/python3)}"

   run_h12() {
     env -u HERDR_RELAY_TOKEN -u HERDR_RELAY_STATE_DIR -u HERDR_RELAY_LOG_NO_STDERR \
       HOME="$R12/h" XDG_CONFIG_HOME="$R12/h/c" XDG_STATE_HOME="$R12/h/s" \
       XDG_RUNTIME_DIR="$R12/h/r" HC_SESSION="e12h" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   run_c12a() {
     env -u HERDR_RELAY_TOKEN -u HERDR_RELAY_STATE_DIR -u HERDR_RELAY_LOG_NO_STDERR \
       HOME="$R12/c1" XDG_CONFIG_HOME="$R12/c1/c" XDG_STATE_HOME="$R12/c1/s" \
       XDG_RUNTIME_DIR="$R12/c1/r" HC_SESSION="e12a" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   run_c12b() {
     env -u HERDR_RELAY_TOKEN -u HERDR_RELAY_STATE_DIR -u HERDR_RELAY_LOG_NO_STDERR \
       HOME="$R12/c2" XDG_CONFIG_HOME="$R12/c2/c" XDG_STATE_HOME="$R12/c2/s" \
       XDG_RUNTIME_DIR="$R12/c2/r" HC_SESSION="e12b" \
       SSH_CONNECTION="$SSH_CONN" PATH="$BASE_PATH" "$@"
   }

   wait_log12() {
     local logfile="$1" pattern="$2" timeout_s="${3:-10}"
     "$PY3" - "$logfile" "$pattern" "$timeout_s" <<'PY'
   import pathlib, sys, time
   log, pat, timeout = pathlib.Path(sys.argv[1]), sys.argv[2], float(sys.argv[3])
   deadline = time.monotonic() + timeout
   while time.monotonic() < deadline:
       if log.exists() and pat in log.read_text(errors="replace"):
           sys.exit(0)
       time.sleep(0.1)
   sys.stderr.write(f"timeout waiting for {pat!r} in {log}\n")
   sys.exit(1)
   PY
   }
   EOF
   source /tmp/hcr-e2e12/env12.sh

   cat <<'PY' > "$R12/pty_seq12.py"
   #!/usr/bin/env python3
   """Run command in a controlling PTY and reply sequentially to trigger prompts."""
   import fcntl, json, os, pty, select, signal, subprocess, sys, termios, time

   def main():
       sep = sys.argv.index("--")
       timeout_s = float(sys.argv[1])
       steps = [(t.encode(), s.encode()) for t, s in json.loads(sys.argv[2])]
       cmd = sys.argv[sep + 1:]

       mfd, sfd = pty.openpty()
       def setup_ctty():
           os.setsid()
           fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)

       proc = subprocess.Popen(
           cmd, stdin=sfd, stdout=sfd, stderr=sfd, close_fds=True, preexec_fn=setup_ctty
       )
       os.close(sfd)

       buf = bytearray()
       step_idx = 0
       deadline = time.monotonic() + timeout_s
       try:
           while time.monotonic() < deadline:
               r, _, _ = select.select([mfd], [], [], 0.05)
               if mfd in r:
                   try:
                       chunk = os.read(mfd, 4096)
                   except OSError:
                       chunk = b""
                   if not chunk:
                       break
                   buf.extend(chunk)
                   while step_idx < len(steps):
                       trig, reply = steps[step_idx]
                       if not trig or trig in buf:
                           os.write(mfd, reply)
                           step_idx += 1
                           time.sleep(0.05)
                       else:
                           break
               if proc.poll() is not None:
                   while True:
                       r2, _, _ = select.select([mfd], [], [], 0.05)
                       if mfd not in r2:
                           break
                       try:
                           chunk = os.read(mfd, 4096)
                       except OSError:
                           break
                       if not chunk:
                           break
                       buf.extend(chunk)
                   break
           else:
               proc.send_signal(signal.SIGTERM)
               try:
                   proc.wait(timeout=2)
               except subprocess.TimeoutExpired:
                   proc.kill()
                   proc.wait()
       finally:
           os.close(mfd)

       rc = proc.wait()
       print(json.dumps({"rc": rc, "steps_sent": step_idx, "output": buf.decode("utf-8", errors="replace")}))

   if __name__ == "__main__":
       main()
   PY
   chmod +x "$R12/pty_seq12.py"

   run_h12  hc server start
   run_c12a hc server start
   run_c12b hc server start
   ```

2. **前台 `serve` 日志与 Banner、`host login --name devbox-a`、默认名 `connect add` 与 `connect dial` 零 stdio 污染**：
   ```bash
   # 启动前台 Relay R12，分别捕获 stdout（Banner）与 stderr（前台镜像日志）
   env -u HERDR_RELAY_TOKEN -u HERDR_RELAY_STATE_DIR -u HERDR_RELAY_LOG_NO_STDERR \
     XDG_STATE_HOME="$R12/r12" \
     "$BIN" serve --listen 127.0.0.1:18812 > "$R12/r12.out" 2> "$R12/r12.err" &
   echo $! > "$R12/pids/r12.pid"
   wait_log12 "$R12/r12.out" "Listening on wss://127.0.0.1:18812" 10

   RELAY_LOG="$R12/r12/herdr-relay/logs/relay.log"
   HOST_LOG="$R12/h/s/herdr-relay/logs/host.log"
   C1_LOG="$R12/c1/s/herdr-relay/logs/connect.log"
   C2_LOG="$R12/c2/s/herdr-relay/logs/connect.log"

   # 核对 serve 启动 Banner 展示精确 Log file 路径，且前台 stderr 与 relay.log 均记录 event=started
   grep -Fq "Log file: $RELAY_LOG" "$R12/r12.out"
   wait_log12 "$R12/r12.err" "event=started" 5
   wait_log12 "$RELAY_LOG" "event=started" 5
   R12_TOK="$(tr -d '\r\n' < "$R12/r12/herdr-relay/access_token")"

   # Host 首次登录携带 --name devbox-a
   LOGIN_A="$(run_h12 "$R12/pty_seq12.py" 15 '[["[y/N]","y\n"]]' -- \
     "$BIN" host login wss://127.0.0.1:18812 --token "$R12_TOK" --name devbox-a --json)"
   "$PY3" - "$LOGIN_A" "$R12/h/c/herdr-relay/host.json" "$R12/r12/herdr-relay/state.json" "$R12/pair_a.json" <<'PY'
   import json, pathlib, sys
   ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
   def b62_decode(s):
       n = 0
       for ch in s:
           n = n * 62 + ALPHABET.index(ch)
       return n.to_bytes(max((n.bit_length() + 7) // 8, 1), "big")

   res = json.loads(sys.argv[1])
   assert res["rc"] == 0, f"host login --name failed: {res}"
   out = res["output"]
   login_obj = json.loads(out[out.index("{"):])
   assert login_obj["host_name"] == "devbox-a", login_obj

   payload = json.loads(b62_decode(login_obj["pairing_string"]).decode("utf-8"))
   assert payload["host"] == "devbox-a", f"pairing payload host mismatch: {payload}"

   host_json = json.loads(pathlib.Path(sys.argv[2]).read_text())
   assert host_json["host_name"] == "devbox-a", host_json

   state_json = json.loads(pathlib.Path(sys.argv[3]).read_text())
   hid = login_obj["host_id"]
   assert state_json["hosts"][hid]["host_name"] == "devbox-a", state_json

   pathlib.Path(sys.argv[4]).write_text(json.dumps({
       "pairing_string": login_obj["pairing_string"],
       "host_id": hid,
       "code": payload["code"],
       "psk": payload["psk"],
   }))
   PY

   PAIR_A="$("$PY3" -c 'import json; print(json.load(open("/tmp/hcr-e2e12/pair_a.json"))["pairing_string"])')"
   HOST_ID="$("$PY3" -c 'import json; print(json.load(open("/tmp/hcr-e2e12/pair_a.json"))["host_id"])')"

   # 核对 host status（文本与 JSON）展示 devbox-a 与精确 Log file 路径
   HOST_ST_TXT="$(run_h12 "$BIN" host status)"
   echo "$HOST_ST_TXT" | grep -Fq "HOST: devbox-a ("
   echo "$HOST_ST_TXT" | grep -Fq "Log file: $HOST_LOG"
   run_h12 "$BIN" host status --json | "$PY3" -c "import json,sys; d=json.load(sys.stdin); assert d['host_name']=='devbox-a' and d['log_file']=='$HOST_LOG', d"

   # Controller C1 执行 connect add 省略 --name，验证默认注册为 devbox-a
   ADD_C1_TXT="$(run_c12a "$BIN" connect add "$PAIR_A")"
   echo "$ADD_C1_TXT" | grep -Fq "Added machine 'devbox-a' (host 'devbox-a')"
   run_c12a hc exec --on devbox-a -- echo e12-devbox-a-ok | grep -qx "e12-devbox-a-ok"

   # 核对 connect status（文本与 JSON）展示 devbox-a 与精确 Log file 路径，并保存 C1 密钥快照供后续脱敏检查
   C1_ST_TXT="$(run_c12a "$BIN" connect status)"
   echo "$C1_ST_TXT" | grep -Fq "devbox-a"
   echo "$C1_ST_TXT" | grep -Fq "Log file: $C1_LOG"
   C1_ST_JSON="$(run_c12a "$BIN" connect status --json)"
   C1_BID="$("$PY3" - "$C1_ST_JSON" "$C1_LOG" "$R12/c1/c/herdr-relay/bindings" "$R12/c1_secrets.json" <<'PY'
   import json, pathlib, sys
   st = json.loads(sys.argv[1])
   assert st["log_file"] == sys.argv[2], st
   m = st["machines"][0]
   assert m["name"] == "devbox-a" and m["state"] == "connected", m
   bid = m["binding_id"]
   bf = json.loads((pathlib.Path(sys.argv[3]) / f"{bid}.json").read_text())
   pathlib.Path(sys.argv[4]).write_text(json.dumps({"reconnect_token": bf["reconnect_token"], "csk": bf["csk"]}))
   print(bid)
   PY
   )"

   # 验证 connect dial 对 stdout/stderr 零日志污染
   run_c12a "$BIN" connect dial "$C1_BID" "echo E12_DIAL_PURE" > "$R12/dial.out" 2> "$R12/dial.err"
   "$PY3" - "$R12/dial.out" "$R12/dial.err" <<'PY'
   import pathlib, sys
   out = pathlib.Path(sys.argv[1]).read_bytes()
   err = pathlib.Path(sys.argv[2]).read_bytes()
   assert out == b"E12_DIAL_PURE\n", f"unexpected dial stdout: {out!r}"
   assert err == b"", f"connect dial leaked logs to stderr: {err!r}"
   PY
   ```

3. **`host rename prodbox-b`、新 Controller `C2` 默认名、旧 Controller `C1` `hc machine rename` 与 `host revoke`**：
   ```bash
   # 在 Host 上执行 host rename prodbox-b --json
   REN_JSON="$(run_h12 "$BIN" host rename prodbox-b --json)"
   "$PY3" - "$REN_JSON" "$R12/h/c/herdr-relay/host.json" "$R12/r12/herdr-relay/state.json" "$HOST_ID" <<'PY'
   import json, pathlib, sys, time
   r = json.loads(sys.argv[1])
   assert r["host_name"] == "prodbox-b" and r["previous_name"] == "devbox-a", r
   assert r["synced_relays"] == 1 and r["online"] is True, r

   hj = json.loads(pathlib.Path(sys.argv[2]).read_text())
   assert hj["host_name"] == "prodbox-b", hj

   state_path = pathlib.Path(sys.argv[3])
   hid = sys.argv[4]
   deadline = time.monotonic() + 5
   while time.monotonic() < deadline:
       sj = json.loads(state_path.read_text())
       if sj["hosts"][hid].get("host_name") == "prodbox-b":
           break
       time.sleep(0.1)
   else:
       raise AssertionError(f"Relay state.json did not update host_name: {sj}")
   PY

   wait_log12 "$RELAY_LOG" "event=host_renamed" 5
   run_h12 "$BIN" host status | grep -Fq "HOST: prodbox-b ("

   # 签发新配对串给新 Controller C2（省略 --name），验证自动获得 prodbox-b
   LOGIN_B="$(run_h12 "$BIN" host login wss://127.0.0.1:18812 --json)"
   "$PY3" - "$LOGIN_B" "$R12/pair_b.json" <<'PY'
   import json, pathlib, sys
   ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
   def b62_decode(s):
       n = 0
       for ch in s:
           n = n * 62 + ALPHABET.index(ch)
       return n.to_bytes(max((n.bit_length() + 7) // 8, 1), "big")
   obj = json.loads(sys.argv[1])
   assert obj["host_name"] == "prodbox-b", obj
   payload = json.loads(b62_decode(obj["pairing_string"]).decode("utf-8"))
   assert payload["host"] == "prodbox-b", payload
   pathlib.Path(sys.argv[2]).write_text(json.dumps({
       "pairing_string": obj["pairing_string"],
       "code": payload["code"],
       "psk": payload["psk"],
   }))
   PY
   PAIR_B="$("$PY3" -c 'import json; print(json.load(open("/tmp/hcr-e2e12/pair_b.json"))["pairing_string"])')"

   ADD_C2_TXT="$(run_c12b "$BIN" connect add "$PAIR_B")"
   echo "$ADD_C2_TXT" | grep -Fq "Added machine 'prodbox-b' (host 'prodbox-b')"
   run_c12b hc exec --on prodbox-b -- echo e12-c2-prodbox-ok | grep -qx "e12-c2-prodbox-ok"

   C2_ST_JSON="$(run_c12b "$BIN" connect status --json)"
   C2_CID="$("$PY3" - "$C2_ST_JSON" "$R12/c2/c/herdr-relay/bindings" "$R12/c2_secrets.json" <<'PY'
   import json, pathlib, sys
   m = json.loads(sys.argv[1])["machines"][0]
   assert m["name"] == "prodbox-b" and m["state"] == "connected", m
   bf = json.loads((pathlib.Path(sys.argv[2]) / f"{m['binding_id']}.json").read_text())
   pathlib.Path(sys.argv[3]).write_text(json.dumps({"reconnect_token": bf["reconnect_token"], "csk": bf["csk"]}))
   print(m["client_id"])
   PY
   )"

   # 在已有 Controller C1 上执行真实 hc machine rename devbox-a prodbox-b
   run_c12a hc machine rename devbox-a prodbox-b --json
   run_c12a "$BIN" connect status --json | "$PY3" - "$C1_BID" <<'PY'
   import json, sys
   st = json.load(sys.stdin)
   m = st["machines"][0]
   assert m["name"] == "prodbox-b", f"renamed machine name not reflected: {m}"
   assert m["state"] == "connected", f"renamed machine unexpectedly detached/broken: {m}"
   assert m["binding_id"] == sys.argv[1], m
   PY
   run_c12a hc exec --on prodbox-b -- echo e12-c1-renamed-ok | grep -qx "e12-c1-renamed-ok"

   # 在 C1 上按新名称 connect rm prodbox-b，验证底层 bindings/<id>.json 与 hc 记录同步清除
   run_c12a "$BIN" connect rm prodbox-b
   test -z "$(ls -A "$R12/c1/c/herdr-relay/bindings" 2>/dev/null)"
   run_c12a hc machine ls --json | "$PY3" -c 'import json,sys; assert json.load(sys.stdin)["machines"] == []'

   # 在 Host 上吊销 C2（产生 relay.log event=client_revoked）并清理 C2 本地绑定
   run_h12 "$BIN" host revoke "$C2_CID"
   wait_log12 "$RELAY_LOG" "event=client_revoked" 5
   run_c12b "$BIN" connect rm prodbox-b
   ```

4. **校验三端日志目录/文件权限（`0700`/`0600`）、全量事件与零密钥脱敏**：
   ```bash
   for d in \
     "$R12/r12/herdr-relay/logs" \
     "$R12/h/s/herdr-relay/logs" \
     "$R12/c1/s/herdr-relay/logs" \
     "$R12/c2/s/herdr-relay/logs"; do
     mode="$(stat -f '%Lp' "$d")"
     test "$mode" = "700" || { echo "FAIL log dir $d mode=$mode"; exit 1; }
   done

   for f in "$RELAY_LOG" "$HOST_LOG" "$C1_LOG" "$C2_LOG"; do
     mode="$(stat -f '%Lp' "$f")"
     test "$mode" = "600" || { echo "FAIL log file $f mode=$mode"; exit 1; }
   done

   "$PY3" - "$R12" "$RELAY_LOG" "$HOST_LOG" "$C1_LOG" "$C2_LOG" "$R12/r12.err" <<'PY'
   import json, pathlib, sys

   r12 = pathlib.Path(sys.argv[1])
   relay_txt = pathlib.Path(sys.argv[2]).read_text()
   host_txt = pathlib.Path(sys.argv[3]).read_text()
   c1_txt = pathlib.Path(sys.argv[4]).read_text()
   c2_txt = pathlib.Path(sys.argv[5]).read_text()
   r12_err = pathlib.Path(sys.argv[6]).read_text()

   # 1) 校验 relay.log 关键事件与 bridge_closed 统计字段
   for ev in [
       "event=started",
       "event=host_registered",
       "event=code_issued",
       "event=pair_ready",
       "event=pair_committed",
       "event=host_renamed",
       "event=client_revoked",
   ]:
       assert ev in relay_txt, f"missing {ev} in relay.log"
   bridge_lines = [ln for ln in relay_txt.splitlines() if "event=bridge_closed" in ln]
   assert bridge_lines, "missing event=bridge_closed in relay.log"
   assert any(
       "bytes_c2h=" in ln and "bytes_h2c=" in ln and "duration_ms=" in ln
       for ln in bridge_lines
   ), f"bridge_closed missing stats fields: {bridge_lines}"

   # 2) 校验 host.log 关键事件
   for ev in [
       "event=started",
       "event=connected",
       "event=pair_completed",
       "event=session_started",
       "event=session_closed",
   ]:
       assert ev in host_txt, f"missing {ev} in host.log"

   # 3) 校验 connect.log 关键事件
   for ev in ["event=pair_succeeded", "event=dial_connected", "event=dial_closed", "event=machine_removed"]:
       assert ev in c1_txt, f"missing {ev} in c1 connect.log"

   # 4) 校验所有日志与 stderr 零敏感密钥泄露
   secrets = [
       (r12 / "r12/herdr-relay/access_token").read_text().strip(),
   ]
   hj = json.loads((r12 / "h/c/herdr-relay/host.json").read_text())
   secrets.extend([hj["host_auth_sk"], hj["host_noise_sk"]])
   for p in ["pair_a.json", "pair_b.json"]:
       d = json.loads((r12 / p).read_text())
       secrets.extend([d["code"], d["psk"]])
   for p in ["c1_secrets.json", "c2_secrets.json"]:
       d = json.loads((r12 / p).read_text())
       secrets.extend([d["reconnect_token"], d["csk"]])

   assert len(secrets) == 11 and all(secrets), f"incomplete secret list: {len(secrets)}"
   for name, body in [
       ("relay.log", relay_txt),
       ("host.log", host_txt),
       ("c1/connect.log", c1_txt),
       ("c2/connect.log", c2_txt),
       ("r12.err", r12_err),
   ]:
       for sec in secrets:
           assert sec not in body, f"SECRET LEAKED in {name}"
   print("Three-tier logs, stats, and zero-secret redaction verified.")
   PY
   ```

5. **持久化中继服务（`relay`）CLI、`HERDR_RELAY_STATE_DIR` / `HERDR_RELAY_LOG_NO_STDERR` 隔离与真实 macOS `launchd` 集成测试**：
   ```bash
   # 校验 relay 子命令帮助信息
   RELAY_HELP="$("$BIN" relay --help)"
   echo "$RELAY_HELP" | grep -qw "enable"
   echo "$RELAY_HELP" | grep -qw "status"
   echo "$RELAY_HELP" | grep -qw "disable"
   ENABLE_HELP="$("$BIN" relay enable --help)"
   for flag in "--listen" "--token" "--tls-cert" "--tls-key" "--no-tls"; do
     echo "$ENABLE_HELP" | grep -Fq -- "$flag"
   done

   # 隔离 HOME 与 HERDR_RELAY_STATE_DIR 校验未安装时的 relay status --json（绝不触碰用户真实 ~/Library/LaunchAgents）
   env HOME="$R12/svc_home" HERDR_RELAY_STATE_DIR="$R12/r12s" \
     "$BIN" relay status --json | "$PY3" - "$R12/r12s" "$R12/svc_home" <<'PY'
   import json, sys
   st = json.load(sys.stdin)
   assert st["installed"] is False, st
   assert st["state_dir"] == sys.argv[1], st
   assert st["log_file"] == f"{sys.argv[1]}/logs/relay.log", st
   assert st["unit_path"].startswith(sys.argv[2]), st
   PY

   # 验证 HERDR_RELAY_STATE_DIR 与 HERDR_RELAY_LOG_NO_STDERR=1（服务模式静默 stderr，仅写 relay.log）
   env -u HERDR_RELAY_TOKEN HERDR_RELAY_STATE_DIR="$R12/r12s" HERDR_RELAY_LOG_NO_STDERR=1 \
     "$BIN" serve --listen 127.0.0.1:18813 > "$R12/r12s.out" 2> "$R12/r12s.err" &
   R12S_PID=$!
   echo "$R12S_PID" > "$R12/pids/r12s.pid"
   wait_log12 "$R12/r12s.out" "Listening on wss://127.0.0.1:18813" 10
   grep -Fq "Log file: $R12/r12s/logs/relay.log" "$R12/r12s.out"
   wait_log12 "$R12/r12s/logs/relay.log" "event=started" 5
   test ! -s "$R12/r12s.err"
   kill -TERM "$R12S_PID" && wait "$R12S_PID" 2>/dev/null || true
   rm -f "$R12/pids/r12s.pid"

   # 运行真实 macOS launchd 持久化服务集成测试（独立标签 dev.herdr.relay.int.<pid> + 临时目录 + Drop 自动 bootout 清理）
   cd "$REPO" && cargo test --test integration macos_relay_service_enable_status_disable -- --nocapture
   ```

6. **清理 `/tmp/hcr-e2e12` 及全部进程**：
   ```bash
   run_c12a hc server stop 2>/dev/null || true
   run_c12b hc server stop 2>/dev/null || true
   run_h12  hc server stop 2>/dev/null || true

   for pf in "$R12"/pids/*.pid; do
     [ -f "$pf" ] || continue
     kill -TERM "$(cat "$pf")" 2>/dev/null || true
   done
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e12 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -TERM $LSOF_PIDS 2>/dev/null || true
   pkill -TERM -f "/tmp/hcr-e2e12" 2>/dev/null || true
   sleep 1
   LSOF_PIDS="$(lsof -t +D /tmp/hcr-e2e12 2>/dev/null | sort -u || true)"
   [ -n "$LSOF_PIDS" ] && kill -KILL $LSOF_PIDS 2>/dev/null || true
   pkill -KILL -f "/tmp/hcr-e2e12" 2>/dev/null || true

   rm -rf /tmp/hcr-e2e12
   test ! -e /tmp/hcr-e2e12
   ! ps -ww -eo pid=,args= | grep -F "/tmp/hcr-e2e12" | grep -v grep
   ! pgrep -f "$BIN"
   ```

### 判定标准（Pass / Fail）

- `relay.log`、`host.log`、`connect.log` 全部存在于 `0700` `logs/` 目录下且文件权限严格为 `0600`；`serve` 启动 Banner、`host status`、`connect status` 均准确打印 `Log file:` 路径。
- `relay.log` 包含 `event=started`、`host_registered`、`code_issued`、`pair_ready`、`pair_committed`、`bridge_closed`（含 `bytes_c2h`/`bytes_h2c`/`duration_ms`）、`host_renamed`、`client_revoked`；`host.log` 与 `connect.log` 记录完整连接/配对/会话事件；全部日志及 `stderr` 中 `access_token`、`code`、`psk`、`reconnect_token`、`csk`、`host_auth_sk`、`host_noise_sk` 出现次数均为 `0`。
- `connect dial` 对 `stdout`/`stderr` 零日志污染；`HERDR_RELAY_LOG_NO_STDERR=1` 时 `serve` stderr 为空。
- `host login --name devbox-a` 持久化至 `host.json` 与 Relay `state.json`，`C1` 省略 `--name` 自动绑定为 `devbox-a`；`host rename prodbox-b --json` 同步更新后新配对的 `C2` 自动获得 `prodbox-b` 并通过 `hc exec --on prodbox-b`。
- 已有 `C1` 执行真实 `hc machine rename devbox-a prodbox-b` 后，`connect status` 仍保持 `connected`（非 `detached`），`hc exec --on prodbox-b` 正常，且 `connect rm prodbox-b` 完整删除底层 `bindings/<id>.json` 与 `hc` 条目。
- `relay --help`、`relay enable --help`、`relay status --json`（`installed: false`）与真实 `launchd` 集成测试 `macos_relay_service_enable_status_disable` 全部通过，且未触碰用户真实 `~/Library/LaunchAgents/dev.herdr.relay.plist`。
- `/tmp/hcr-e2e12` 清理彻底，无残留进程。

---

## 验收结果汇总表（供测试执行器填报）

| 场景编号 | 对应 AC / 范围 | 核心验证项 | 结果 | 关键观测数据 / 备注 |
| :--- | :--- | :--- | :--- | :--- |
| `E2E-00` | Preflight | 构建、隐藏 `dial`、`hc 0.1.23` 多实例隔离、TLS 1.3 `PY3` | PASS / FAIL | 3 个独立 `core.id` |
| `E2E-01` | AC #1 | 零配置 TLS、TOFU `[y/N]`、证书轮换阻断、`--no-tls` 限 loopback | PASS / FAIL | SPKI 64-hex / 轮换前后指纹 |
| `E2E-02` | AC #2 | 错/缺 Token 拒绝、Controller 零 Token 全流程 | PASS / FAIL | `auth_failed` |
| `E2E-03` | AC #3 | 真实 TLS 1.3 抓包零明文、恶意 Relay 劫持与防重放零子进程 | PASS / FAIL | 抓包帧数与字节数 |
| `E2E-04` | AC #4 | Base62 8 字段解码、并发 1 胜 1 败、过期 `code_expired` | PASS / FAIL | `code_invalid` / `code_expired` |
| `E2E-05` | AC #5 | 2 Relay × 2 Controller 并发全量 `hc` + 双端 `status` | PASS / FAIL | `ls/exec/file/run/put/attach/kill` |
| `E2E-06` | AC #6 | `16 MiB + 9 B` Framed、8 MiB `file/put`、100 MiB 背压 RSS | PASS / FAIL | 峰值 RSS / 增量 RSS |
| `E2E-07` | AC #7 | 秒级吊销、`hc attach <1s`、`needs_login`、双路径 `--replace` | PASS / FAIL | 断开耗时 ms、同 `binding_id` |
| `E2E-08` | AC #8 | Relay 重启、60s 断网无僵尸流、离线 `revoke` 对账 | PASS / FAIL | 重连耗时、流计数 |
| `E2E-09` | AC #9 | `0700`/`0600` 权限、`argv` 与 `hc machine ls` 零密钥 | PASS / FAIL | 核查路径与进程数 |
| `E2E-10` | Teardown | `detached` 状态、`connect rm`、全量清理无残留 | PASS / FAIL | 残留进程数 = 0 |
| `E2E-11` | README 补齐 | `HERDR_RELAY_TOKEN`、`--token`、`--tls-cert/key`、交互密码、二次复用、默认名、`--codes/--relay/--all`、`HERDR_RELAY_HC_BIN` | PASS / FAIL | 全链路覆盖与清理 |
| `E2E-12` | 新特性全链路 | 三端滚动日志与零密钥脱敏、`host login --name`、`host rename`、`hc machine rename` 兼容、`relay` 持久化服务 | PASS / FAIL | 0600 日志 / 重命名 / launchd |

---

## README ↔ E2E 覆盖对照表

下表确认 [README.md](../README.md) 与 [README.zh-CN.md](../README.zh-CN.md) 中全部用户命令、选项与环境变量均已被 `E2E-00`–`E2E-12` 100% 覆盖：

| README 操作链路 | CLI 命令 / 选项 / 环境变量 | 对应 E2E 场景 |
| :--- | :--- | :--- |
| 默认零配置启动中继（自动证书、Token 与日志路径） | `herdr-relay serve --listen <ADDR>` | `E2E-01` §1、`E2E-08` §1、`E2E-09`、`E2E-12` §2 |
| 环境变量传入固定 AccessToken 启动中继 | `HERDR_RELAY_TOKEN=... herdr-relay serve` | `E2E-11` §2 |
| 参数显式传入固定 AccessToken 启动中继 | `herdr-relay serve --token <TOKEN>` | `E2E-11` §2 |
| 自定义 PEM 证书与私钥启动中继 | `herdr-relay serve --tls-cert <P> --tls-key <P>` | `E2E-11` §3 |
| 反向代理明文模式（允许 loopback / 拒绝非 loopback） | `herdr-relay serve --no-tls --listen ...` | `E2E-01` §6、`E2E-03` §1 |
| 持久化中继服务安装、状态查询与卸载 | `herdr-relay relay enable\|status [--json]\|disable` | `E2E-12` §5 |
| 自定义状态/日志目录与服务模式静默 stderr | `HERDR_RELAY_STATE_DIR`、`HERDR_RELAY_LOG_NO_STDERR=1` | `E2E-12` §5 |
| 被控端首次登录（非交互拒绝 / `[y/N]` 拒绝与锁定 / 错缺 Token） | `herdr-relay host login <URL> --token <TOK>` | `E2E-01` §2–5、`E2E-02` §2–3 |
| 被控端首次登录设置自定义持久化主机名 | `herdr-relay host login <URL> --name <NAME>` | `E2E-12` §2 |
| 被控端首次登录通过环境变量传 Token | `HERDR_RELAY_TOKEN=... herdr-relay host login <URL>` | `E2E-11` §2 |
| 被控端首次登录省略 `--token` 交互隐式输入 | `herdr-relay host login <URL>`（PTY `Relay AccessToken:`） | `E2E-11` §3 |
| 已登录 Relay 二次 `host login` 复用连接无中断增发 | `herdr-relay host login <URL>` | `E2E-11` §4、`E2E-05` §1 |
| 被控端同时接入多个 Relay | `herdr-relay host login <URL_1>` + `<URL_2>` | `E2E-05` §1、`E2E-11` §5 |
| 被控机重命名并同步 Relay 与新配对默认名 | `herdr-relay host rename <NEW_NAME> [--json]` | `E2E-12` §3 |
| 被控端状态查询（主机名、表格、JSON 与 `Log file:`） | `herdr-relay host status [--json]` | `E2E-05` §3、`E2E-08`、`E2E-11` §5、`E2E-12` §2–3 |
| 被控端常驻守护进程自动拉起与重启恢复 | `herdr-relay host daemon` | `E2E-01` §4、`E2E-08` §3、`E2E-09` |
| 控制端绑定（省略 `--name`/`--json`，采用 Host 自定义默认名） | `herdr-relay connect add <PAIR>` | `E2E-11` §3、`E2E-12` §2–3 |
| 控制端绑定（自定义 `--name`、`--json`、零 Token） | `herdr-relay connect add <PAIR> --name <N> --json` | `E2E-02` §4、`E2E-04`、`E2E-05` §1 |
| 日常 `hc` 全量操作（并发 + 大帧 + 背压） | `hc ls`、`exec --on`、`file read/write/edit --on`、`run --on --bg`、`put`、`attach`、`kill` | `E2E-05` §2、`E2E-06` |
| 控制端本地改名与 `binding_id` 兼容 | `hc machine rename <OLD> <NEW>` + `connect status`/`connect rm` | `E2E-12` §3 |
| 控制端状态查询（表格、JSON、`needs_login`、`detached`、`Log file:`） | `herdr-relay connect status [--json]` | `E2E-05` §3、`E2E-07` §2、`E2E-10` §1、`E2E-12` §2–3 |
| 吊销单个控制端（在线秒级 + 离线对账） | `herdr-relay host revoke <CLIENT_ID>` | `E2E-07` §1–2、`E2E-08` §3、`E2E-12` §3 |
| 作废未消费待配对码（全局与单 Relay） | `herdr-relay host revoke --codes [--relay <URL>]` | `E2E-11` §5 |
| 断开并注销指定 Relay 及其下全部控制端 | `herdr-relay host revoke --relay <URL>` | `E2E-11` §5 |
| 吊销全部 Relay 与全部控制端授权 | `herdr-relay host revoke --all` | `E2E-11` §5 |
| 控制端原地重配对（非交互 + TTY `hc machine login`） | `herdr-relay connect add --replace --name <N> <PAIR>` | `E2E-07` §3 |
| 控制端移除绑定（本地 + `hc` + 远端解绑，兼容改名） | `herdr-relay connect rm <NAME>` | `E2E-10` §1、`E2E-12` §3 |
| 自定义 `hc` 二进制路径环境变量 | `HERDR_RELAY_HC_BIN=<PATH>` | `E2E-11` §6 |
| 三端结构化日志、权限、零密钥脱敏与 `connect dial` 零 stdio 污染 | `logs/{relay,host,connect}.log`、`0700`/`0600`、`connect dial` | `E2E-12` §2、§4 |
| 本地目录与凭证权限、进程与配置零密钥泄露 | `0700` / `0600`、`ps -ww`、`hc machine ls --json` | `E2E-09`、`E2E-12` §4 |
