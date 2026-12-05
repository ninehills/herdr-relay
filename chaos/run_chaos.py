#!/usr/bin/env python3
"""Docker-based real-container chaos test suite for herdr-relay + real hc/herdr-core."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shlex
import subprocess
import sys
import time
from typing import Any

IMAGE = "herdr-relay-chaos:latest"
NETWORK = "herdr-chaos-net"
PREFIX = "herdr-chaos"
HOSTS = ["host-1", "host-2"]
RELAYS = ["relay-1", "relay-2"]
CTRLS = ["ctrl-1", "ctrl-2"]
CONTAINERS = RELAYS + HOSTS + CTRLS

HOSTNAMES = {
    "relay-1": "relay-1",
    "relay-2": "relay-2",
    "host-1": "Host_Alpha.BOX!",
    "host-2": "Host_Beta.2",
    "ctrl-1": "ctrl-1",
    "ctrl-2": "ctrl-2",
}

CHAOS_TIMING_ENV = {
    "HERDR_RELAY_PING_INTERVAL_MS": "1500",
    "HERDR_RELAY_PONG_TIMEOUT_MS": "1500",
    "HERDR_RELAY_RECONNECT_INITIAL_MS": "200",
    "HERDR_RELAY_RECONNECT_MAX_MS": "1500",
    "HERDR_RELAY_STREAM_TIMEOUT_MS": "2000",
    "HERDR_RELAY_LOG_NO_STDERR": "1",
    "SSH_CONNECTION": "127.0.0.1 1 127.0.0.1 2",
}


class ChaosError(AssertionError):
    """Raised when a chaos invariant or health check fails."""


@dataclass
class ScenarioResult:
    name: str
    passed: bool
    duration_s: float
    metrics: dict[str, Any] = field(default_factory=dict)
    error: str = ""


def run_host_cmd(cmd: list[str], check: bool = True, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, text=True, capture_output=True, check=check, timeout=timeout)


def cname(role: str) -> str:
    return f"{PREFIX}-{role}"


def scenario_env(sid: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    base = f"/chaos/{sid}"
    env = dict(CHAOS_TIMING_ENV)
    env["HOME"] = f"{base}/home"
    env["XDG_CONFIG_HOME"] = f"{base}/cfg"
    env["XDG_STATE_HOME"] = f"{base}/state"
    env["XDG_RUNTIME_DIR"] = f"{base}/rt"
    if extra:
        env.update(extra)
    return env


def dexec(
    role: str,
    cmd: list[str] | str,
    *,
    sid: str = "global",
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    merged_env = scenario_env(sid, env)
    docker_cmd = ["docker", "exec", "-i" if input_bytes is not None else "-i"]
    for k, v in merged_env.items():
        docker_cmd.extend(["-e", f"{k}={v}"])
    docker_cmd.append(cname(role))
    if isinstance(cmd, str):
        docker_cmd.extend(["sh", "-c", cmd])
    else:
        docker_cmd.extend(cmd)
    res = subprocess.run(
        docker_cmd,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise ChaosError(
            f"[{role}/{sid}] command {cmd!r} failed (rc={res.returncode}):\n"
            f"stdout={res.stdout.decode(errors='replace')}\nstderr={res.stderr.decode(errors='replace')}"
        )
    return res


def dexec_text(
    role: str,
    cmd: list[str] | str,
    *,
    sid: str = "global",
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> tuple[int, str, str]:
    res = dexec(role, cmd, sid=sid, env=env, check=check, timeout=timeout)
    return res.returncode, res.stdout.decode(errors="replace"), res.stderr.decode(errors="replace")


def init_scenario_dirs(sid: str, roles: list[str]) -> None:
    base = f"/chaos/{sid}"
    for role in roles:
        dexec(
            role,
            f"rm -rf {shlex.quote(base)} && mkdir -p {base}/home {base}/cfg {base}/state {base}/rt {base}/bin && chmod 700 {base}/rt",
            sid=sid,
        )


def container_ip(role: str) -> str:
    res = run_host_cmd(
        ["docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{NETWORK}\").IPAddress}}}}", cname(role)]
    )
    ip = res.stdout.strip()
    if not ip:
        raise ChaosError(f"failed to resolve IP for {role}")
    return ip


def wait_until(desc: str, fn: Any, timeout: float = 15.0, interval: float = 0.2) -> Any:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            val = fn()
            if val:
                return val
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(interval)
    raise ChaosError(f"timed out after {timeout:.1f}s waiting for {desc} (last_err={last_err})")


class ClusterManager:
    def __init__(self, binary_path: Path, keep_on_fail: bool = False) -> None:
        self.binary_path = binary_path
        self.keep_on_fail = keep_on_fail
        self.secrets: set[str] = set()
        self.paused: set[str] = set()

    def track_secret(self, s: str | None) -> None:
        if s and len(s) >= 8:
            self.secrets.add(s)

    def setup(self) -> None:
        self.teardown()
        run_host_cmd(["docker", "network", "create", NETWORK])
        for role in CONTAINERS:
            run_host_cmd([
                "docker",
                "run",
                "-d",
                "--name",
                cname(role),
                "--hostname",
                HOSTNAMES[role],
                "--network",
                NETWORK,
                "--cap-add=NET_ADMIN",
                "-v",
                f"{self.binary_path}:/usr/local/bin/herdr-relay:ro",
                IMAGE,
            ])

    def teardown(self) -> None:
        for role in list(self.paused):
            run_host_cmd(["docker", "unpause", cname(role)], check=False)
        self.paused.clear()
        for role in CONTAINERS:
            run_host_cmd(["docker", "rm", "-f", cname(role)], check=False)
        run_host_cmd(["docker", "network", "rm", NETWORK], check=False)

    def pause(self, role: str) -> None:
        run_host_cmd(["docker", "pause", cname(role)])
        self.paused.add(role)

    def unpause(self, role: str) -> None:
        run_host_cmd(["docker", "unpause", cname(role)], check=False)
        self.paused.discard(role)

    def block_peer(self, src_role: str, dst_ip: str) -> None:
        dexec(
            src_role,
            f"iptables -A OUTPUT -d {shlex.quote(dst_ip)} -j DROP && iptables -A INPUT -s {shlex.quote(dst_ip)} -j DROP",
        )

    def unblock_all(self, role: str) -> None:
        dexec(role, "iptables -F OUTPUT || true; iptables -F INPUT || true", check=False)

    def apply_tc(self, role: str, netem_args: str, tbf_args: str | None = None) -> None:
        cmd = f"tc qdisc del dev eth0 root 2>/dev/null || true; tc qdisc add dev eth0 root handle 1: netem {netem_args}"
        if tbf_args:
            cmd += f" && tc qdisc add dev eth0 parent 1:1 handle 10: tbf {tbf_args}"
        dexec(role, cmd)

    def clear_tc(self, role: str) -> None:
        dexec(role, "tc qdisc del dev eth0 root 2>/dev/null || true", check=False)

    def start_relay(
        self,
        role: str,
        sid: str,
        port: int,
        token: str,
        *,
        name: str = "r1",
        use_token_env: bool = False,
    ) -> dict[str, Any]:
        self.track_secret(token)
        log_out = f"/chaos/{sid}/{name}_out.log"
        log_err = f"/chaos/{sid}/{name}_err.log"
        pid_file = f"/chaos/{sid}/{name}.pid"
        if use_token_env:
            serve_cmd = (
                f"HERDR_RELAY_TOKEN={shlex.quote(token)} nohup herdr-relay serve --listen 0.0.0.0:{port}"
            )
        else:
            serve_cmd = (
                f"nohup herdr-relay serve --listen 0.0.0.0:{port} --token {shlex.quote(token)}"
            )
        dexec(
            role,
            f"rm -f {log_out} {log_err} {pid_file}; "
            f"{serve_cmd} >{log_out} 2>{log_err} </dev/null & echo $! > {pid_file}",
            sid=sid,
        )

        def read_banner() -> dict[str, Any] | None:
            _, out, _ = dexec_text(role, f"cat {log_out} 2>/dev/null || true", sid=sid, check=False)
            m_fp = re.search(r"TLS SPKI SHA-256:\s*([0-9a-f]{64})", out)
            m_listen = re.search(r"Listening on wss://", out)
            if m_fp and m_listen:
                ip = container_ip(role)
                return {
                    "role": role,
                    "name": name,
                    "port": port,
                    "token": token,
                    "fp": m_fp.group(1),
                    "url": f"wss://{ip}:{port}",
                    "ip": ip,
                    "pid_file": pid_file,
                    "sid": sid,
                }
            return None

        return wait_until(f"{role}/{name} banner", read_banner, timeout=10.0, interval=0.1)

    def stop_relay(self, relay: dict[str, Any], force: bool = False) -> None:
        sig = "-KILL" if force else "-TERM"
        pid_file = relay["pid_file"]
        dexec(
            relay["role"],
            f"if [ -f {pid_file} ]; then pid=$(cat {pid_file}); kill {sig} $pid 2>/dev/null || true; "
            f"for _ in $(seq 1 40); do kill -0 $pid 2>/dev/null || break; sleep 0.1; done; fi",
            sid=relay["sid"],
            check=False,
        )

    def host_login(
        self,
        host_role: str,
        sid: str,
        relay: dict[str, Any],
        *,
        name: str | None = None,
        token: str | None = None,
        trust_fp: str | None = None,
    ) -> dict[str, Any]:
        tok = token if token is not None else relay["token"]
        self.track_secret(tok)
        fp = trust_fp if trust_fp is not None else relay["fp"]
        cmd = ["herdr-relay", "host", "login", relay["url"], "--token", tok, "--trust-fp", fp, "--json"]
        if name is not None:
            cmd.extend(["--name", name])
        _, out, _ = dexec_text(host_role, cmd, sid=sid)
        data = json.loads(out)
        self.track_secret(data.get("pairing_string"))
        return data

    def host_status(self, host_role: str, sid: str) -> dict[str, Any]:
        _, out, _ = dexec_text(host_role, ["herdr-relay", "host", "status", "--json"], sid=sid)
        return json.loads(out)

    def connect_add(
        self,
        ctrl_role: str,
        sid: str,
        pairing_string: str,
        *,
        name: str | None = None,
        replace: bool = False,
        env: dict[str, str] | None = None,
        check: bool = True,
    ) -> tuple[int, str, str]:
        self.track_secret(pairing_string)
        cmd = ["herdr-relay", "connect", "add", pairing_string, "--json"]
        if name is not None:
            cmd.extend(["--name", name])
        if replace:
            cmd.append("--replace")
        return dexec_text(ctrl_role, cmd, sid=sid, env=env, check=check)

    def connect_status(
        self, ctrl_role: str, sid: str, env: dict[str, str] | None = None
    ) -> dict[str, Any]:
        _, out, _ = dexec_text(
            ctrl_role, ["herdr-relay", "connect", "status", "--json"], sid=sid, env=env
        )
        return json.loads(out)

    def hc_machine_ls(self, ctrl_role: str, sid: str) -> list[dict[str, Any]]:
        _, out, _ = dexec_text(ctrl_role, ["hc", "machine", "ls", "--json"], sid=sid)
        return json.loads(out)["machines"]

    def hc_exec(
        self,
        ctrl_role: str,
        sid: str,
        machine: str,
        command: str,
        *,
        check: bool = True,
        timeout: float = 20.0,
    ) -> tuple[int, str, str]:
        return dexec_text(
            ctrl_role,
            ["hc", "exec", "--on", machine, "sh", "-c", command],
            sid=sid,
            check=check,
            timeout=timeout,
        )

    def cleanup_scenario(self, sid: str, relays: list[dict[str, Any]] | None = None) -> None:
        for role in CONTAINERS:
            self.unpause(role)
            self.unblock_all(role)
            self.clear_tc(role)
        for role in HOSTS:
            dexec(role, ["herdr-relay", "host", "stop"], sid=sid, check=False)
        for role in HOSTS + CTRLS:
            dexec(role, ["hc", "server", "stop"], sid=sid, check=False)
        for r in relays or []:
            self.stop_relay(r, force=True)

    def scan_secrets_in_logs(self, sid: str) -> list[str]:
        leaks: list[str] = []
        for role in CONTAINERS:
            # Scan all log files under /chaos/{sid} AND load sensitive fields from JSON config/state.
            _, out, _ = dexec_text(
                role,
                f"cat /chaos/{sid}/state/herdr-relay/logs/*.log /chaos/{sid}/state/*.json "
                f"/chaos/{sid}/*_out.log /chaos/{sid}/*_err.log 2>/dev/null || true",
                sid=sid,
                check=False,
            )
            # Extract tokens from state/config JSON inside container to verify logs never contain them.
            _, logs_only, _ = dexec_text(
                role,
                f"cat /chaos/{sid}/state/herdr-relay/logs/*.log 2>/dev/null || true",
                sid=sid,
                check=False,
            )
            for s in self.secrets:
                if s in logs_only:
                    leaks.append(f"{role}: leaked tracked secret prefix {s[:6]}...")
            # Also extract any reconnect_token/csk/host_auth_sk/access_token from container config/state files.
            _, secret_json, _ = dexec_text(
                role,
                f"python3 -c 'import glob,json\n"
                f"for p in glob.glob(\"/chaos/{sid}/**/*.json\", recursive=True):\n"
                f"  try: d=json.load(open(p))\n"
                f"  except: continue\n"
                f"  def walk(x):\n"
                f"    if isinstance(x, dict):\n"
                f"      for k,v in x.items():\n"
                f"        if k in (\"reconnect_token\",\"access_token\",\"csk\",\"host_auth_sk\",\"host_noise_sk\",\"psk\") and isinstance(v,str) and len(v)>=8: print(v)\n"
                f"        walk(v)\n"
                f"    elif isinstance(x, list):\n"
                f"      for y in x: walk(y)\n"
                f"  walk(d)' 2>/dev/null || true",
                sid=sid,
                check=False,
            )
            for line in secret_json.splitlines():
                sec = line.strip()
                if sec and sec in logs_only:
                    leaks.append(f"{role}: leaked stored key/token {sec[:6]}...")
        return leaks


def rss_kb(role: str, pattern: str) -> int:
    _, out, _ = dexec_text(
        role,
        f"for p in $(pgrep -f {shlex.quote(pattern)}); do awk '/VmRSS:/ {{print $2}}' /proc/$p/status 2>/dev/null; done",
        check=False,
    )
    vals = [int(x) for x in out.split() if x.isdigit()]
    return max(vals) if vals else 0


def wait_relay_state(c: ClusterManager, host: str, sid: str, url: str, target_state: str, timeout: float = 15.0) -> dict[str, Any]:
    def check() -> dict[str, Any] | None:
        st = c.host_status(host, sid)
        for r in st["relays"]:
            if r["relay_url"] == url and r["state"] == target_state:
                return st
        return None

    return wait_until(f"{host} relay {url} -> {target_state}", check, timeout=timeout)


def wait_hc_connected(c: ClusterManager, ctrl: str, sid: str, machine: str, timeout: float = 15.0) -> None:
    observed_states: list[str] = []

    def check() -> bool:
        machines = c.hc_machine_ls(ctrl, sid)
        for m in machines:
            if m["name"] == machine:
                observed_states.append(m["state"])
                if m["state"] == "needs_login":
                    raise ChaosError(f"{ctrl}/{machine} falsely entered needs_login! states={observed_states}")
                return m["state"] == "connected"
        return False

    wait_until(f"{ctrl} hc {machine} -> connected", check, timeout=max(timeout, 25.0))
    _, out, _ = c.hc_exec(ctrl, sid, machine, "echo hc_alive", check=True, timeout=10.0)
    if "hc_alive" not in out:
        raise ChaosError(f"{ctrl} hc_exec failed on {machine}: {out}")


# ---------------------------------------------------------------------------
# Scenarios C01..C07
# ---------------------------------------------------------------------------

def run_c01(c: ClusterManager) -> dict[str, Any]:
    sid = "C01"
    init_scenario_dirs(sid, ["relay-1", "host-1", "host-2", "ctrl-1"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c01")
    try:
        login1 = c.host_login("host-1", sid, r1)
        default_name = login1["host_name"]
        assert default_name == "host_alpha.box-", f"unexpected normalized name: {default_name}"

        _, out_pair, _ = c.connect_add("ctrl-1", sid, login1["pairing_string"])
        paired1 = json.loads(out_pair)
        m1 = paired1["machine_name"]
        b1 = paired1["binding_id"]
        assert m1 == "host_alpha.box-"
        wait_hc_connected(c, "ctrl-1", sid, m1)

        # Online rename + HostMeta push
        _, ren_out, _ = dexec_text("host-1", ["herdr-relay", "host", "rename", "box-v2", "--json"], sid=sid)
        assert json.loads(ren_out)["synced_relays"] == 1
        rc, exec_out, exec_err = c.hc_exec("ctrl-1", sid, m1, "echo meta_check")
        assert rc == 0 and exec_out.strip() == "meta_check" and "Event" not in exec_err
        st1 = c.connect_status("ctrl-1", sid)
        assert any(e["binding_id"] == b1 and e["host_name"] == "box-v2" for e in st1["machines"])

        # Offline rename -> relay restart -> HostMeta sync
        c.stop_relay(r1)
        dexec("host-1", ["herdr-relay", "host", "rename", "box-v3", "--json"], sid=sid)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c01", name="r1b")
        wait_relay_state(c, "host-1", sid, r1["url"], "connected")
        wait_hc_connected(c, "ctrl-1", sid, m1)
        _, exec_out2, _ = c.hc_exec("ctrl-1", sid, m1, "echo offline_rename_ok")
        assert exec_out2.strip() == "offline_rename_ok"
        st2 = c.connect_status("ctrl-1", sid)
        assert any(e["binding_id"] == b1 and e["host_name"] == "box-v3" for e in st2["machines"])

        # Direct hc machine rename -> read-only connect status
        dexec("ctrl-1", ["hc", "machine", "rename", m1, "prod-a", "--json"], sid=sid)
        st3 = c.connect_status("ctrl-1", sid)
        assert any(e["binding_id"] == b1 and e["name"] == "prod-a" and e["state"] == "connected" for e in st3["machines"])
        _, disk_json, _ = dexec_text("ctrl-1", f"cat /chaos/{sid}/cfg/herdr-relay/bindings/{b1}.json", sid=sid)
        assert json.loads(disk_json)["machine_name"] == m1, "connect status must be read-only"

        # connect rm <old_name> must refuse & point to prod-a
        rc_stale, _, err_stale = dexec_text("ctrl-1", ["herdr-relay", "connect", "rm", m1], sid=sid, check=False)
        assert rc_stale != 0 and "prod-a" in err_stale, f"expected refusal pointing to prod-a, got rc={rc_stale} err={err_stale}"

        # Pair host-2 reusing old name <m1> -> must not clobber prod-a
        login2 = c.host_login("host-2", sid, r1, name="host-two")
        _, out_pair2, _ = c.connect_add("ctrl-1", sid, login2["pairing_string"], name=m1)
        paired2 = json.loads(out_pair2)
        assert paired2["binding_id"] != b1 and paired2["machine_name"] == m1
        wait_hc_connected(c, "ctrl-1", sid, m1)
        wait_hc_connected(c, "ctrl-1", sid, "prod-a")
        dexec("ctrl-1", ["herdr-relay", "connect", "rm", m1], sid=sid)
        wait_hc_connected(c, "ctrl-1", sid, "prod-a")

        # connect rename updates both hc and BindingFile
        _, cr_out, _ = dexec_text("ctrl-1", ["herdr-relay", "connect", "rename", "prod-a", "prod-b", "--json"], sid=sid)
        assert json.loads(cr_out)["new_name"] == "prod-b"
        wait_hc_connected(c, "ctrl-1", sid, "prod-b")
        _, disk_json2, _ = dexec_text("ctrl-1", f"cat /chaos/{sid}/cfg/herdr-relay/bindings/{b1}.json", sid=sid)
        assert json.loads(disk_json2)["machine_name"] == "prod-b"

        # Same-hpk duplicate guard (does NOT burn code) + --replace preserving alias vs --name --replace
        login1_again = c.host_login("host-1", sid, r1)
        rc_dup, _, err_dup = c.connect_add("ctrl-1", sid, login1_again["pairing_string"], check=False)
        assert rc_dup != 0 and "prod-b" in err_dup
        hst = c.host_status("host-1", sid)
        assert hst["relays"][0]["pending_codes"] >= 1, "duplicate guard must not consume pairing code"

        _, rep_out, _ = c.connect_add("ctrl-1", sid, login1_again["pairing_string"], replace=True)
        rep = json.loads(rep_out)
        assert rep["binding_id"] == b1 and rep["machine_name"] == "prod-b"
        wait_hc_connected(c, "ctrl-1", sid, "prod-b")

        login1_third = c.host_login("host-1", sid, r1)
        _, rep_name_out, _ = c.connect_add("ctrl-1", sid, login1_third["pairing_string"], name="prod-c", replace=True)
        rep_name = json.loads(rep_name_out)
        assert rep_name["binding_id"] == b1 and rep_name["machine_name"] == "prod-c"
        wait_hc_connected(c, "ctrl-1", sid, "prod-c")

        # Non-relay SSH collision guard (restart hc daemon with fake ssh in PATH and isolated XDG state)
        dexec("ctrl-1", ["hc", "server", "stop"], sid=sid, check=False)
        dexec(
            "ctrl-1",
            f"mkdir -p /chaos/{sid}/fake_ssh_state && "
            f"printf '#!/bin/sh\\nXDG_STATE_HOME=/chaos/{sid}/fake_ssh_state XDG_RUNTIME_DIR=/chaos/{sid}/fake_ssh_state exec /usr/local/bin/herdr-core connect\\n' > /chaos/{sid}/bin/ssh && chmod 755 /chaos/{sid}/bin/ssh",
            sid=sid,
        )
        dexec(
            "ctrl-1",
            ["hc", "machine", "add", "plain-ssh", "--json"],
            sid=sid,
            env={"PATH": f"/chaos/{sid}/bin:/usr/local/bin:/usr/bin:/bin"},
        )
        login_ssh = c.host_login("host-1", sid, r1)
        rc_ssh, _, err_ssh = c.connect_add("ctrl-1", sid, login_ssh["pairing_string"], name="plain-ssh", check=False)
        assert rc_ssh != 0 and "not managed by herdr-relay" in err_ssh

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {"normalized_host": default_name, "reused_binding_id": b1, "secret_leaks": 0}
    finally:
        dexec(
            "ctrl-1",
            ["hc", "server", "stop"],
            sid=sid,
            env={
                "XDG_STATE_HOME": f"/chaos/{sid}/fake_ssh_state",
                "XDG_RUNTIME_DIR": f"/chaos/{sid}/fake_ssh_state",
            },
            check=False,
        )
        c.cleanup_scenario(sid, [r1])


def run_c02(c: ClusterManager) -> dict[str, Any]:
    sid = "C02"
    init_scenario_dirs(sid, ["relay-1", "host-1", "ctrl-1"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c02")
    try:
        login = c.host_login("host-1", sid, r1, name="c02-host")
        _, pair_out, _ = c.connect_add("ctrl-1", sid, login["pairing_string"], name="c02-box")
        b_id = json.loads(pair_out)["binding_id"]
        wait_hc_connected(c, "ctrl-1", sid, "c02-box")

        # Launch persistent background terminal on host-1 via hc run --on --bg
        dexec(
            "ctrl-1",
            ["hc", "run", "--on", "c02-box", "--bg", "--name", "bg-surv", "--json", "--", "sh", "-c", "echo ALIVE_BG; sleep 60"],
            sid=sid,
        )
        def has_bg() -> bool:
            _, out, _ = dexec_text("host-1", ["hc", "ls", "--json"], sid=sid)
            return any(t.get("name") == "bg-surv" for t in json.loads(out)["terminals"])
        wait_until("bg-surv on host-1", has_bg, timeout=8.0)

        # Silent blackhole between host-1 and relay-1 (zero RST)
        t_drop = time.monotonic()
        c.block_peer("host-1", r1["ip"])

        # Trigger StreamTimeout + ProbeLiveness via connect dial
        rc_bh, _, err_bh = dexec_text(
            "ctrl-1", ["herdr-relay", "connect", "dial", b_id, "echo dropped"], sid=sid, check=False, timeout=10.0
        )
        assert rc_bh == 255 and "Permission denied" not in err_bh, f"unexpected dial err during blackhole: {err_bh}"

        # Wait until host-1 transitions to reconnecting cleanly
        wait_relay_state(c, "host-1", sid, r1["url"], "reconnecting", timeout=10.0)
        detect_s = time.monotonic() - t_drop

        # Verify hc on ctrl-1 NEVER falsely transitions to needs_login
        for m in c.hc_machine_ls("ctrl-1", sid):
            if m["name"] == "c02-box":
                assert m["state"] != "needs_login", f"false needs_login during blackhole: {m}"

        # Unblock traffic and verify recovery
        t_heal = time.monotonic()
        c.unblock_all("host-1")
        wait_relay_state(c, "host-1", sid, r1["url"], "connected", timeout=12.0)
        recover_s = time.monotonic() - t_heal
        wait_hc_connected(c, "ctrl-1", sid, "c02-box", timeout=12.0)

        # Assert bg terminal on host-1 survived blackhole & reconnect
        assert has_bg(), "bg-surv terminal on host-1 died during blackhole"
        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {"detect_s": round(detect_s, 2), "recover_s": round(recover_s, 2), "false_needs_login": 0}
    finally:
        c.cleanup_scenario(sid, [r1])


def run_c03(c: ClusterManager) -> dict[str, Any]:
    sid = "C03"
    init_scenario_dirs(sid, ["relay-1", "host-1", "ctrl-1"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c03")
    try:
        login = c.host_login("host-1", sid, r1, name="c03-host")
        c.connect_add("ctrl-1", sid, login["pairing_string"], name="c03-box")
        wait_hc_connected(c, "ctrl-1", sid, "c03-box")

        # 1. docker pause past heartbeat window (ping=1.5s + pong=1.5s => 4.2s)
        c.pause("host-1")
        time.sleep(4.2)
        c.unpause("host-1")
        t_unpause = time.monotonic()
        wait_relay_state(c, "host-1", sid, r1["url"], "connected", timeout=12.0)
        unpause_recover_s = time.monotonic() - t_unpause
        wait_hc_connected(c, "ctrl-1", sid, "c03-box", timeout=12.0)

        # 2. Network switch: disconnect/connect host-1
        old_ip = container_ip("host-1")
        run_host_cmd(["docker", "network", "disconnect", NETWORK, cname("host-1")])
        time.sleep(2.5)
        run_host_cmd(["docker", "network", "connect", NETWORK, cname("host-1")])
        new_ip = container_ip("host-1")
        t_net = time.monotonic()
        wait_relay_state(c, "host-1", sid, r1["url"], "connected", timeout=12.0)
        net_recover_s = time.monotonic() - t_net
        wait_hc_connected(c, "ctrl-1", sid, "c03-box", timeout=12.0)

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {
            "unpause_recover_s": round(unpause_recover_s, 2),
            "net_switch_recover_s": round(net_recover_s, 2),
            "ip_before": old_ip,
            "ip_after": new_ip,
        }
    finally:
        c.cleanup_scenario(sid, [r1])


def run_c04(c: ClusterManager) -> dict[str, Any]:
    sid = "C04"
    init_scenario_dirs(sid, ["relay-1", "host-1", "ctrl-1"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c04")
    try:
        login = c.host_login("host-1", sid, r1, name="c04-host")
        st0 = c.host_status("host-1", sid)
        assert st0.get("daemon_running") and st0.get("daemon_pid"), f"missing daemon pid: {st0}"
        old_pid = st0["daemon_pid"]

        # SIGKILL host daemon leaving stale daemon.sock
        dexec("host-1", ["kill", "-9", str(old_pid)], sid=sid)
        time.sleep(0.2)

        # 5-way concurrent host login race -> flock ensures single daemon
        def do_login(_: int) -> tuple[int, str, str]:
            cmd = ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", r1["fp"], "--json"]
            return dexec_text("host-1", cmd, sid=sid, check=False, timeout=20.0)

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(do_login, range(5)))
        ok_logins = [r for r in results if r[0] == 0]
        assert len(ok_logins) >= 1, f"all 5 concurrent logins failed: {results}"
        def single_daemon() -> list[str] | None:
            _, pgrep_out, _ = dexec_text("host-1", "pgrep -f '[h]erdr-relay host daemon'", sid=sid, check=False)
            pids = [p for p in pgrep_out.splitlines() if p.strip()]
            return pids if len(pids) == 1 else None
        daemon_pids = wait_until("single daemon holding flock", single_daemon, timeout=3.0, interval=0.1)

        # Pair controller & record herdr-core PID on host-1
        pair_data = json.loads(ok_logins[0][1])
        _, p_out, _ = c.connect_add("ctrl-1", sid, pair_data["pairing_string"], name="c04-box")
        b_id = json.loads(p_out)["binding_id"]
        c_id = json.loads(p_out)["client_id"]
        c.track_secret(pair_data["pairing_string"])
        wait_hc_connected(c, "ctrl-1", sid, "c04-box")

        _, hc_pid_out, _ = dexec_text("host-1", "pgrep -x herdr-core | head -n1", sid=sid)
        hc_core_pid = hc_pid_out.strip()
        assert hc_core_pid.isdigit(), f"herdr-core not running on host-1: {hc_pid_out}"

        # Launch remote pipeline with grandchild sleep 300 | cat
        env_ctrl = scenario_env(sid)
        dial_cmd = ["docker", "exec", "-i"]
        for k, v in env_ctrl.items():
            dial_cmd.extend(["-e", f"{k}={v}"])
        dial_cmd.extend([cname("ctrl-1"), "herdr-relay", "connect", "dial", b_id, "sh -c 'sleep 300 | cat'"])
        dial_proc = subprocess.Popen(dial_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_until(
                "grandchild sleep 300 on host-1",
                lambda: dexec_text("host-1", "pgrep -f '[s]leep 300'", sid=sid, check=False)[0] == 0,
                timeout=8.0,
            )
            t_rev = time.monotonic()
            dexec("host-1", ["herdr-relay", "host", "revoke", c_id], sid=sid)
            wait_until(
                "grandchild sleep 300 killed",
                lambda: dexec_text("host-1", "pgrep -f '[s]leep 300'", sid=sid, check=False)[0] != 0,
                timeout=3.0,
                interval=0.05,
            )
            kill_ms = (time.monotonic() - t_rev) * 1000.0
            assert kill_ms < 500.0, f"process-group kill took {kill_ms:.1f}ms (>= 500ms)"

            # Verify herdr-core on host-1 survived process-group kill
            rc_alive, _, _ = dexec_text("host-1", ["kill", "-0", hc_core_pid], sid=sid, check=False)
            assert rc_alive == 0, "herdr-core on host-1 was killed by process-group cleanup!"
        finally:
            dial_proc.kill()
            dial_proc.wait(timeout=5)

        # Clean host stop + idempotency
        _, stop1, _ = dexec_text("host-1", ["herdr-relay", "host", "stop"], sid=sid)
        assert "stopped" in stop1
        rc_pg, _, _ = dexec_text("host-1", "pgrep -f '[h]erdr-relay host daemon'", sid=sid, check=False)
        assert rc_pg != 0, "daemon still running after host stop"
        st_stopped = c.host_status("host-1", sid)
        assert st_stopped["daemon_running"] is False
        _, stop2, _ = dexec_text("host-1", ["herdr-relay", "host", "stop"], sid=sid)
        assert "not running" in stop2

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {
            "concurrent_logins_ok": len(ok_logins),
            "daemon_count": len(daemon_pids),
            "revoke_pg_kill_ms": round(kill_ms, 1),
            "herdr_core_survived": True,
        }
    finally:
        c.cleanup_scenario(sid, [r1])


def run_c05(c: ClusterManager) -> dict[str, Any]:
    sid = "C05"
    init_scenario_dirs(sid, ["relay-1", "host-1", "ctrl-1"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c05")
    try:
        login = c.host_login("host-1", sid, r1, name="c05-host")
        _, pair_out, _ = c.connect_add("ctrl-1", sid, login["pairing_string"], name="c05-box")
        b_id = json.loads(pair_out)["binding_id"]

        # Inject real netem + tbf shaping on ctrl-1 & host-1
        c.apply_tc("ctrl-1", "delay 35ms loss 1%", "rate 1mbit burst 32kbit latency 400ms")
        c.apply_tc("host-1", "delay 25ms")

        payload = os.urandom(1536 * 1024)  # 1.5 MiB
        want_sha = hashlib.sha256(payload).hexdigest()

        # Stream slowly over ~10-12s (> 3x ping_interval + pong_timeout) via Python script inside ctrl-1
        py_driver = (
            "import hashlib, subprocess, sys, time\n"
            f"p = subprocess.Popen(['herdr-relay', 'connect', 'dial', {b_id!r}, 'cat'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
            "data = sys.stdin.buffer.read()\n"
            "out = bytearray()\n"
            "import threading\n"
            "def feed():\n"
            "  off = 0\n"
            "  while off < len(data):\n"
            "    chunk = data[off:off+32768]\n"
            "    p.stdin.write(chunk); p.stdin.flush()\n"
            "    off += len(chunk)\n"
            "    time.sleep(0.08)\n"
            "  p.stdin.close()\n"
            "t = threading.Thread(target=feed); t.start()\n"
            "while True:\n"
            "  c = p.stdout.read(32768)\n"
            "  if not c: break\n"
            "  out.extend(c)\n"
            "  time.sleep(0.18)\n"
            "t.join(); err = p.stderr.read().decode(errors='replace'); rc = p.wait()\n"
            "assert rc == 0, f'dial rc={rc} err={err}'\n"
            "print(hashlib.sha256(out).hexdigest())\n"
        )
        t0 = time.monotonic()
        res = dexec("ctrl-1", ["python3", "-c", py_driver], sid=sid, input_bytes=payload, timeout=60.0)
        elapsed_s = time.monotonic() - t0
        got_sha = res.stdout.decode().strip()
        assert got_sha == want_sha, f"SHA-256 mismatch: got={got_sha} want={want_sha}"
        assert elapsed_s >= 7.5, f"transfer finished too fast ({elapsed_s:.2f}s) to exceed heartbeat window"

        relay_rss = rss_kb("relay-1", "herdr-relay serve")
        host_rss = rss_kb("host-1", "herdr-relay host daemon")
        assert relay_rss < 128 * 1024 and host_rss < 128 * 1024, f"RSS too high: relay={relay_rss}KB host={host_rss}KB"

        for role in ("relay-1", "host-1", "ctrl-1"):
            _, logs, _ = dexec_text(role, f"cat /chaos/{sid}/state/herdr-relay/logs/*.log 2>/dev/null || true", sid=sid)
            assert "heartbeat_timeout" not in logs, f"false heartbeat_timeout in {role} logs:\n{logs}"

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {
            "bytes": len(payload),
            "duration_s": round(elapsed_s, 2),
            "relay_rss_mb": round(relay_rss / 1024.0, 1),
            "host_rss_mb": round(host_rss / 1024.0, 1),
        }
    finally:
        c.cleanup_scenario(sid, [r1])


def run_c06(c: ClusterManager) -> dict[str, Any]:
    sid = "C06"
    init_scenario_dirs(sid, ["relay-1", "host-1", "ctrl-1", "ctrl-2"])
    r1 = c.start_relay("relay-1", sid, 8787, "tok-c06-v1")
    relays = [r1]
    try:
        # 1. Pair cut / blackhole -> no orphan binding
        l_cut = c.host_login("host-1", sid, r1, name="c06-host")
        c.block_peer("host-1", r1["ip"])
        rc_cut, _, _ = c.connect_add("ctrl-1", sid, l_cut["pairing_string"], name="c06-cut", check=False)
        assert rc_cut != 0
        _, files_after_cut, _ = dexec_text("ctrl-1", f"ls /chaos/{sid}/cfg/herdr-relay/bindings 2>/dev/null || true", sid=sid)
        assert not files_after_cut.strip(), f"orphan binding after failed pair: {files_after_cut}"
        c.unblock_all("host-1")
        wait_relay_state(c, "host-1", sid, r1["url"], "connected")

        # Pair two bindings a & b for offline rm & offline revoke tests
        l_a = c.host_login("host-1", sid, r1)
        _, pa_out, _ = c.connect_add("ctrl-1", sid, l_a["pairing_string"], name="c06-a")
        cid_a = json.loads(pa_out)["client_id"]

        l_b = c.host_login("host-1", sid, r1)
        _, pb_out, _ = c.connect_add("ctrl-2", sid, l_b["pairing_string"], name="c06-b")
        pb = json.loads(pb_out)
        bid_b = pb["binding_id"]
        cid_b = pb["client_id"]

        # 2. Offline connect rm (RevokeSelf) -> host reconnects -> Reconciled marks unregistered
        dexec("host-1", ["herdr-relay", "host", "stop"], sid=sid)
        dexec("ctrl-1", ["herdr-relay", "connect", "rm", "c06-a"], sid=sid)
        # Restart host daemon by invoking host login
        _ = c.host_login("host-1", sid, r1)
        def is_unregistered() -> bool:
            st = c.host_status("host-1", sid)
            return any(cl["client_id"] == cid_a and cl["state"] == "unregistered" for cl in st["clients"])
        wait_until("cid_a unregistered after Reconciled", is_unregistered, timeout=10.0)

        # 3. Offline host revoke -> Relay restart Reconcile prunes cid_b
        c.stop_relay(r1)
        dexec("host-1", ["herdr-relay", "host", "revoke", cid_b], sid=sid)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c06-v1", name="r1_step3")
        relays = [r1]
        wait_relay_state(c, "host-1", sid, r1["url"], "connected")
        # Wait briefly so Reconcile is processed on relay
        time.sleep(0.3)
        rc_rev, _, err_rev = dexec_text("ctrl-2", ["herdr-relay", "connect", "dial", bid_b, "echo no"], sid=sid, check=False)
        assert rc_rev == 255 and "Permission denied (publickey)" in err_rev, f"expected pruned Permission denied, got: {err_rev}"

        # 4. Relay state.json wipe + restart -> Reconcile marks active client unregistered; --replace recovers
        l_c = c.host_login("host-1", sid, r1)
        _, pc_out, _ = c.connect_add("ctrl-1", sid, l_c["pairing_string"], name="c06-c")
        cid_c = json.loads(pc_out)["client_id"]
        c.stop_relay(r1)
        dexec("relay-1", f"rm -f /chaos/{sid}/state/herdr-relay/state.json", sid=sid)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c06-v1", name="r1_step4")
        relays = [r1]
        wait_until(
            "cid_c unregistered after state wipe",
            lambda: any(cl["client_id"] == cid_c and cl["state"] == "unregistered" for cl in c.host_status("host-1", sid)["clients"]),
            timeout=10.0,
        )
        l_c2 = c.host_login("host-1", sid, r1)
        c.connect_add("ctrl-1", sid, l_c2["pairing_string"], replace=True)
        wait_hc_connected(c, "ctrl-1", sid, "c06-c")

        # 5. Token rotation + atomic failed login + cert rotation
        c.stop_relay(r1)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c06-v2", name="r1_step5")
        relays = [r1]
        # Failed login with wrong token & --name must be atomic (not change host_name)
        rc_bad, _, _ = dexec_text(
            "host-1",
            ["herdr-relay", "host", "login", r1["url"], "--token", "wrong-tok", "--name", "should-not-stick"],
            sid=sid,
            check=False,
        )
        assert rc_bad != 0
        assert c.host_status("host-1", sid)["host_name"] == "c06-host"
        # Valid token rotation succeeds
        _ = c.host_login("host-1", sid, r1, token="tok-c06-v2")
        wait_relay_state(c, "host-1", sid, r1["url"], "connected")

        # Cert rotation: wipe tls/cert.pem & tls/key.pem -> host refuses cert change until revoke --relay + --trust-fp
        c.stop_relay(r1)
        dexec("relay-1", f"rm -f /chaos/{sid}/state/herdr-relay/tls/cert.pem /chaos/{sid}/state/herdr-relay/tls/key.pem", sid=sid)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c06-v2", name="r1_step5_cert")
        relays = [r1]
        wait_until(
            "host records cert mismatch last_error",
            lambda: any(r["state"] == "reconnecting" and r.get("last_error") for r in c.host_status("host-1", sid)["relays"]),
            timeout=10.0,
        )
        dexec("host-1", ["herdr-relay", "host", "revoke", "--relay", r1["url"]], sid=sid)
        _ = c.host_login("host-1", sid, r1, token="tok-c06-v2", trust_fp=r1["fp"])
        wait_relay_state(c, "host-1", sid, r1["url"], "connected")

        # 6. Blackhole host revoke --relay completes < 2s
        c.block_peer("host-1", r1["ip"])
        t_rev = time.monotonic()
        dexec("host-1", ["herdr-relay", "host", "revoke", "--relay", r1["url"]], sid=sid, timeout=5.0)
        revoke_blackhole_ms = (time.monotonic() - t_rev) * 1000.0
        assert revoke_blackhole_ms < 2000.0, f"blackhole revoke took {revoke_blackhole_ms:.1f}ms"
        c.unblock_all("host-1")

        # 7. hc_unavailable & transactional rollback when hc add fails
        st_unavail = c.connect_status("ctrl-1", sid, env={"HERDR_RELAY_HC_BIN": "/nonexistent/hc"})
        assert st_unavail["hc_available"] is False
        assert any(m["state"] == "hc_unavailable" and m.get("detail") for m in st_unavail["machines"])

        dexec("ctrl-2", ["herdr-relay", "connect", "rm", "c06-b"], sid=sid)
        wrapper = f"/chaos/{sid}/bin/hc-fail-add"
        dexec(
            "ctrl-2",
            f"printf '#!/bin/sh\\nif [ \"$1\" = \"machine\" ] && [ \"$2\" = \"add\" ]; then echo injected_err >&2; exit 1; fi\\nexec /usr/local/bin/hc \"$@\"\\n' > {wrapper} && chmod 755 {wrapper}",
            sid=sid,
        )
        l_rb = c.host_login("host-1", sid, r1)
        _, before_ls, _ = dexec_text("ctrl-2", f"ls /chaos/{sid}/cfg/herdr-relay/bindings 2>/dev/null || true", sid=sid)
        rc_rb, _, err_rb = c.connect_add("ctrl-2", sid, l_rb["pairing_string"], name="rb-box", env={"HERDR_RELAY_HC_BIN": wrapper}, check=False)
        assert rc_rb != 0 and "injected_err" in err_rb, f"expected injected_err failure, got rc={rc_rb} err={err_rb}"
        _, after_ls, _ = dexec_text("ctrl-2", f"ls /chaos/{sid}/cfg/herdr-relay/bindings 2>/dev/null || true", sid=sid)
        assert before_ls == after_ls, "failed hc add left orphan binding file"

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {"blackhole_revoke_ms": round(revoke_blackhole_ms, 1), "secret_leaks": 0}
    finally:
        c.cleanup_scenario(sid, relays)


def run_c07(c: ClusterManager, seed: int = 42) -> dict[str, Any]:
    sid = "C07"
    rng = random.Random(seed)
    init_scenario_dirs(sid, CONTAINERS)
    r1 = c.start_relay("relay-1", sid, 8787, "tok-r1-c07", name="r1")
    r2 = c.start_relay("relay-2", sid, 8788, "tok-r2-c07", name="r2")
    relay_map = {"relay-1": r1, "relay-2": r2}
    try:
        # Setup 2x2x2 matrix: h1/h2 on r1/r2, ctrl-1/ctrl-2 paired
        p_c1_h1 = c.host_login("host-1", sid, r1, name="h1-init")
        p_c1_h2 = c.host_login("host-2", sid, r2, name="h2-init")
        p_c2_h1 = c.host_login("host-1", sid, r2)
        p_c2_h2 = c.host_login("host-2", sid, r1)

        bindings = [
            ("ctrl-1", "m-h1-r1", p_c1_h1["pairing_string"]),
            ("ctrl-1", "m-h2-r2", p_c1_h2["pairing_string"]),
            ("ctrl-2", "m-h1-r2", p_c2_h1["pairing_string"]),
            ("ctrl-2", "m-h2-r1", p_c2_h2["pairing_string"]),
        ]
        for ctrl, name, pstr in bindings:
            c.connect_add(ctrl, sid, pstr, name=name)
            wait_hc_connected(c, ctrl, sid, name)

        live_names = {"ctrl-1": ["m-h1-r1", "m-h2-r2"], "ctrl-2": ["m-h1-r2", "m-h2-r1"]}
        stop_flag = False
        stats = {"ops_ok": 0, "ops_err": 0, "faults": 0}

        def worker(ctrl: str, idx: int) -> None:
            while not stop_flag:
                mname = live_names[ctrl][idx]
                rc, out, err = c.hc_exec(ctrl, sid, mname, "echo storm_ok", check=False, timeout=8.0)
                if "Permission denied" in err:
                    raise ChaosError(f"false Permission denied during C07 on {ctrl}/{mname}: {err}")
                if rc == 0 and "storm_ok" in out:
                    stats["ops_ok"] += 1
                else:
                    stats["ops_err"] += 1
                time.sleep(0.3)

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [
                pool.submit(worker, "ctrl-1", 0),
                pool.submit(worker, "ctrl-1", 1),
                pool.submit(worker, "ctrl-2", 0),
                pool.submit(worker, "ctrl-2", 1),
            ]
            end_at = time.monotonic() + 22.0
            host_seq = 0
            while time.monotonic() < end_at:
                action = rng.choice(["drop", "pause", "relay_restart", "host_rename", "tc"])
                stats["faults"] += 1
                if action == "drop":
                    h = rng.choice(HOSTS)
                    r = rng.choice([relay_map["relay-1"], relay_map["relay-2"]])
                    c.block_peer(h, r["ip"])
                    time.sleep(2.0)
                    c.unblock_all(h)
                elif action == "pause":
                    h = rng.choice(HOSTS)
                    c.pause(h)
                    time.sleep(2.2)
                    c.unpause(h)
                elif action == "relay_restart":
                    rk = rng.choice(RELAYS)
                    old_r = relay_map[rk]
                    c.stop_relay(old_r, force=rng.choice([True, False]))
                    time.sleep(0.4)
                    relay_map[rk] = c.start_relay(rk, sid, old_r["port"], old_r["token"], name=f"{rk}_{stats['faults']}")
                elif action == "host_rename":
                    host_seq += 1
                    h = rng.choice(HOSTS)
                    dexec(h, ["herdr-relay", "host", "rename", f"{h}-v{host_seq}", "--json"], sid=sid, check=False)
                elif action == "tc":
                    ctrl = rng.choice(CTRLS)
                    c.apply_tc(ctrl, "delay 30ms 10ms loss 1%")
                    time.sleep(2.0)
                    c.clear_tc(ctrl)
                time.sleep(0.4)
            stop_flag = True
            for fut in futs:
                fut.result()

        # Heal all faults & assert full convergence
        for role in CONTAINERS:
            c.unpause(role)
            c.unblock_all(role)
            c.clear_tc(role)

        for h in HOSTS:
            for r in relay_map.values():
                wait_relay_state(c, h, sid, r["url"], "connected", timeout=15.0)
        for ctrl, names in live_names.items():
            for mname in names:
                wait_hc_connected(c, ctrl, sid, mname, timeout=15.0)

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {"seed": seed, "faults_injected": stats["faults"], "ops_ok": stats["ops_ok"], "ops_err": stats["ops_err"], "secret_leaks": 0}
    finally:
        c.cleanup_scenario(sid, list(relay_map.values()))


def run_c08(c: ClusterManager) -> dict[str, Any]:
    sid = "C08"
    init_scenario_dirs(sid, ["relay-1", "host-1", "host-2", "ctrl-1"])
    r1: dict[str, Any] | None = None
    cli_checks = 0
    try:
        # 1. serve CLI flags & error guards
        for bad_args in (
            ["herdr-relay", "serve", "--no-tls", "--listen", "0.0.0.0:8799"],
            ["herdr-relay", "serve", "--no-tls", "--tls-cert", "/tmp/a.pem", "--tls-key", "/tmp/b.pem"],
            ["herdr-relay", "serve", "--tls-cert", "/nonexistent/cert.pem", "--tls-key", "/nonexistent/key.pem"],
        ):
            rc, _, _ = dexec_text("relay-1", bad_args, sid=sid, check=False)
            assert rc != 0, f"expected serve CLI failure for {bad_args}"
            cli_checks += 1

        # Loopback --no-tls start & clean SIGTERM shutdown
        no_tls_out = f"/chaos/{sid}/notsl_out.log"
        no_tls_pid = f"/chaos/{sid}/notsl.pid"
        dexec(
            "relay-1",
            f"HERDR_RELAY_TOKEN=tok-notsl nohup herdr-relay serve --listen 127.0.0.1:18787 --no-tls "
            f">{no_tls_out} 2>/chaos/{sid}/notsl_err.log </dev/null & echo $! > {no_tls_pid}",
            sid=sid,
        )
        wait_until(
            "loopback --no-tls banner",
            lambda: "Listening on ws://127.0.0.1:18787"
            in dexec_text("relay-1", f"cat {no_tls_out} 2>/dev/null || true", sid=sid, check=False)[1],
            timeout=8.0,
            interval=0.1,
        )
        dexec(
            "relay-1",
            f"pid=$(cat {no_tls_pid}); kill -TERM $pid; for _ in $(seq 1 40); do kill -0 $pid 2>/dev/null || break; sleep 0.05; done",
            sid=sid,
        )
        cli_checks += 1

        # Start main TLS relay using HERDR_RELAY_TOKEN env var only (no --token flag)
        r1 = c.start_relay("relay-1", sid, 8787, "tok-c08-env", name="r1", use_token_env=True)
        cli_checks += 1

        # 2. host CLI flags, repeated logins, renames & revoke exceptions
        bad_fp = "00" * 32
        alt_fp = "ff" * 32
        host_bad_cases = [
            ["herdr-relay", "host", "login", "http://127.0.0.1:8787", "--token", r1["token"], "--trust-fp", r1["fp"]],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", r1["fp"], "--name", ""],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", r1["fp"], "--name", "bad name!"],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", r1["fp"], "--name", "a" * 65],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", "not-hex"],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"], "--trust-fp", bad_fp],
            ["herdr-relay", "host", "login", r1["url"], "--token", r1["token"]],
            ["herdr-relay", "host", "login", r1["url"], "--trust-fp", r1["fp"]],
        ]
        for bad_args in host_bad_cases:
            rc, _, _ = dexec_text("host-1", bad_args, sid=sid, check=False)
            assert rc != 0, f"expected host login failure for {bad_args}"
            cli_checks += 1

        # First valid host login using HERDR_RELAY_TOKEN + HERDR_RELAY_TRUST_FP env vars & text output
        _, login_txt, _ = dexec_text(
            "host-1",
            ["herdr-relay", "host", "login", r1["url"]],
            sid=sid,
            env={"HERDR_RELAY_TOKEN": r1["token"], "HERDR_RELAY_TRUST_FP": r1["fp"]},
        )
        m_pair = re.search(r"herdr-relay connect add (\S+)", login_txt)
        assert m_pair is not None, f"missing pairing string in human login output: {login_txt}"
        c.track_secret(m_pair.group(1))
        cli_checks += 1

        # Repeated host login without --token or --trust-fp reuses saved config
        _, login_rep_out, _ = dexec_text("host-1", ["herdr-relay", "host", "login", r1["url"], "--json"], sid=sid)
        p_repeat = json.loads(login_rep_out)["pairing_string"]
        c.track_secret(p_repeat)
        cli_checks += 1

        # Repeated host login with mismatched --trust-fp must fail
        rc_fp_mis, _, err_fp_mis = dexec_text(
            "host-1",
            ["herdr-relay", "host", "login", r1["url"], "--trust-fp", alt_fp],
            sid=sid,
            check=False,
        )
        assert rc_fp_mis != 0 and "different TLS fingerprint" in err_fp_mis, f"expected fp mismatch err, got: {err_fp_mis}"
        cli_checks += 1

        # Repeated host login with --name renames host on relay; verify host status text output
        _, login_name_out, _ = dexec_text(
            "host-1",
            ["herdr-relay", "host", "login", r1["url"], "--name", "h1-login-ren", "--json"],
            sid=sid,
        )
        p_unused_after_ren = json.loads(login_name_out)["pairing_string"]
        c.track_secret(p_unused_after_ren)
        _, hst_txt, _ = dexec_text("host-1", ["herdr-relay", "host", "status"], sid=sid)
        for token_col in ("DAEMON:", "RELAYS", "CLIENTS", "LAST ERROR", "h1-login-ren"):
            assert token_col in hst_txt, f"missing {token_col!r} in host status:\n{hst_txt}"
        cli_checks += 1

        # host rename edge cases (invalid, idempotent same-name, human text rename)
        for bad_name in ("", "bad name!", "-bad", "a" * 65):
            rc, _, _ = dexec_text("host-1", ["herdr-relay", "host", "rename", bad_name], sid=sid, check=False)
            assert rc != 0, f"expected host rename failure for {bad_name!r}"
            cli_checks += 1
        dexec("host-1", ["herdr-relay", "host", "rename", "h1-login-ren"], sid=sid)
        dexec("host-1", ["herdr-relay", "host", "rename", "h1-ready"], sid=sid)
        assert c.host_status("host-1", sid)["host_name"] == "h1-ready"
        cli_checks += 1

        # host revoke exceptions, idempotency & --codes / --relay --codes cancellation
        for bad_rev in (
            ["herdr-relay", "host", "revoke"],
            ["herdr-relay", "host", "revoke", "c_1234567890abcdef", "--all"],
            ["herdr-relay", "host", "revoke", "--codes", "--all"],
            ["herdr-relay", "host", "revoke", "c_1234567890abcdef", "--codes"],
            ["herdr-relay", "host", "revoke", "c_1234567890abcdef", "--relay", r1["url"]],
            ["herdr-relay", "host", "revoke", "not-a-client-id"],
            ["herdr-relay", "host", "revoke", "--relay", "http://127.0.0.1:1"],
            ["herdr-relay", "host", "revoke", "--relay", "wss://127.0.0.1:9", "--codes"],
        ):
            rc, _, _ = dexec_text("host-1", bad_rev, sid=sid, check=False)
            assert rc != 0, f"expected host revoke failure for {bad_rev}"
            cli_checks += 1

        # Unknown well-formed client/relay IDs revoke 0 items idempotently
        _, idem_c, _ = dexec_text("host-1", ["herdr-relay", "host", "revoke", "c_0000000000000000"], sid=sid)
        assert "0 client(s)" in idem_c
        _, idem_r, _ = dexec_text("host-1", ["herdr-relay", "host", "revoke", "--relay", "wss://127.0.0.1:9"], sid=sid)
        assert "0 relay(s)" in idem_r
        cli_checks += 1

        c_to_cancel_relay = c.host_login("host-1", sid, r1)["pairing_string"]
        dexec("host-1", ["herdr-relay", "host", "revoke", "--relay", r1["url"], "--codes"], sid=sid)
        assert c.host_status("host-1", sid)["relays"][0]["pending_codes"] == 0
        rc_cancelled_r1, _, _ = c.connect_add("ctrl-1", sid, c_to_cancel_relay, check=False)
        assert rc_cancelled_r1 != 0, "relay-scoped revoked pairing code must be rejected"

        c_to_cancel = c.host_login("host-1", sid, r1)["pairing_string"]
        dexec("host-1", ["herdr-relay", "host", "revoke", "--codes"], sid=sid)
        assert c.host_status("host-1", sid)["relays"][0]["pending_codes"] == 0
        rc_cancelled, _, _ = c.connect_add("ctrl-1", sid, c_to_cancel, check=False)
        assert rc_cancelled != 0, "revoked pairing code must be rejected"
        cli_checks += 1

        # 3. connect CLI flags, repeated pair, cross-host collision, manual hc rename/rm & dial exceptions
        p_live = c.host_login("host-1", sid, r1)["pairing_string"]
        rc_bad_ps, _, _ = dexec_text("ctrl-1", ["herdr-relay", "connect", "add", "not-valid-pairing"], sid=sid, check=False)
        assert rc_bad_ps != 0
        for bad_cname in ("bad name!", "a" * 65):
            rc_bn, _, _ = c.connect_add("ctrl-1", sid, p_live, name=bad_cname, check=False)
            assert rc_bn != 0, f"expected invalid connect --name rejection for {bad_cname!r}"
            cli_checks += 1

        # Valid pairing using p_live proves invalid --name precheck did not consume pairing string
        _, p1_out, _ = c.connect_add("ctrl-1", sid, p_live, name="m-one")
        p1 = json.loads(p1_out)
        bid_one = p1["binding_id"]
        wait_hc_connected(c, "ctrl-1", sid, "m-one")

        login2 = c.host_login("host-2", sid, r1, name="h2-ready")
        _, p2_out, _ = c.connect_add("ctrl-1", sid, login2["pairing_string"], name="m-two")
        bid_two = json.loads(p2_out)["binding_id"]
        wait_hc_connected(c, "ctrl-1", sid, "m-two")

        _, cst_txt, _ = dexec_text("ctrl-1", ["herdr-relay", "connect", "status"], sid=sid)
        for col in ("NAME", "HOST", "STATE", "RELAY", "TLS PIN", "CLIENT ID", "BINDING", "m-one", "m-two"):
            assert col in cst_txt, f"missing {col!r} in connect status:\n{cst_txt}"
        cli_checks += 1

        # Reusing consumed pairing string fails
        rc_reuse, _, _ = c.connect_add("ctrl-1", sid, p_live, name="m-reuse", check=False)
        assert rc_reuse != 0
        cli_checks += 1

        # Duplicate pair guard & cross-host --name --replace guard
        login1_fresh = c.host_login("host-1", sid, r1)
        rc_dup, _, err_dup = c.connect_add("ctrl-1", sid, login1_fresh["pairing_string"], check=False)
        assert rc_dup != 0 and "m-one" in err_dup
        rc_xh, _, err_xh = c.connect_add(
            "ctrl-1", sid, login1_fresh["pairing_string"], name="m-two", replace=True, check=False
        )
        assert rc_xh != 0 and "m-one" in err_xh, f"cross-host --name --replace must fail protecting m-two: {err_xh}"
        assert c.host_status("host-1", sid)["relays"][0]["pending_codes"] >= 1
        _, m2_host, _ = c.hc_exec("ctrl-1", sid, "m-two", "hostname")
        assert m2_host.strip() == HOSTNAMES["host-2"], f"m-two was clobbered: {m2_host}"
        cli_checks += 1

        # Manual hc machine rename judgment matrix
        dexec("ctrl-1", ["hc", "machine", "rename", "m-one", "hc-manual-1", "--json"], sid=sid)
        cst_ren = c.connect_status("ctrl-1", sid)
        assert any(m["binding_id"] == bid_one and m["name"] == "hc-manual-1" and m["state"] == "connected" for m in cst_ren["machines"])
        _, disk1, _ = dexec_text("ctrl-1", f"cat /chaos/{sid}/cfg/herdr-relay/bindings/{bid_one}.json", sid=sid)
        assert json.loads(disk1)["machine_name"] == "m-one"

        for old_cmd in (
            ["herdr-relay", "connect", "rm", "m-one"],
            ["herdr-relay", "connect", "rename", "m-one", "target-x"],
        ):
            rc_old, _, err_old = dexec_text("ctrl-1", old_cmd, sid=sid, check=False)
            assert rc_old != 0 and "hc-manual-1" in err_old, f"expected refusal pointing to hc-manual-1, got: {err_old}"
            cli_checks += 1

        rc_dup2, _, err_dup2 = c.connect_add("ctrl-1", sid, login1_fresh["pairing_string"], check=False)
        assert rc_dup2 != 0 and "hc-manual-1" in err_dup2
        _, rep_out, _ = c.connect_add("ctrl-1", sid, login1_fresh["pairing_string"], replace=True)
        assert json.loads(rep_out)["binding_id"] == bid_one and json.loads(rep_out)["machine_name"] == "hc-manual-1"
        wait_hc_connected(c, "ctrl-1", sid, "hc-manual-1")
        _, disk2, _ = dexec_text("ctrl-1", f"cat /chaos/{sid}/cfg/herdr-relay/bindings/{bid_one}.json", sid=sid)
        assert json.loads(disk2)["machine_name"] == "hc-manual-1"
        _, m1_host, _ = c.hc_exec("ctrl-1", sid, "hc-manual-1", "hostname")
        assert m1_host.strip() == HOSTNAMES["host-1"]
        cli_checks += 1

        # Manual rename -> same-name connect rename -> error cases -> final rename
        dexec("ctrl-1", ["hc", "machine", "rename", "hc-manual-1", "hc-manual-2", "--json"], sid=sid)
        _, sync_out, _ = dexec_text(
            "ctrl-1", ["herdr-relay", "connect", "rename", "hc-manual-2", "hc-manual-2", "--json"], sid=sid
        )
        assert json.loads(sync_out)["renamed_hc_machine"] is False
        _, disk3, _ = dexec_text("ctrl-1", f"cat /chaos/{sid}/cfg/herdr-relay/bindings/{bid_one}.json", sid=sid)
        assert json.loads(disk3)["machine_name"] == "hc-manual-2"

        for bad_ren in (
            ["herdr-relay", "connect", "rename", "hc-manual-2", "m-two"],
            ["herdr-relay", "connect", "rename", "hc-manual-2", "bad name!"],
            ["herdr-relay", "connect", "rename", "no-such-box", "other-box"],
        ):
            rc, _, _ = dexec_text("ctrl-1", bad_ren, sid=sid, check=False)
            assert rc != 0, f"expected connect rename failure for {bad_ren}"
            cli_checks += 1

        _, fin_out, _ = dexec_text(
            "ctrl-1", ["herdr-relay", "connect", "rename", "hc-manual-2", "final-one", "--json"], sid=sid
        )
        assert json.loads(fin_out)["renamed_hc_machine"] is True
        wait_hc_connected(c, "ctrl-1", sid, "final-one")
        cli_checks += 1

        # Manual hc machine rm -> detached state matrix
        dexec("ctrl-1", ["hc", "machine", "rm", "final-one", "--json"], sid=sid)
        cst_det = c.connect_status("ctrl-1", sid)
        assert any(m["binding_id"] == bid_one and m["name"] == "final-one" and m["state"] == "detached" for m in cst_det["machines"])
        _, det_ren_out, _ = dexec_text(
            "ctrl-1", ["herdr-relay", "connect", "rename", "final-one", "detached-v2", "--json"], sid=sid
        )
        assert json.loads(det_ren_out)["renamed_hc_machine"] is False

        login1_reatt = c.host_login("host-1", sid, r1)
        rc_det_dup, _, _ = c.connect_add("ctrl-1", sid, login1_reatt["pairing_string"], name="detached-v2", check=False)
        assert rc_det_dup != 0
        assert c.host_status("host-1", sid)["relays"][0]["pending_codes"] >= 1
        _, reatt_out, _ = c.connect_add("ctrl-1", sid, login1_reatt["pairing_string"], name="detached-v2", replace=True)
        assert json.loads(reatt_out)["binding_id"] == bid_one
        wait_hc_connected(c, "ctrl-1", sid, "detached-v2")
        _, reatt_exec, _ = c.hc_exec("ctrl-1", sid, "detached-v2", "echo reattached")
        assert reatt_exec.strip() == "reattached"

        dexec("ctrl-1", ["hc", "machine", "rm", "detached-v2", "--json"], sid=sid)
        dexec("ctrl-1", ["herdr-relay", "connect", "rm", "detached-v2"], sid=sid)
        cst_after_rm = c.connect_status("ctrl-1", sid)
        assert not any(m["binding_id"] == bid_one for m in cst_after_rm["machines"])
        cli_checks += 1

        # Non-relay SSH machine guards (restart hc daemon with fake ssh in PATH and isolated XDG state)
        dexec("ctrl-1", ["hc", "server", "stop"], sid=sid, check=False)
        dexec(
            "ctrl-1",
            f"mkdir -p /chaos/{sid}/fake_ssh_state && "
            f"printf '#!/bin/sh\\nXDG_STATE_HOME=/chaos/{sid}/fake_ssh_state XDG_RUNTIME_DIR=/chaos/{sid}/fake_ssh_state exec /usr/local/bin/herdr-core connect\\n' > /chaos/{sid}/bin/ssh && chmod 755 /chaos/{sid}/bin/ssh",
            sid=sid,
        )
        dexec(
            "ctrl-1",
            ["hc", "machine", "add", "plain-ssh", "--json"],
            sid=sid,
            env={"PATH": f"/chaos/{sid}/bin:/usr/local/bin:/usr/bin:/bin"},
        )
        for bad_plain in (
            ["herdr-relay", "connect", "rename", "plain-ssh", "other"],
            ["herdr-relay", "connect", "rm", "plain-ssh"],
            ["herdr-relay", "connect", "rename", "m-two", "plain-ssh"],
        ):
            rc_p, _, _ = dexec_text("ctrl-1", bad_plain, sid=sid, check=False)
            assert rc_p != 0, f"expected non-relay guard for {bad_plain}"
            cli_checks += 1

        # connect dial edge cases
        rc_unk, _, _ = dexec_text("ctrl-1", ["herdr-relay", "connect", "dial", "b_0000000000000000", "echo hi"], sid=sid, check=False)
        assert rc_unk == 255
        rc_42, _, _ = dexec_text("ctrl-1", ["herdr-relay", "connect", "dial", bid_two, "exit 42"], sid=sid, check=False)
        assert rc_42 == 42
        rc_7, out_7, err_7 = dexec_text("ctrl-1", ["herdr-relay", "connect", "dial", bid_two, "echo err_only >&2; exit 7"], sid=sid, check=False)
        assert rc_7 == 7 and out_7 == "" and "err_only" in err_7
        cli_checks += 1

        # host revoke --all
        dexec("host-1", ["herdr-relay", "host", "revoke", "--all"], sid=sid)
        hst_empty = c.host_status("host-1", sid)
        assert hst_empty["relays"] == [] and hst_empty["clients"] == []
        cli_checks += 1

        leaks = c.scan_secrets_in_logs(sid)
        assert not leaks, f"secret leaks: {leaks}"
        return {"cli_checks": cli_checks, "secret_leaks": 0}
    finally:
        dexec(
            "ctrl-1",
            ["hc", "server", "stop"],
            sid=sid,
            env={
                "XDG_STATE_HOME": f"/chaos/{sid}/fake_ssh_state",
                "XDG_RUNTIME_DIR": f"/chaos/{sid}/fake_ssh_state",
            },
            check=False,
        )
        c.cleanup_scenario(sid, [r1] if r1 else [])


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Docker chaos tests for herdr-relay")
    parser.add_argument("--scenarios", default="C01,C02,C03,C04,C05,C06,C07,C08")
    parser.add_argument("--keep-on-fail", action="store_true")
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    bin_path = repo_root / "target/aarch64-unknown-linux-musl/release/herdr-relay"
    if not bin_path.is_file():
        print(f"error: Linux ARM64 binary not found at {bin_path}; run `make build-linux-arm64` first", file=sys.stderr)
        return 2

    selected = [s.strip().upper() for s in args.scenarios.split(",") if s.strip()]
    runners = {
        "C01": run_c01,
        "C02": run_c02,
        "C03": run_c03,
        "C04": run_c04,
        "C05": run_c05,
        "C06": run_c06,
        "C07": run_c07,
        "C08": run_c08,
    }
    for s in selected:
        if s not in runners:
            print(f"error: unknown scenario {s!r}", file=sys.stderr)
            return 2

    cluster = ClusterManager(bin_path, keep_on_fail=args.keep_on_fail)
    results: list[ScenarioResult] = []
    any_failed = False

    try:
        print(f"[chaos] creating bridge network {NETWORK} and 6 containers...", flush=True)
        cluster.setup()
        for s in selected:
            print(f"[chaos] === running {s} ===", flush=True)
            t0 = time.monotonic()
            try:
                metrics = runners[s](cluster)
                dt = time.monotonic() - t0
                results.append(ScenarioResult(s, True, round(dt, 2), metrics))
                print(f"[chaos] PASS {s} ({dt:.2f}s) metrics={json.dumps(metrics)}", flush=True)
            except Exception as exc:  # noqa: BLE001
                dt = time.monotonic() - t0
                any_failed = True
                results.append(ScenarioResult(s, False, round(dt, 2), error=str(exc)))
                print(f"[chaos] FAIL {s} ({dt:.2f}s): {exc}", file=sys.stderr, flush=True)
                for dbg_role in ("relay-1", "host-1", "ctrl-1"):
                    _, dbg_out, _ = dexec_text(
                        dbg_role,
                        f"echo '--- {dbg_role}/{s} ps ---'; ps -eo pid,ppid,pgid,sid,stat,args; "
                        f"echo '--- {dbg_role}/{s} logs ---'; tail -n 60 /chaos/{s}/state/herdr-relay/logs/*.log /chaos/{s}/*_err.log 2>/dev/null || true",
                        sid=s,
                        check=False,
                    )
                    print(dbg_out, file=sys.stderr, flush=True)
                if args.keep_on_fail:
                    print(f"[chaos] --keep-on-fail set; leaving containers up for debugging", flush=True)
                    break
    finally:
        if not (any_failed and args.keep_on_fail):
            print("[chaos] tearing down containers and network...", flush=True)
            cluster.teardown()

    summary = [
        {
            "scenario": r.name,
            "passed": r.passed,
            "duration_s": r.duration_s,
            "metrics": r.metrics,
            "error": r.error,
        }
        for r in results
    ]
    print("\n=== CHAOS SUMMARY ===")
    print(json.dumps(summary, indent=2))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 1 if any_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
