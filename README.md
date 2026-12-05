# herdr-relay

[![CI](https://github.com/ninehills/herdr-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/ninehills/herdr-relay/actions/workflows/ci.yml)
[![Release](https://github.com/ninehills/herdr-relay/actions/workflows/release.yml/badge.svg)](https://github.com/ninehills/herdr-relay/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

English | [简体中文](README.zh-CN.md)

`herdr-relay` is an external WebSocket (WSS) relay for [`herdr-core`](https://github.com/herdrdev/herdr-core) (`hc`). It establishes end-to-end encrypted (E2EE) connections between controllers and hosts behind NAT or firewalls without requiring a public IP on the host.

It integrates with unmodified `herdr-core` via `hc machine add --via` and supports concurrent remote control across **M Relays × N Controllers**:

- **Untrusted Relay Model (E2EE)**: Pairing uses `Noise_IKpsk1` (with a local-only one-time PSK that never traverses the relay), and data streams use `Noise_IK` (1-RTT mutual public-key authentication with 32 KiB chunks). The relay only forwards ciphertext frames and cannot decrypt payloads or forge peer identities.
- **Zero-Config TLS & 256-Bit SPKI Pinning**: By default, the relay generates an ECDSA P-256 self-signed certificate (supporting bare IP addresses). On first login, the host verifies and pins the full 64-hex SPKI SHA-256 fingerprint interactively; controllers strictly validate the fingerprint embedded in the pairing string.
- **Minimal-Scope AccessToken**: The static `access_token` is only used by the host to register its control channel (`/v1/host/control`). Controllers never need or store this token.
- **Single-String One-Time Pairing**: Produces a Base62-encoded one-time pairing string (default 10-minute TTL, single-use).

![herdr-relay architecture](docs/architecture.svg)

---

## Prerequisites

- **Host and Controller**: [`herdr-core`](https://github.com/herdrdev/herdr-core) installed (`hc` and `herdr-core` available in `PATH`; set `HERDR_RELAY_HC_BIN` to specify a custom `hc` binary path).
- **Build from Source Only**: Rust `1.88+` (Edition 2024).
- **Platform Support**: Linux (`x86_64`, `aarch64`) and macOS (`arm64`, `x86_64`) fully support the relay server (`serve`, `relay`), host (`host`), and controller (`connect`). Prebuilt releases target **Linux (`x86_64`, `aarch64`, static `musl`)** and **macOS (`arm64`, `x86_64`)**.

---

## 1. Installation

### One-Click Install Script (Recommended)

The install script downloads the prebuilt binary for **Linux (`x86_64`, `aarch64`, static `musl`)** or **macOS (`arm64`, `x86_64`)** from [GitHub Releases](https://github.com/ninehills/herdr-relay/releases) and verifies its SHA-256 checksum against `SHA256SUMS.txt`.

```sh
curl -fsSL https://raw.githubusercontent.com/ninehills/herdr-relay/main/install.sh | sh
```

Optional environment variables:

- `HERDR_RELAY_VERSION`: install a specific release tag (e.g., `HERDR_RELAY_VERSION=v0.1.0`; defaults to latest).
- `HERDR_RELAY_INSTALL_DIR`: installation directory (defaults to `~/.local/bin`).

### Build from Source

```bash
# From a local checkout
cargo install --path .

# Or directly from GitHub
cargo install --git https://github.com/ninehills/herdr-relay
```

### Local Cross-Compilation

Build the 4 release archives — Linux static `musl` (`x86_64` / `aarch64`) and macOS (`arm64` / `x86_64`) — into `dist/` (requires `rustup`, `zig`, and `cargo-zigbuild`):

```bash
make setup && make dist
```

---

## 2. Start the Relay Server (`serve` / `relay`)

Start the relay in the foreground on a publicly reachable server or shared network node:

```bash
herdr-relay serve
```

Default behavior:

- Listens on `0.0.0.0:8787`.
- On first startup, generates an ECDSA P-256 self-signed certificate (`tls/cert.pem`, `tls/key.pem`, valid for 10 years) and a random `access_token` under `${XDG_STATE_HOME:-~/.local/state}/herdr-relay/` (overrideable via `HERDR_RELAY_STATE_DIR`).
- Prints the full 64-character lowercase hex SPKI SHA-256 fingerprint, token file path (never the plaintext token), and rotating log file path:

```text
TLS SPKI SHA-256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Host AccessToken: <saved at ~/.local/state/herdr-relay/access_token>
Log file: ~/.local/state/herdr-relay/logs/relay.log
Listening on wss://0.0.0.0:8787
```

Read the auto-generated host registration token:

```bash
cat "${XDG_STATE_HOME:-$HOME/.local/state}/herdr-relay/access_token"
```

### Common Server Options

```bash
# Specify listen address and static AccessToken via env var (avoids exposing the token in argv)
HERDR_RELAY_TOKEN="<YOUR_TOKEN>" herdr-relay serve --listen 0.0.0.0:8787

# Or pass the token via CLI flag
herdr-relay serve --listen 0.0.0.0:8787 --token "<YOUR_TOKEN>"

# Use custom PEM certificate and private key (must be provided as a pair)
herdr-relay serve --listen 0.0.0.0:8787 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem

# Reverse-proxy mode (TLS terminated by Nginx / Caddy / Cloudflare; binding is restricted to 127.0.0.1 or ::1)
herdr-relay serve --no-tls --listen 127.0.0.1:8787
```

### Persistent Relay Service (`relay`)

Manage the relay server as a persistent OS service with automatic startup and restart:

```bash
# Install, enable, and start the relay service (accepts the same options as `serve` and `HERDR_RELAY_TOKEN`)
herdr-relay relay enable
herdr-relay relay enable --listen 0.0.0.0:8787 --token "<YOUR_TOKEN>"
herdr-relay relay enable --listen 0.0.0.0:8787 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
herdr-relay relay enable --no-tls --listen 127.0.0.1:8787

# Inspect service installation, running state, PID, SPKI fingerprint, and log path
herdr-relay relay status
herdr-relay relay status --json

# Stop, disable, and remove the service unit / plist
herdr-relay relay disable
```

Platform and security details:

- **Linux (`systemd`)**: manages `herdr-relay.service` as a system service (`/etc/systemd/system/`) when run as `root`, or as a user service (`~/.config/systemd/user/`) when non-root (prints a `loginctl enable-linger` hint if linger is not enabled).
- **macOS (`launchd`)**: manages `dev.herdr.relay` as a LaunchAgent (`~/Library/LaunchAgents/dev.herdr.relay.plist`), or as a LaunchDaemon (`/Library/LaunchDaemons/dev.herdr.relay.plist`) when run as `root`.
- **Unsupported OS**: exits with an explicit unsupported-platform error.
- **Credential & log isolation**: the `access_token` is stored only in a `0600` file (`<state_dir>/access_token`), never written into the systemd unit, launchd plist, or process arguments. Service units set `HERDR_RELAY_LOG_NO_STDERR=1` so runtime logs are written only to the rotating `relay.log` without duplicate output.

---

## 3. Connect and Pair a Host (`host`)

### First Login and One-Time Pairing String

Run `host login` on the host machine. Omit `--token` to enter the token interactively without echo, or pass it via `HERDR_RELAY_TOKEN`. Pass `--name <NAME>` to set and persist a custom host name in `host.json` (defaults to the OS hostname if unset):

```bash
herdr-relay host login wss://<RELAY_HOST>:8787

# Optional: set a custom host name (persisted in host.json, registered on the relay, and embedded in the pairing string)
herdr-relay host login wss://<RELAY_HOST>:8787 --name devbox
```

For scripts or automation, you may also pass the token via environment variable or `--token`:

```bash
HERDR_RELAY_TOKEN="<ACCESS_TOKEN>" HERDR_RELAY_TRUST_FP="<SHA256_HEX>" herdr-relay host login wss://<RELAY_HOST>:8787
# or
herdr-relay host login wss://<RELAY_HOST>:8787 --token "<ACCESS_TOKEN>" --trust-fp "<SHA256_HEX>"
```

When connecting to a relay with a self-signed certificate for the first time, `--trust-fp` (or `HERDR_RELAY_TRUST_FP`) pins the SPKI SHA-256 fingerprint non-interactively; otherwise an interactive terminal displays the full 64-hex SPKI SHA-256 fingerprint and prompts for confirmation (defaults to `N`; non-interactive terminals reject immediately). If the relay is already pinned, passing a different `--trust-fp` is rejected until you run `herdr-relay host revoke --relay <RELAY_URL>`:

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

Once confirmed, `host login`:

1. Pins the relay fingerprint in `relays.json` (any subsequent certificate mismatch immediately blocks the connection) and persists `--name` in `host.json` if provided.
2. Starts `herdr-relay host daemon` in the background to maintain the persistent control connection.
3. Issues a one-time Base62 pairing string containing the host name (10-minute TTL, single-use; pass `--json` for JSON output).

### Issue Additional Pairing Strings / Connect Multiple Relays

- **Issue another pairing string on an already-connected relay** (reuses the saved fingerprint and token without interrupting active controllers):

  ```bash
  herdr-relay host login wss://<RELAY_HOST>:8787
  ```

- **Connect to multiple relays concurrently**: run `herdr-relay host login wss://<RELAY_2>:8787` for each additional relay.

### Rename a Host (`host rename`)

Change the host's persisted name at any time (works both when `host daemon` is running and when offline):

```bash
herdr-relay host rename prodbox
herdr-relay host rename prodbox --json
```

- Updates `host.json` atomically and synchronizes the new name to all connected relays (when offline, syncs automatically on the next daemon start), so newly paired controllers automatically receive `prodbox` as the default machine name.
- Existing controllers keep their current local `hc` machine alias and can update it without re-pairing:

  ```bash
  hc machine rename devbox prodbox
  ```

  `herdr-relay connect status`, `herdr-relay connect rm`, and `herdr-relay connect add --replace` track machines via `binding_id`, so local `hc machine rename` updates are reflected automatically without causing `detached` entries or orphaned bindings.

### Inspect and Stop Host Daemon (`host status` / `host stop`)

```bash
herdr-relay host status
herdr-relay host status --json
herdr-relay host stop
```

Displays the current host name and ID, daemon state (`DAEMON: running (pid ...)` / `stopped`), connected relay pool (`LAST ERROR` column included), abbreviated TLS fingerprints, pending pairing code counts, all authorized controllers (`CLIENT ID`, `connected` / `offline` / `unregistered` state, active stream count), and the `host.log` path. `host stop` gracefully shuts down the running background daemon cleanly (idempotent if already stopped).

### Run as a Persistent Service (`host daemon`)

`herdr-relay host daemon` runs in the foreground and automatically restores all relay connections saved in `relays.json`. It can be supervised directly by `systemd --user` or `launchd`:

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

## 4. Bind and Use from a Controller (`connect`)

### Add a Host

Controllers do **not** require `access_token`. Pass the Base62 pairing string generated on the host:

```bash
herdr-relay connect add <PAIRING_STRING>

# Optional: set a local machine alias or output JSON
herdr-relay connect add <PAIRING_STRING> --name devbox
herdr-relay connect add <PAIRING_STRING> --name devbox --json
```

This performs the `Noise_IKpsk1` end-to-end handshake, writes credentials to `$XDG_CONFIG_HOME/herdr-relay/bindings/<binding_id>.json`, and registers the `--via` machine entry in `hc` (command-line arguments and `hc` config contain only `binding_id`, never private keys or tokens).

### Everyday Usage with `hc`

Once bound, use standard `hc` commands directly:

```bash
# List connected machines and sessions
hc ls

# Run a remote command
hc exec --on devbox -- uname -a

# Read, write, and edit remote files
hc file read --on devbox /etc/hostname
printf 'hello\n' | hc file write --on devbox /tmp/demo.txt
hc file edit --on devbox --old 'hello' --new 'world' /tmp/demo.txt

# Start a background terminal, upload a file, and attach interactively (Ctrl+\ to detach)
hc run --on devbox --bg -- bash
hc put devbox/<TERM_ID> ./local-file.tar.gz
hc attach devbox/<TERM_ID>
```

### Inspect and Rename on the Controller (`connect status` / `connect rename`)

```bash
herdr-relay connect status
herdr-relay connect status --json
herdr-relay connect rename <OLD_NAME> <NEW_NAME> [--json]
```

Combines local binding credentials with `hc machine ls` state strictly read-only (matched by `binding_id`, showing remote `HOST` and `DETAIL`, so machines renamed with `hc machine rename` retain their live name and state) and prints the `connect.log` path. Removed machines show `detached`, and missing/stopped `hc` shows `hc_unavailable`. `connect rename` updates both the `hc` machine alias and the local `BindingFile` together (and rejects operations targeting stale pre-rename names or non-relay machines).

---

## 5. Revocation, In-Place Re-Pairing, and Cleanup

### Revoke Access on the Host

Revocation is local-first: when online, active streams and local child processes for the target controller are terminated immediately and the relay is notified; when the daemon is offline, the revocation is persisted locally and synchronized via `reconcile` on the next reconnect.

```bash
# Revoke a single controller (find CLIENT_ID via `herdr-relay host status`)
herdr-relay host revoke <CLIENT_ID>

# Invalidate all unused pending pairing codes (optionally scoped to one relay with --relay)
herdr-relay host revoke --codes
herdr-relay host revoke --codes --relay wss://<RELAY_HOST>:8787

# Disconnect and remove a relay along with all controllers bound through it
herdr-relay host revoke --relay wss://<RELAY_HOST>:8787

# Revoke all relays and all authorized controllers
herdr-relay host revoke --all
```

Once revoked, active `hc attach` sessions disconnect immediately, `hc machine ls` and `herdr-relay connect status` transition to `needs_login`, and automatic reconnection is blocked.

### In-Place Re-Pairing on the Controller (`--replace`)

After revocation, run `herdr-relay host login <RELAY_URL>` on the host to obtain a new pairing string, then replace the credentials in place on the controller (preserving the existing `binding_id` and machine alias):

```bash
herdr-relay connect add --replace --name devbox <NEW_PAIRING_STRING>
```

### Remove a Binding on the Controller

```bash
herdr-relay connect rm devbox
```

Deletes the local binding file, runs `hc machine rm devbox`, and notifies the remote side to remove the corresponding `client_id` when reachable.

---

## 6. Logging, Security Boundaries, and Local File Permissions

### Logging and Rotation

All three roles write structured, size-rotated log files under `${XDG_STATE_HOME:-~/.local/state}/herdr-relay/logs/` (overrideable via `HERDR_RELAY_STATE_DIR`):

- `relay.log`: relay server lifecycle, TLS certificate events, control connections, pairing, stream bridge statistics (`bytes_c2h`, `bytes_h2c`, `duration_ms`), and revocations.
- `host.log`: host daemon lifecycle, relay control connections, pairing, and remote session lifecycle.
- `connect.log`: controller pairing, `connect dial` connection statistics, and binding removals.

Permissions, rotation, and stdio behavior:

- `logs/` is created with mode `0700` and all active and rotated log files use mode `0600`.
- Each log file rotates at `10 MiB` and retains up to `5` backups (`.1`–`.5`).
- Secrets (`access_token`, `code`, `psk`, `reconnect_token`, `csk`, and private keys) are never written to logs.
- Foreground `serve` and `host daemon` print log lines to `stderr` in addition to writing to disk; service mode (`relay enable`) sets `HERDR_RELAY_LOG_NO_STDERR=1` to avoid duplicate output.
- `connect` (`add`, `status`, `rm`, `dial`) writes only to `connect.log` and never pollutes `hc` `stdout`/`stderr`.
- Exact `Log file:` paths are shown in the `serve` startup banner, `relay status`, `host status`, and `connect status`.

### Local Credential and State Directories

All configuration, state, and log directories use mode `0700`, and keys, credentials, private keys, log files, and IPC sockets are written with mode `0600` (credentials use atomic rename):

- **Host & Controller config directory** (`${XDG_CONFIG_HOME:-~/.config}/herdr-relay/`):
  - `host.json`: static host Ed25519 and X25519 keypairs and optional persisted `host_name`
  - `relays.json`: pinned relay pool (SPKI fingerprints, `access_token`) and authorized controller public keys (`cpk`)
  - `daemon.sock`: local IPC socket for the host daemon (on Linux, prefers `$XDG_RUNTIME_DIR/herdr-relay/daemon.sock`)
  - `bindings/<binding_id>.json`: per-host controller credentials (`relay_fp`, `hpk`, `csk`, `reconnect_token`)
- **State and log directory** (`${XDG_STATE_HOME:-~/.local/state}/herdr-relay/`, or `HERDR_RELAY_STATE_DIR`):
  - `tls/cert.pem`, `tls/key.pem`: auto-generated self-signed certificate and private key
  - `access_token`: static host registration token (`0600`)
  - `state.json`: persistent relay binding table (`host_auth_pk`, `host_name`, and SHA-256 hashes of `reconnect_token`)
  - `logs/relay.log`, `logs/host.log`, `logs/connect.log`: rotating runtime logs (`0600`)

### Protocol, Security Specification, and Chaos Testing

- See [spec.md](spec.md) for the threat model, cryptographic primitives, Wire Protocol v1, E2EE subframe layout, `HERDR_RELAY_*_MS` heartbeat/reconnect env overrides, and acceptance criteria.
- Run the containerized Docker chaos suite (`make chaos` or `CHAOS_PYTHON="conda run -n dev python3" make chaos`) and see [chaos/REPORT.md](chaos/REPORT.md) for real `hc` / `herdr-core` fault-injection results.

---

## 7. License

This project is licensed under the [MIT License](LICENSE).
