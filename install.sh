#!/bin/sh
set -eu

REPO="ninehills/herdr-relay"
BIN_NAME="herdr-relay"
TMP_DIR=""

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "${os}:${arch}" in
        Linux:x86_64 | Linux:amd64)
            printf '%s\n' "x86_64-unknown-linux-musl"
            ;;
        Linux:aarch64 | Linux:arm64)
            printf '%s\n' "aarch64-unknown-linux-musl"
            ;;
        Darwin:arm64 | Darwin:aarch64)
            printf '%s\n' "aarch64-apple-darwin"
            ;;
        Darwin:x86_64)
            printf '%s\n' "x86_64-apple-darwin"
            ;;
        *)
            err "unsupported platform: ${os} ${arch} (supported: Linux x86_64/aarch64, macOS arm64/x86_64)"
            ;;
    esac
}

resolve_version() {
    if [ -n "${HERDR_RELAY_VERSION:-}" ]; then
        v="${HERDR_RELAY_VERSION}"
        case "$v" in
            v*) ;;
            *) v="v${v}" ;;
        esac
        case "$v" in
            v | *[!0-9A-Za-z._+-]*)
                err "invalid HERDR_RELAY_VERSION: ${HERDR_RELAY_VERSION}"
                ;;
        esac
        printf '%s\n' "$v"
        return
    fi

    latest_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" \
        || err "failed to resolve latest release from GitHub"

    case "$latest_url" in
        */releases/tag/v*) ;;
        *)
            err "could not resolve latest release tag from ${latest_url}"
            ;;
    esac

    v="${latest_url##*/releases/tag/}"
    v="${v%%[?#]*}"
    v="${v%/}"

    case "$v" in
        v | *[!0-9A-Za-z._+-]*)
            err "unexpected release tag resolved: ${v}"
            ;;
    esac

    printf '%s\n' "$v"
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        err "required checksum tool not found: need sha256sum or shasum"
    fi
}

verify_checksum() {
    file_path="$1"
    archive_name="$2"
    checksums_path="$3"

    expected="$(awk -v file="$archive_name" '{
        sub(/\r$/, "")
        if (NF == 2 && ($2 == file || $2 == "*" file)) {
            print tolower($1)
            exit
        }
    }' "$checksums_path")"

    [ -n "$expected" ] || err "checksum entry for ${archive_name} not found in SHA256SUMS.txt"

    case "$expected" in
        *[!0-9a-f]*)
            err "invalid checksum format for ${archive_name}"
            ;;
    esac
    [ "${#expected}" -eq 64 ] || err "invalid checksum length for ${archive_name}"

    actual="$(sha256_file "$file_path" | tr 'A-Z' 'a-z')"
    [ "$actual" = "$expected" ] || err "SHA-256 mismatch for ${archive_name} (expected ${expected}, got ${actual})"
}

main() {
    need_cmd curl
    need_cmd tar
    need_cmd mktemp
    need_cmd awk
    need_cmd tr
    need_cmd uname

    if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
        err "required checksum tool not found: need sha256sum or shasum"
    fi

    target="$(detect_target)"
    version="$(resolve_version)"

    if [ -n "${HERDR_RELAY_INSTALL_DIR:-}" ]; then
        install_dir="${HERDR_RELAY_INSTALL_DIR}"
    else
        [ -n "${HOME:-}" ] || err "HOME is not set; set HERDR_RELAY_INSTALL_DIR explicitly"
        install_dir="${HOME}/.local/bin"
    fi

    if [ "$install_dir" != "/" ]; then
        install_dir="${install_dir%/}"
    fi

    stage="${BIN_NAME}-${version}-${target}"
    archive="${stage}.tar.gz"
    base_url="https://github.com/${REPO}/releases/download/${version}"

    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

    say "Installing ${BIN_NAME} ${version} (${target})..."

    curl -fsSL -o "${TMP_DIR}/${archive}" "${base_url}/${archive}" \
        || err "failed to download ${base_url}/${archive}"
    curl -fsSL -o "${TMP_DIR}/SHA256SUMS.txt" "${base_url}/SHA256SUMS.txt" \
        || err "failed to download ${base_url}/SHA256SUMS.txt"

    verify_checksum "${TMP_DIR}/${archive}" "${archive}" "${TMP_DIR}/SHA256SUMS.txt"

    mkdir -p "${TMP_DIR}/extract"
    tar -xzf "${TMP_DIR}/${archive}" -C "${TMP_DIR}/extract" "${stage}/${BIN_NAME}" \
        || err "failed to extract ${stage}/${BIN_NAME} from ${archive}"

    bin_src="${TMP_DIR}/extract/${stage}/${BIN_NAME}"
    [ -f "$bin_src" ] || err "expected binary ${stage}/${BIN_NAME} not found in archive"

    mkdir -p "$install_dir"
    tmp_bin="$(mktemp "${install_dir}/.${BIN_NAME}.XXXXXX")"
    if ! cp "$bin_src" "$tmp_bin" || ! chmod 755 "$tmp_bin" || ! mv -f "$tmp_bin" "${install_dir}/${BIN_NAME}"; then
        rm -f "$tmp_bin"
        err "failed to install ${BIN_NAME} to ${install_dir}"
    fi

    installed_path="${install_dir}/${BIN_NAME}"
    say "Installed ${BIN_NAME} to ${installed_path}"
    "$installed_path" --version

    case ":${PATH:-}:" in
        *":${install_dir}:"*) ;;
        *)
            say "Add ${install_dir} to your PATH: export PATH=\"${install_dir}:\$PATH\""
            ;;
    esac
}

main "$@"
