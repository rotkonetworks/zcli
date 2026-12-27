#!/bin/sh
set -eu

REPO="rotkonetworks/zcli"
DEFAULT_BINS="zcli zclid"
VERSION="${ZCLI_VERSION:-}"
INSTALL_DIR="${ZCLI_INSTALL_DIR:-}"
BINS="${ZCLI_BINS:-$DEFAULT_BINS}"
VERIFY=1

usage() {
  cat <<'EOF'
Install zcli (and zclid) prebuilt binaries from GitHub Releases.

Usage:
  curl -fsSL https://raw.githubusercontent.com/rotkonetworks/zcli/master/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/rotkonetworks/zcli/master/install.sh | sh -s -- [options]

Options:
  --version <tag>   Release tag to install (e.g. v0.16.2). Defaults to latest.
  --dir <path>      Install directory (default: /usr/local/bin if root, else ~/.local/bin).
  --bin <list>      Space- or comma-separated binaries to install (default: "zcli zclid").
  --no-verify       Skip SHA-256 checksum verification.
  -h, --help        Show this help message.

Environment:
  ZCLI_VERSION, ZCLI_INSTALL_DIR, ZCLI_BINS
EOF
}

log() {
  printf '%s\n' "$*" >&2
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || err "--version requires a value"
      VERSION="$2"
      shift 2
      ;;
    --dir)
      [ $# -ge 2 ] || err "--dir requires a value"
      INSTALL_DIR="$2"
      shift 2
      ;;
    --bin)
      [ $# -ge 2 ] || err "--bin requires a value"
      BINS="$2"
      shift 2
      ;;
    --no-verify)
      VERIFY=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err "unknown option: $1 (try --help)"
      ;;
  esac
done

need_cmd curl
need_cmd mktemp

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64)
          TARGET="x86_64-unknown-linux-gnu"
          ARCHIVE_EXT="tar.gz"
          BIN_EXT=""
          ;;
        aarch64|arm64)
          TARGET="aarch64-unknown-linux-gnu"
          ARCHIVE_EXT="tar.gz"
          BIN_EXT=""
          ;;
        *)
          err "unsupported Linux architecture: $arch"
          ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64|amd64)
          TARGET="x86_64-apple-darwin"
          ARCHIVE_EXT="tar.gz"
          BIN_EXT=""
          ;;
        arm64|aarch64)
          TARGET="aarch64-apple-darwin"
          ARCHIVE_EXT="tar.gz"
          BIN_EXT=""
          ;;
        *)
          err "unsupported macOS architecture: $arch"
          ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      case "$arch" in
        x86_64|amd64)
          TARGET="x86_64-pc-windows-msvc"
          ARCHIVE_EXT="zip"
          BIN_EXT=".exe"
          ;;
        *)
          err "unsupported Windows architecture: $arch"
          ;;
      esac
      ;;
    *)
      err "unsupported operating system: $os"
      ;;
  esac
}

resolve_version() {
  if [ -n "$VERSION" ]; then
    case "$VERSION" in
      v*) ;;
      *) VERSION="v${VERSION}" ;;
    esac
    return
  fi

  # Primary: follow Location header from /releases/latest (no jq, avoids API rate limit)
  loc="$(curl -fsSI "https://github.com/${REPO}/releases/latest" 2>/dev/null \
    | tr -d '\r' \
    | awk 'tolower($1)=="location:" { print $2 }' \
    | tail -n 1 || true)"
  if [ -n "$loc" ]; then
    VERSION="${loc##*/}"
  fi

  # Fallback: GitHub REST API
  if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
      | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
      | head -n 1 || true)"
  fi

  [ -n "$VERSION" ] && [ "$VERSION" != "latest" ] || err "failed to resolve latest release tag for ${REPO}"
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{ print $NF }'
  else
    err "no SHA-256 tool found (install sha256sum, shasum, or openssl, or pass --no-verify)"
  fi
}

detect_target
if [ "$ARCHIVE_EXT" = "tar.gz" ]; then
  need_cmd tar
else
  need_cmd unzip
fi

resolve_version

if [ -z "$INSTALL_DIR" ]; then
  if [ "$(id -u)" -eq 0 ] && [ "$ARCHIVE_EXT" = "tar.gz" ]; then
    INSTALL_DIR="/usr/local/bin"
  else
    [ -n "${HOME:-}" ] || err "HOME is not set; pass --dir <path>"
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT INT TERM

if [ "$VERIFY" -eq 1 ]; then
  log "fetching checksums for ${VERSION}..."
  curl -fsSL "${BASE_URL}/sha256sums.txt" -o "${TMPDIR}/sha256sums.txt" \
    || err "failed to download ${BASE_URL}/sha256sums.txt"
fi

mkdir -p "$INSTALL_DIR"

# Normalize comma-separated lists to spaces
BINS_LIST="$(printf '%s' "$BINS" | tr ',' ' ')"

for bin in $BINS_LIST; do
  archive="${bin}-${VERSION}-${TARGET}.${ARCHIVE_EXT}"
  url="${BASE_URL}/${archive}"
  archive_path="${TMPDIR}/${archive}"

  log "downloading ${bin} ${VERSION} (${TARGET})..."
  curl -fsSL "$url" -o "$archive_path" || err "failed to download ${url}"

  if [ "$VERIFY" -eq 1 ]; then
    expected="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1; exit }' "${TMPDIR}/sha256sums.txt")"
    [ -n "$expected" ] || err "checksum not found for ${archive} in sha256sums.txt"
    actual="$(sha256_file "$archive_path")"
    [ "$expected" = "$actual" ] || err "SHA-256 mismatch for ${archive}: expected ${expected}, got ${actual}"
    log "verified sha256 for ${archive}"
  fi

  extract_dir="${TMPDIR}/extract-${bin}"
  mkdir -p "$extract_dir"
  if [ "$ARCHIVE_EXT" = "tar.gz" ]; then
    tar -xzf "$archive_path" -C "$extract_dir"
  else
    unzip -q "$archive_path" -d "$extract_dir"
  fi

  src="${extract_dir}/${bin}-${VERSION}-${TARGET}/${bin}${BIN_EXT}"
  [ -f "$src" ] || err "expected binary not found in archive: ${src}"

  dest="${INSTALL_DIR}/${bin}${BIN_EXT}"
  tmp_dest="${INSTALL_DIR}/.${bin}${BIN_EXT}.tmp.$$"
  cp "$src" "$tmp_dest"
  chmod 755 "$tmp_dest"
  mv -f "$tmp_dest" "$dest"
  log "installed ${dest}"
done

if [ -x "${INSTALL_DIR}/zcli${BIN_EXT}" ]; then
  if out="$("${INSTALL_DIR}/zcli${BIN_EXT}" --version 2>/dev/null || true)"; then
    [ -n "$out" ] && log "ready: ${out}"
  fi
fi

case ":${PATH:-}:" in
  *":${INSTALL_DIR}:"*)
    ;;
  *)
    log ""
    log "note: ${INSTALL_DIR} is not on your PATH. Add it to your shell profile:"
    shell_name="$(basename "${SHELL:-sh}")"
    case "$shell_name" in
      zsh)  log "  echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ~/.zshrc && . ~/.zshrc" ;;
      fish) log "  fish_add_path \"${INSTALL_DIR}\"" ;;
      *)    log "  echo 'export PATH=\"${INSTALL_DIR}:\$PATH\"' >> ~/.bashrc && . ~/.bashrc" ;;
    esac
    ;;
esac
