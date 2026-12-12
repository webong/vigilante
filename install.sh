#!/usr/bin/env sh
# install.sh — install vigilante from a GitHub Release bundle (verified by SHA-256)
# or build from a local source checkout.
#
# Examples:
#   curl -fsSL https://raw.githubusercontent.com/webong/vigilante/main/install.sh | sh
#   VERSION=v0.1.0 PREFIX=~/.local ./install.sh
#   ./install.sh --from-source          # build from the current repo checkout
#   sudo ./install.sh systemd           # install + enable the systemd unit
set -eu

REPO="${VIGILANTE_REPO:-webong/vigilante}"
PREFIX="${PREFIX:-/usr/local}"
VERSION="${VERSION:-latest}"
BIN="$PREFIX/bin/vigilante"

SCRIPT_DIR=""
if [ -f "${0:-}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
fi

MODE="release"
INSTALL_SYSTEMD=0
for arg in "$@"; do
  case "$arg" in
    --from-source|build)
      MODE="source"
      ;;
    --from-release)
      MODE="release"
      ;;
    systemd)
      INSTALL_SYSTEMD=1
      ;;
    -h|--help)
      echo "Usage: $0 [--from-release|--from-source] [systemd]"
      echo "Env:   PREFIX=/usr/local  VERSION=latest  VIGILANTE_REPO=webong/vigilante"
      exit 0
      ;;
    *)
      echo "unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

detect_os() {
  case "$(uname -s)" in
    Linux)  echo "linux" ;;
    Darwin) echo "darwin" ;;
    *)      echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)              echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

install_from_source() {
  if [ -z "$SCRIPT_DIR" ] || [ ! -f "$SCRIPT_DIR/go.mod" ]; then
    echo "source build requires running install.sh from a vigilante checkout" >&2
    exit 1
  fi
  if ! command -v go >/dev/null 2>&1; then
    echo "go toolchain not found on PATH" >&2
    exit 1
  fi
  mkdir -p "$PREFIX/bin"
  echo "building vigilante from $SCRIPT_DIR..."
  commit="$(git -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null || echo none)"
  date_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  (cd "$SCRIPT_DIR" && go generate ./internal/extlib && go build -trimpath \
    -ldflags="-s -w -X main.buildVersion=source -X main.buildCommit=$commit -X main.buildDate=$date_utc" \
    -o "$BIN" ./cmd/vigilante)
  echo "installed $BIN"
}

install_from_release() {
  os="$(detect_os)"
  arch="$(detect_arch)"
  archive="vigilante_${os}_${arch}.tar.gz"
  binary="vigilante-${os}-${arch}"

  if [ "$VERSION" = "latest" ]; then
    base="https://github.com/${REPO}/releases/latest/download"
  else
    base="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT

  echo "downloading ${archive} from ${base}..."
  if ! curl -fsSL "${base}/${archive}" -o "${tmp}/${archive}" \
    || ! curl -fsSL "${base}/SHA256SUMS.txt" -o "${tmp}/SHA256SUMS.txt"; then
    if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/go.mod" ] && command -v go >/dev/null 2>&1; then
      echo "release bundle unavailable; falling back to local source build..."
      install_from_source
      return
    fi
    echo "failed to download release bundle from ${base} (set VERSION=<tag> or build with --from-source)" >&2
    exit 1
  fi

  expected="$(awk -v f="$archive" '$2 == f || $2 == ("*" f) {print $1; exit}' "${tmp}/SHA256SUMS.txt")"
  if [ -z "$expected" ]; then
    echo "checksum for ${archive} not found in SHA256SUMS.txt" >&2
    exit 1
  fi
  actual="$(sha256_file "${tmp}/${archive}")"
  if [ "$actual" != "$expected" ]; then
    echo "checksum mismatch for ${archive}: expected ${expected}, got ${actual}" >&2
    exit 1
  fi

  tar -xzf "${tmp}/${archive}" -C "$tmp"
  mkdir -p "$PREFIX/bin"
  install -m 755 "${tmp}/${binary}" "$BIN"
  echo "installed $BIN (sha256 verified)"
}

if [ "$MODE" = "source" ]; then
  install_from_source
else
  install_from_release
fi

if [ "$INSTALL_SYSTEMD" -eq 1 ]; then
  echo "installing systemd unit..."
  install -d /etc/vigilante /var/lib/vigilante /var/log/vigilante
  if [ ! -f /etc/vigilante/vigilante.yaml ]; then
    if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/deploy/vigilante.yaml.example" ]; then
      cp "$SCRIPT_DIR/deploy/vigilante.yaml.example" /etc/vigilante/vigilante.yaml
    else
      "$BIN" init reverse -out /etc/vigilante/vigilante.yaml
    fi
  fi
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/deploy/vigilante.service" ]; then
    install -m 644 "$SCRIPT_DIR/deploy/vigilante.service" /etc/systemd/system/vigilante.service
  else
    curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/deploy/vigilante.service" -o /etc/systemd/system/vigilante.service
    chmod 644 /etc/systemd/system/vigilante.service
  fi
  systemctl daemon-reload
  systemctl enable --now vigilante
  systemctl --no-pager status vigilante || true
else
  echo ""
  echo "Quick start:"
  echo "  $BIN version"
  echo "  $BIN demo"
  echo "  $BIN init reverse -out vigilante.yaml"
  echo "  $BIN doctor -config vigilante.yaml"
fi
