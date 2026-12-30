#!/bin/sh
# Terragrad standalone installer for macOS and Linux.
# CLI is open-source; Terragrad Hub control plane remains Private Preview.
set -eu
umask 077

REPO="EarthGraduates/terragrad-mcp"
VERSION="${TERRAGRAD_VERSION:-latest}"
INSTALL_DIR="${TERRAGRAD_INSTALL_DIR:-}"
GLOBAL=0

for arg in "$@"; do
  case "$arg" in
    --global) GLOBAL=1 ;;
    --help|-h)
      echo "Usage: install.sh [--global]"
      echo "Env: TERRAGRAD_VERSION=v0.5.0  TERRAGRAD_INSTALL_DIR=\$HOME/.local/bin"
      exit 0
      ;;
  esac
done

if [ "$GLOBAL" -eq 1 ]; then
  INSTALL_DIR="/usr/local/bin"
elif [ -z "$INSTALL_DIR" ]; then
  INSTALL_DIR="${HOME}/.local/bin"
fi

os=$(uname -s)
arch=$(uname -m)
ASSET=""
case "$os" in
  Darwin)
    case "$arch" in
      arm64) ASSET="terragrad-darwin-arm64" ;;
      x86_64) ASSET="terragrad-darwin-x64" ;;
    esac
    ;;
  Linux)
    case "$arch" in
      x86_64|amd64) ASSET="terragrad-linux-x64" ;;
      aarch64|arm64) ASSET="terragrad-linux-arm64" ;;
    esac
    ;;
esac

case "$ASSET" in
  terragrad-darwin-arm64|terragrad-darwin-x64|terragrad-linux-x64|terragrad-linux-arm64|terragrad-windows-x64.exe) ;;
  *)
    echo "unsupported platform: $os $arch" >&2
    exit 1
    ;;
esac

if [ "$ASSET" = "terragrad-windows-x64.exe" ]; then
  echo "use install.ps1 on Windows" >&2
  exit 1
fi

TMPDIR_TG=$(mktemp -d)
trap 'rm -rf "$TMPDIR_TG"' EXIT

download() {
  url=$1
  dest=$2
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "curl or wget is required" >&2
    exit 1
  fi
}

if [ "$VERSION" = "latest" ]; then
  latest_url="https://github.com/${REPO}/releases/latest"
  api_url="https://api.github.com/repos/${REPO}/releases/latest"
  resolved=""
  if command -v curl >/dev/null 2>&1; then
    resolved=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$latest_url")
    VERSION=$(basename "$resolved")
  elif command -v wget >/dev/null 2>&1; then
    api_json=$(wget -qO- --header="Accept: application/vnd.github+json" "$api_url" || true)
    VERSION=$(printf '%s' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
    if [ -z "$VERSION" ]; then
      resolved=$(wget -qS --max-redirect=0 -O /dev/null "$latest_url" 2>&1 | awk 'tolower($1)=="location:" { print $2 }' | tr -d '\r' | tail -n 1)
      VERSION=$(basename "$resolved")
    fi
  else
    echo "curl or wget is required" >&2
    exit 1
  fi
fi

case "$VERSION" in
  v[0-9]*) ;;
  *)
    echo "could not resolve a semantic release tag from '$VERSION'" >&2
    exit 1
    ;;
esac

BASE="https://github.com/${REPO}/releases/download/${VERSION}"
download "${BASE}/${ASSET}" "${TMPDIR_TG}/${ASSET}"
download "${BASE}/SHA256SUMS.txt" "${TMPDIR_TG}/SHA256SUMS.txt"

match_count=$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { c++ } END { print c+0 }' "${TMPDIR_TG}/SHA256SUMS.txt")
if [ "$match_count" -ne 1 ]; then
  echo "SHA256SUMS.txt must contain exactly one line for ${ASSET}" >&2
  exit 1
fi
expected=$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1 }' "${TMPDIR_TG}/SHA256SUMS.txt")

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "${TMPDIR_TG}/${ASSET}" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "${TMPDIR_TG}/${ASSET}" | awk '{ print $1 }')
else
  echo "sha256sum or shasum is required" >&2
  exit 1
fi

if [ "$actual" != "$expected" ]; then
  echo "SHA-256 mismatch for ${ASSET}" >&2
  exit 1
fi

if command -v gh >/dev/null 2>&1; then
  gh_out="${TMPDIR_TG}/gh-attest.log"
  if gh attestation verify "${TMPDIR_TG}/${ASSET}" --repo "$REPO" >"$gh_out" 2>&1; then
    :
  else
    if grep -Eiq 'not logged|not authenticated|gh auth login|authentication required|HTTP 401|unauthorized|offline|network|Could not resolve|No such host|Connection refused|timed out|timeout' "$gh_out"; then
      echo "warning: gh is installed but attestation verify could not complete (not logged in or offline); SHA-256 matched, continuing" >&2
    else
      echo "gh attestation verify failed" >&2
      cat "$gh_out" >&2
      exit 1
    fi
  fi
fi

mkdir -p "$INSTALL_DIR"
tmp_dest="${INSTALL_DIR}/.terragrad.install.$$"
cp "${TMPDIR_TG}/${ASSET}" "$tmp_dest"
chmod 0755 "$tmp_dest"
mv "$tmp_dest" "${INSTALL_DIR}/terragrad"

echo "Installed ${INSTALL_DIR}/terragrad (${VERSION})"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add terragrad to PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "CLI is open-source. Terragrad Hub control plane is in Private Preview."
echo "Next: terragrad setup"
