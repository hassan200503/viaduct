#!/bin/sh
# Install a released Viaduct binary and verify its SHA-256 checksum
# (and Sigstore Cosign bundle when cosign is installed).
#
# Usage:
#   VIADUCT_VERSION=v0.2.0 sh scripts/install.sh
#   sh scripts/install.sh            # installs latest GitHub release
set -eu

REPO="${VIADUCT_REPO:-hassan200503/viaduct}"
INSTALL_DIR="${VIADUCT_INSTALL_DIR:-/usr/local/bin}"
VERSION="${VIADUCT_VERSION:-}"

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "error: required command not found: $1" >&2
        exit 1
    }
}

need curl
need tar
need uname

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os" in
    linux|darwin) ;;
    *) echo "error: unsupported OS: $os" >&2; exit 1 ;;
esac
case "$arch" in
    x86_64|amd64) arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) echo "error: unsupported architecture: $arch" >&2; exit 1 ;;
esac

if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
fi
if [ -z "$VERSION" ]; then
    echo "error: could not determine release version; set VIADUCT_VERSION" >&2
    exit 1
fi

base="https://github.com/${REPO}/releases/download/${VERSION}"
archive="viaduct_${VERSION}_${os}_${arch}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading Viaduct ${VERSION} (${os}/${arch})..."
curl -fsSL -o "${tmp}/${archive}" "${base}/${archive}"
curl -fsSL -o "${tmp}/SHA256SUMS" "${base}/SHA256SUMS"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$tmp" && grep " ${archive}\$" SHA256SUMS | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
    (cd "$tmp" && grep " ${archive}\$" SHA256SUMS | shasum -a 256 -c -)
else
    echo "error: neither sha256sum nor shasum is installed" >&2
    exit 1
fi

if command -v cosign >/dev/null 2>&1; then
    curl -fsSL -o "${tmp}/SHA256SUMS.bundle" "${base}/SHA256SUMS.bundle"
    cosign verify-blob \
        --bundle "${tmp}/SHA256SUMS.bundle" \
        --certificate-identity-regexp "^https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/v" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com \
        "${tmp}/SHA256SUMS"
else
    echo "note: cosign not found; verified SHA-256 checksum only" >&2
fi

tar -C "$tmp" -xzf "${tmp}/${archive}"
bin_src="${tmp}/viaduct_${VERSION}_${os}_${arch}"
if [ ! -f "$bin_src" ]; then
    bin_src="${tmp}/viaduct"
fi
chmod +x "$bin_src"

if [ -w "$INSTALL_DIR" ]; then
    mv "$bin_src" "${INSTALL_DIR}/viaduct"
else
    echo "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mv "$bin_src" "${INSTALL_DIR}/viaduct"
fi

echo "Installed: $(${INSTALL_DIR}/viaduct version)"
