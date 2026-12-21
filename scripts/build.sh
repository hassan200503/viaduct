#!/bin/sh
# Cross-compile Viaduct binaries for deployment targets.
# Usage: ./scripts/build.sh [version]
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/dist"
version="${1:-$(git -C "$root" describe --always --dirty 2>/dev/null || echo dev)}"
commit=$(git -C "$root" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
date=$(date -u +%Y-%m-%dT%H:%M:%SZ)

mkdir -p "$out"
cd "$root"

ldflags="-s -w -X github.com/hassan200503/viaduct/internal/version.Version=$version -X github.com/hassan200503/viaduct/internal/version.Commit=$commit -X github.com/hassan200503/viaduct/internal/version.BuildDate=$date"

for target in linux/amd64 linux/arm64 freebsd/amd64 windows/amd64; do
    os=${target%/*}
    arch=${target#*/}
    ext=""
    [ "$os" = windows ] && ext=".exe"
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "$ldflags" \
        -o "$out/viaduct-$os-$arch$ext" ./cmd/viaduct
    CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath \
        -o "$out/viaduct-origin-$os-$arch$ext" ./cmd/viaduct-origin
    echo "built viaduct-$os-$arch$ext"
done
