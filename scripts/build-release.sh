#!/usr/bin/env bash
set -euo pipefail

# Reproducible release build for Ledge (linux/amd64 only).
# Writes ledge-<version>-linux-amd64 and SHA256SUMS into a caller-specified
# directory OUTSIDE the git repository.
#
# Usage:
#   scripts/build-release.sh <version> <output-dir> [build-time-utc]
#
# Example:
#   scripts/build-release.sh v0.11.0 /tmp/ledge-release

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "Usage: $0 <version> <output-dir-outside-repo> [build-time-utc]" >&2
  exit 2
fi

VERSION="$1"
OUT_DIR="$2"
BUILD_TIME="${3:-}"

if ! printf '%s' "$VERSION" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$'; then
  echo "ERROR: invalid version string: $VERSION" >&2
  exit 2
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
mkdir -p "$OUT_DIR"
ABS_OUT="$(cd "$OUT_DIR" && pwd -P)"
ABS_REPO="$(cd "$REPO_ROOT" && pwd -P)"

case "$ABS_OUT" in
  "$ABS_REPO"|"$ABS_REPO"/*)
    echo "ERROR: output directory ($ABS_OUT) must be OUTSIDE the repository ($ABS_REPO)" >&2
    exit 2
    ;;
esac

COMMIT="$(git -C "$ABS_REPO" rev-parse --short=12 HEAD)"
if [ -z "$BUILD_TIME" ]; then
  BUILD_TIME="$(TZ=UTC git -C "$ABS_REPO" show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD)"
fi

TARGET_GOOS="linux"
TARGET_GOARCH="amd64"
BUILD_TAGS="fts5 sqlite_omit_load_extension"
LDFLAGS="-s -w -buildid= -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildTime=${BUILD_TIME}"

echo "==> Verifying Go module checksums"
(cd "$ABS_REPO" && GOTOOLCHAIN=local go mod verify)

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

build_clean() {
  local slot="$1"
  local out_path="$2"
  local cache_dir="$TMP_BASE/gocache-${slot}"
  mkdir -p "$cache_dir"
  (
    cd "$ABS_REPO"
    GOTOOLCHAIN=local \
    GOCACHE="$cache_dir" \
    CGO_ENABLED=1 \
    GOOS="$TARGET_GOOS" \
    GOARCH="$TARGET_GOARCH" \
    CGO_CFLAGS="-ffile-prefix-map=${ABS_REPO}=. -fdebug-prefix-map=${ABS_REPO}=." \
    go build -a -trimpath -tags "$BUILD_TAGS" -ldflags "$LDFLAGS" -o "$out_path" ./cmd/ledge
  )
}

BIN_A="$TMP_BASE/build-a/ledge"
BIN_B="$TMP_BASE/build-b/ledge"
mkdir -p "$TMP_BASE/build-a" "$TMP_BASE/build-b"

echo "==> Clean build 1/2 (${VERSION}, commit ${COMMIT}, build_time ${BUILD_TIME})"
build_clean a "$BIN_A"

echo "==> Clean build 2/2 (${VERSION}, commit ${COMMIT}, build_time ${BUILD_TIME})"
build_clean b "$BIN_B"

SHA_A="$(sha256sum "$BIN_A" | awk '{print $1}')"
SHA_B="$(sha256sum "$BIN_B" | awk '{print $1}')"

echo "Build 1 SHA-256: $SHA_A"
echo "Build 2 SHA-256: $SHA_B"

if [ "$SHA_A" != "$SHA_B" ]; then
  echo "ERROR: non-reproducible build detected!" >&2
  echo "  build 1: $SHA_A ($BIN_A)" >&2
  echo "  build 2: $SHA_B ($BIN_B)" >&2
  echo "  sizes:   $(stat -c %s "$BIN_A") vs $(stat -c %s "$BIN_B") bytes" >&2
  if command -v cmp >/dev/null 2>&1; then
    echo "  first byte difference: $(cmp "$BIN_A" "$BIN_B" 2>&1 || true)" >&2
  fi
  exit 1
fi
echo "==> Byte-for-byte reproducibility verified (SHA-256 identical)"

ARTIFACT_NAME="ledge-${VERSION}-${TARGET_GOOS}-${TARGET_GOARCH}"
ARTIFACT_PATH="${ABS_OUT}/${ARTIFACT_NAME}"
install -m 0755 "$BIN_A" "$ARTIFACT_PATH"

(
  cd "$ABS_OUT"
  sha256sum "$ARTIFACT_NAME" > SHA256SUMS
  sha256sum -c SHA256SUMS
)

echo "==> Verifying binary version and SQLite runtime features"
"$ARTIFACT_PATH" version

echo "==> Dynamic linker dependencies (ldd — dynamically linked to target glibc, not a universal static binary)"
ldd "$ARTIFACT_PATH"
