#!/usr/bin/env bash
set -euo pipefail

# Reproducible release build for the portable pure-Go Ledge CLI (./cmd/ledge-cli).
# Builds linux/amd64, linux/arm64, darwin/amd64, and darwin/arm64 with
# CGO_ENABLED=0 into a caller-specified directory OUTSIDE the git repository,
# verifies byte-for-byte reproducibility across two isolated clean builds per
# target, and writes/updates SHA256SUMS for all release binaries in <output-dir>.
#
# Usage:
#   scripts/build-cli-release.sh <version> <output-dir-outside-repo> [build-time-utc]
#
# Example:
#   scripts/build-cli-release.sh v0.11.0 /tmp/ledge-release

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

LDFLAGS="-s -w -buildid= -X main.Version=${VERSION} -X main.Commit=${COMMIT} -X main.BuildTime=${BUILD_TIME}"
TARGETS=(
  "linux/amd64"
  "linux/arm64"
  "darwin/amd64"
  "darwin/arm64"
)

echo "==> Verifying Go module checksums"
(cd "$ABS_REPO" && GOTOOLCHAIN=local go mod verify)

TMP_BASE="$(mktemp -d)"
trap 'rm -rf "$TMP_BASE"' EXIT

build_clean_cli() {
  local goos="$1"
  local goarch="$2"
  local slot="$3"
  local out_path="$4"
  local cache_dir="$TMP_BASE/gocache-${goos}-${goarch}-${slot}"
  mkdir -p "$cache_dir"
  (
    cd "$ABS_REPO"
    GOTOOLCHAIN=local \
    GOCACHE="$cache_dir" \
    CGO_ENABLED=0 \
    GOOS="$goos" \
    GOARCH="$goarch" \
    go build -a -trimpath -ldflags "$LDFLAGS" -o "$out_path" ./cmd/ledge-cli
  )
}

for target in "${TARGETS[@]}"; do
  goos="${target%/*}"
  goarch="${target#*/}"
  bin_a="$TMP_BASE/${goos}-${goarch}-a/ledge-cli"
  bin_b="$TMP_BASE/${goos}-${goarch}-b/ledge-cli"
  mkdir -p "$(dirname "$bin_a")" "$(dirname "$bin_b")"

  echo "==> Building portable CLI ${target} (${VERSION}, commit ${COMMIT}, build_time ${BUILD_TIME})"
  build_clean_cli "$goos" "$goarch" a "$bin_a"
  build_clean_cli "$goos" "$goarch" b "$bin_b"

  sha_a="$(sha256sum "$bin_a" | awk '{print $1}')"
  sha_b="$(sha256sum "$bin_b" | awk '{print $1}')"
  if [ "$sha_a" != "$sha_b" ]; then
    echo "ERROR: non-reproducible CLI build for ${target}!" >&2
    echo "  build 1: $sha_a" >&2
    echo "  build 2: $sha_b" >&2
    exit 1
  fi
  echo "    reproducible SHA-256: $sha_a"

  artifact_name="ledge-cli-${VERSION}-${goos}-${goarch}"
  install -m 0755 "$bin_a" "${ABS_OUT}/${artifact_name}"
done

echo "==> Writing unified SHA256SUMS"
(
  cd "$ABS_OUT"
  # Deterministic sorted list of all ledge release binaries in output directory
  mapfile -t artifacts < <(LC_ALL=C find . -maxdepth 1 -type f -name 'ledge-*' -printf '%f\n' | LC_ALL=C sort)
  if [ "${#artifacts[@]}" -eq 0 ]; then
    echo "ERROR: no release artifacts found in $ABS_OUT" >&2
    exit 1
  fi
  tmp_sums="SHA256SUMS.tmp.$$"
  sha256sum "${artifacts[@]}" > "$tmp_sums"
  mv -f "$tmp_sums" SHA256SUMS
  sha256sum -c SHA256SUMS
)

HOST_GOOS="$(go env GOOS)"
HOST_GOARCH="$(go env GOARCH)"
HOST_CLI="${ABS_OUT}/ledge-cli-${VERSION}-${HOST_GOOS}-${HOST_GOARCH}"
if [ -x "$HOST_CLI" ]; then
  echo "==> Verifying host portable CLI version (${HOST_GOOS}/${HOST_GOARCH})"
  "$HOST_CLI" version
fi
