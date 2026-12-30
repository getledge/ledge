#!/usr/bin/env bash
# Ledge CLI Installer & Interactive Configurator (Linux & macOS)
#
# Installs the portable Ledge CLI binary (pure-Go cmd/ledge-cli by default,
# prebuilt binary via --binary, or downloaded binary via --download-url),
# writes a private 0600 non-secret config file (cli.json) and 0600 API read
# token file (read.token), optionally updates shell PATH, and verifies
# connectivity & authentication against the core Ledge service.
#
# Compatible with Bash 3.2+ (macOS default /bin/bash) and GNU/BSD coreutils.

set -euo pipefail

# ---------------------------------------------------------------------------
# Globals & defaults
# ---------------------------------------------------------------------------

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd -P)"

OS_NAME=""
OS_LABEL=""
ARCH_NAME=""

# Configuration values (flags > env > existing config > defaults)
CFG_URL=""
CFG_HOST=""
CFG_TOKEN_FILE=""
CFG_TOKEN_VALUE=""
CFG_TOKEN_FROM_STDIN="0"
CFG_TOKEN_SOURCE=""      # "file" | "value" | "existing"
CFG_CA_CERT=""
CFG_TIMEOUT=""
CFG_CONFIG_DIR=""
CFG_BIN_DIR=""
CFG_BIN_NAME=""
CFG_BINARY=""
CFG_DOWNLOAD_URL=""
CFG_CHECKSUM=""
CFG_CHECKSUM_FILE=""
CFG_SOURCE_DIR=""
CFG_FULL_BINARY="0"
CFG_CONFIGURE_ONLY="0"
CFG_UPDATE_SHELL_RC=""   # "" (auto/ask) | "1" | "0"
CFG_VERIFY=""            # "" (default yes) | "1" | "0"
CFG_MODE=""              # "" (auto) | "interactive" | "non-interactive"

# Track whether user explicitly provided URL or token via flags/env
PROVIDED_URL="0"
PROVIDED_TOKEN="0"

TMP_DIR=""
STAGED_BIN=""

# ANSI styles (populated in setup_colors)
C_RESET=""
C_BOLD=""
C_DIM=""
C_CYAN=""
C_GREEN=""
C_YELLOW=""
C_RED=""

# ---------------------------------------------------------------------------
# Cleanup & formatting helpers
# ---------------------------------------------------------------------------

cleanup() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

setup_colors() {
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_CYAN=$'\033[36m'
    C_GREEN=$'\033[32m'
    C_YELLOW=$'\033[33m'
    C_RED=$'\033[31m'
  fi
}

info()  { printf '%s•%s %s\n' "$C_CYAN" "$C_RESET" "$*"; }
ok()    { printf '%s✓%s %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn()  { printf '%s!%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
err()   { printf '%s✗%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()   { err "$*"; exit 1; }
usage_err() { err "$*"; exit 2; }

trim() {
  local s="$1"
  # Remove leading whitespace
  s="${s#"${s%%[![:space:]]*}"}"
  # Remove trailing whitespace
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

has_control_chars() {
  local s="$1"
  local cleaned
  cleaned="$(printf '%s' "$s" | LC_ALL=C tr -d '\000-\037\177')"
  [ "$s" != "$cleaned" ]
}

expand_tilde() {
  local p="$1"
  case "$p" in
    "~")   printf '%s' "$HOME" ;;
    "~"/*) printf '%s/%s' "${HOME%/}" "${p#\~/}" ;;
    *)     printf '%s' "$p" ;;
  esac
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s)"
  raw_arch="$(uname -m)"

  case "$raw_os" in
    Linux)
      OS_NAME="linux"
      OS_LABEL="Linux"
      ;;
    Darwin)
      OS_NAME="darwin"
      OS_LABEL="macOS"
      ;;
    *)
      die "Unsupported operating system: ${raw_os} (supported: Linux, macOS)"
      ;;
  esac

  case "$raw_arch" in
    x86_64|amd64)
      ARCH_NAME="amd64"
      ;;
    arm64|aarch64)
      ARCH_NAME="arm64"
      ;;
    *)
      die "Unsupported CPU architecture: ${raw_arch} (supported: amd64, arm64)"
      ;;
  esac
}

file_perm_octal() {
  local path="$1"
  if [ "$OS_NAME" = "darwin" ]; then
    if [ -x /usr/bin/stat ]; then
      /usr/bin/stat -f '%Lp' "$path"
    else
      stat -f '%Lp' "$path" 2>/dev/null || stat -c '%a' "$path"
    fi
  else
    stat -c '%a' "$path"
  fi
}

sha256_file() {
  local path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$path" | awk '{print $1}'
  else
    die "Neither sha256sum nor shasum is installed; cannot verify checksum"
  fi
}

# ---------------------------------------------------------------------------
# Usage / help
# ---------------------------------------------------------------------------

print_usage() {
  cat <<'EOF'
Ledge CLI Installer & Configurator (Linux & macOS)

Installs the Ledge headless CLI binary, stores non-secret defaults in a private
0600 config file (cli.json), stores your read-only API token in a private 0600
token file (read.token), optionally adds the install directory to PATH, and
verifies connectivity against your Ledge server.

USAGE
  scripts/install-cli.sh [OPTIONS]

INTERACTIVE VS NON-INTERACTIVE MODE
  - By default, the interactive TUI runs when required settings (URL/host or
    token) are missing and stdin is a TTY.
  - Providing both URL/host AND token (via flags or env vars) automatically
    skips the TUI.
  - Pass --non-interactive (-y/--yes) or LEDGE_NON_INTERACTIVE=1 to never prompt.
  - Pass --interactive to always open the TUI (with flags/env as defaults).

CONNECTION & AUTH OPTIONS
  --url <BASE_URL>           Ledge base URL (https://<host>[:port] or loopback
                             http://127.0.0.1:<port>) [env: LEDGE_URL]
  --host <HOST[:PORT]>       Host shorthand (adds https://, or http:// for
                             loopback IP literals) [env: LEDGE_HOST]
  --token-file <PATH>        Path to an existing 0600 read token file to use
                             directly [env: LEDGE_TOKEN_FILE]
  --token-stdin              Read the API read token from stdin (first line)
                             and write it to <config-dir>/read.token (0600)
  (env only) LEDGE_READ_TOKEN  Read token value for automation (written to
                             <config-dir>/read.token with mode 0600; plaintext
                             --token CLI flag is intentionally disabled)
  --ca-cert <PATH>           Optional PEM CA bundle for HTTPS [env: LEDGE_CA_CERT]
  --timeout <DURATION>       Request timeout, e.g. 15s [env: LEDGE_TIMEOUT]

INSTALL & PATH OPTIONS
  --bin-dir <DIR>            Binary install directory (default: ~/.local/bin)
                             [env: LEDGE_INSTALL_DIR]
  --bin-name <NAME>          Installed binary name (default: ledge)
                             [env: LEDGE_BIN_NAME]
  --config-dir <DIR>         Config directory (default: ${XDG_CONFIG_HOME:-~/.config}/ledge)
                             [env: LEDGE_CONFIG_DIR]
  --binary <PATH>            Install a prebuilt local binary instead of building
                             [env: LEDGE_BINARY]
  --download-url <URL>       Download a prebuilt binary over HTTPS
                             [env: LEDGE_DOWNLOAD_URL]
  --checksum <SHA256>        Expected 64-hex SHA-256 digest for --binary/--download-url
                             [env: LEDGE_CHECKSUM]
  --checksum-file <PATH>     SHA256SUMS file for --binary/--download-url
                             [env: LEDGE_CHECKSUM_FILE]
  --source-dir <DIR>         Ledge repo checkout path (auto-detected if run from repo)
                             [env: LEDGE_SOURCE_DIR]
  --full-binary              Linux amd64 only: build full ./cmd/ledge (server+ship+CLI,
                             CGO) instead of portable pure-Go ./cmd/ledge-cli
                             [env: LEDGE_FULL_BINARY=1]
  --configure-only           Skip binary installation; only configure & verify
                             [env: LEDGE_CONFIGURE_ONLY=1]

SHELL & VERIFICATION OPTIONS
  --update-shell-rc          Add install dir to PATH in shell rc if missing
                             [env: LEDGE_UPDATE_SHELL_RC=1]
  --no-shell-rc              Do not modify shell rc files
                             [env: LEDGE_UPDATE_SHELL_RC=0]
  --verify                   Verify auth/TLS with `<bin> sources` (default)
  --skip-verify              Skip live server verification [env: LEDGE_SKIP_VERIFY=1]
  -y, --yes, --non-interactive  Skip TUI and fail if required config is missing
                             [env: LEDGE_NON_INTERACTIVE=1]
  --interactive              Force the interactive TUI wizard
  -h, --help                 Show this help message

EXAMPLES
  # 1. Interactive TUI wizard (recommended for workstations):
  scripts/install-cli.sh

  # 2. Non-interactive using flags + stdin token (safe for automation / CI):
  printf '%s\n' '<API_READ_TOKEN>' | scripts/install-cli.sh \
    --host logs.example.com \
    --token-stdin \
    --bin-dir "$HOME/.local/bin"

  # 3. Non-interactive using environment variables:
  LEDGE_URL="https://logs.example.com" \
  LEDGE_READ_TOKEN='<API_READ_TOKEN>' \
  LEDGE_INSTALL_DIR="$HOME/.local/bin" \
    scripts/install-cli.sh --yes

  # 4. Install prebuilt binary with checksum & reuse existing 0600 token file:
  scripts/install-cli.sh \
    --binary /tmp/ledge-v0.11.0-linux-amd64 \
    --checksum-file /tmp/SHA256SUMS \
    --url https://logs.example.com \
    --token-file /etc/ledge/read.token \
    --bin-dir /usr/local/bin \
    --yes
EOF
}

# ---------------------------------------------------------------------------
# Validation helpers (mirror internal/cli/security.go rules)
# ---------------------------------------------------------------------------

normalize_url_or_host() {
  local raw
  raw="$(trim "$1")"
  if [ -z "$raw" ]; then
    printf ''
    return 0
  fi

  if printf '%s' "$raw" | grep -q '://'; then
    # Strip a single trailing slash (e.g. copied from browser address bar)
    if [ "${raw%/}" != "$raw" ]; then
      raw="${raw%/}"
    fi
    printf '%s' "$raw"
    return 0
  fi

  # Strip trailing slash on bare host too
  if [ "${raw%/}" != "$raw" ]; then
    raw="${raw%/}"
  fi

  # Loopback literal with explicit port defaults to http://; everything else https://
  case "$raw" in
    127.0.0.1:*|\[::1\]:*)
      printf 'http://%s' "$raw"
      ;;
    *)
      printf 'https://%s' "$raw"
      ;;
  esac
}

validate_base_url() {
  local raw="$1"
  if [ -z "$raw" ]; then
    printf 'URL cannot be empty'
    return 1
  fi
  if has_control_chars "$raw"; then
    printf 'URL contains invalid control characters'
    return 1
  fi
  case "$raw" in
    *"#"*) printf 'URL must not contain a fragment (#)'; return 1 ;;
    *"?"*) printf 'URL must not contain a query string (?)'; return 1 ;;
    *"@"*) printf 'URL must not contain userinfo (@)'; return 1 ;;
    *" "*|*"	"*) printf 'URL must not contain whitespace'; return 1 ;;
  esac

  local scheme rest
  case "$raw" in
    https://*)
      scheme="https"
      rest="${raw#https://}"
      ;;
    http://*)
      scheme="http"
      rest="${raw#http://}"
      ;;
    *)
      printf 'URL scheme must be https:// (or http:// for loopback 127.0.0.1:<port> / [::1]:<port>)'
      return 1
      ;;
  esac

  if [ -z "$rest" ]; then
    printf 'URL is missing host'
    return 1
  fi

  case "$rest" in
    */*)
      printf 'URL must be a bare origin (scheme://host[:port]) with no path'
      return 1
      ;;
  esac

  local host="" port=""
  case "$rest" in
    \[*\]*)
      host="${rest#\[}"
      host="${host%%\]*}"
      local after="${rest#*\]}"
      if [ -n "$after" ]; then
        case "$after" in
          :*) port="${after#:}" ;;
          *) printf 'invalid IPv6 host syntax'; return 1 ;;
        esac
      fi
      ;;
    *:*)
      host="${rest%%:*}"
      port="${rest#*:}"
      ;;
    *)
      host="$rest"
      ;;
  esac

  if [ -z "$host" ]; then
    printf 'URL is missing host'
    return 1
  fi

  if [ "$rest" != "${rest%:}" ]; then
    printf 'URL has an empty port'
    return 1
  fi

  if [ -n "$port" ]; then
    if ! printf '%s' "$port" | grep -Eq '^[1-9][0-9]{0,4}$'; then
      printf 'URL has invalid port: %s' "$port"
      return 1
    fi
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
      printf 'URL port out of range (1..65535): %s' "$port"
      return 1
    fi
  fi

  if [ "$scheme" = "http" ]; then
    if [ "$host" != "127.0.0.1" ] && [ "$host" != "::1" ]; then
      printf 'http:// is only allowed for loopback literals (127.0.0.1 or [::1]); use https:// for remote hosts'
      return 1
    fi
    if [ -z "$port" ]; then
      printf 'http:// loopback URL requires an explicit port (e.g. http://127.0.0.1:8787)'
      return 1
    fi
  fi

  return 0
}

validate_duration() {
  local d="$1"
  if [ -z "$d" ]; then
    printf 'timeout cannot be empty'
    return 1
  fi
  if ! printf '%s' "$d" | grep -Eq '^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$'; then
    printf 'invalid duration %q (examples: 5s, 15s, 1m30s)' "$d"
    return 1
  fi
  if printf '%s' "$d" | grep -Eq '^0+(\.0+)?(ns|us|ms|s|m|h)$'; then
    printf 'timeout must be positive'
    return 1
  fi
  return 0
}

validate_bin_name() {
  local name="$1"
  if [ -z "$name" ]; then
    printf 'binary name cannot be empty'
    return 1
  fi
  if ! printf '%s' "$name" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'; then
    printf 'invalid binary name %q (use letters, digits, ., _, -)' "$name"
    return 1
  fi
  return 0
}

validate_existing_token_file() {
  local path="$1"
  if [ -z "$path" ]; then
    printf 'token file path is empty'
    return 1
  fi
  if [ -L "$path" ]; then
    printf 'token file must not be a symlink: %s' "$path"
    return 1
  fi
  if [ ! -f "$path" ]; then
    printf 'token file not found or not a regular file: %s' "$path"
    return 1
  fi
  if [ ! -r "$path" ]; then
    printf 'token file is not readable: %s' "$path"
    return 1
  fi
  local perm
  perm="$(file_perm_octal "$path")"
  if (( (8#$perm & 8#177) != 0 )); then
    printf 'token file %s has insecure permissions (%s); run: chmod 0600 %s' "$path" "$perm" "$path"
    return 1
  fi
  local content
  content="$(tr -d '\r\n' < "$path" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  if [ -z "$content" ]; then
    printf 'token file is empty: %s' "$path"
    return 1
  fi
  return 0
}

validate_ca_cert_file() {
  local path="$1"
  if [ -z "$path" ]; then
    return 0
  fi
  if has_control_chars "$path"; then
    printf 'CA cert path contains invalid control characters'
    return 1
  fi
  if [ ! -f "$path" ] || [ ! -r "$path" ]; then
    printf 'CA cert file not found or not readable: %s' "$path"
    return 1
  fi
  if ! grep -q -- '-----BEGIN CERTIFICATE-----' "$path"; then
    printf 'CA cert file does not appear to contain a PEM certificate: %s' "$path"
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Existing config inspection (non-secret cli.json defaults)
# ---------------------------------------------------------------------------

extract_json_string() {
  local file="$1"
  local key="$2"
  # Matches `"key": "value"` in our formatted cli.json without requiring jq
  sed -n "s/^[[:space:]]*\"${key}\"[[:space:]]*:[[:space:]]*\"\(.*\)\"[[:space:]]*,*[[:space:]]*$/\1/p" "$file" \
    | head -n 1 \
    | sed 's/\\"/"/g; s/\\\\/\\/g'
}

EXISTING_URL=""
EXISTING_TOKEN_FILE=""
EXISTING_CA_CERT=""
EXISTING_TIMEOUT=""

load_existing_config_defaults() {
  local cfg_file="$1/cli.json"
  if [ -f "$cfg_file" ] && [ ! -L "$cfg_file" ] && [ -r "$cfg_file" ]; then
    EXISTING_URL="$(extract_json_string "$cfg_file" "url" || true)"
    EXISTING_TOKEN_FILE="$(extract_json_string "$cfg_file" "token_file" || true)"
    EXISTING_CA_CERT="$(extract_json_string "$cfg_file" "ca_cert" || true)"
    EXISTING_TIMEOUT="$(extract_json_string "$cfg_file" "timeout" || true)"
  fi
}

# ---------------------------------------------------------------------------
# Argument & environment parsing
# ---------------------------------------------------------------------------

apply_env_defaults() {
  if [ -n "${LEDGE_URL:-}" ]; then
    CFG_URL="$LEDGE_URL"
    PROVIDED_URL="1"
  elif [ -n "${LEDGE_HOST:-}" ]; then
    CFG_HOST="$LEDGE_HOST"
    PROVIDED_URL="1"
  fi

  if [ -n "${LEDGE_TOKEN_FILE:-}" ]; then
    CFG_TOKEN_FILE="$LEDGE_TOKEN_FILE"
    CFG_TOKEN_SOURCE="file"
    PROVIDED_TOKEN="1"
  elif [ -n "${LEDGE_READ_TOKEN:-}" ]; then
    CFG_TOKEN_VALUE="$LEDGE_READ_TOKEN"
    CFG_TOKEN_SOURCE="value"
    PROVIDED_TOKEN="1"
  fi

  if [ -n "${LEDGE_CA_CERT:-}" ]; then
    CFG_CA_CERT="$LEDGE_CA_CERT"
  fi
  if [ -n "${LEDGE_TIMEOUT:-}" ]; then
    CFG_TIMEOUT="$LEDGE_TIMEOUT"
  fi
  if [ -n "${LEDGE_CONFIG_DIR:-}" ]; then
    CFG_CONFIG_DIR="$LEDGE_CONFIG_DIR"
  fi
  if [ -n "${LEDGE_INSTALL_DIR:-}" ]; then
    CFG_BIN_DIR="$LEDGE_INSTALL_DIR"
  fi
  if [ -n "${LEDGE_BIN_NAME:-}" ]; then
    CFG_BIN_NAME="$LEDGE_BIN_NAME"
  fi
  if [ -n "${LEDGE_BINARY:-}" ]; then
    CFG_BINARY="$LEDGE_BINARY"
  fi
  if [ -n "${LEDGE_DOWNLOAD_URL:-}" ]; then
    CFG_DOWNLOAD_URL="$LEDGE_DOWNLOAD_URL"
  fi
  if [ -n "${LEDGE_CHECKSUM:-}" ]; then
    CFG_CHECKSUM="$LEDGE_CHECKSUM"
  fi
  if [ -n "${LEDGE_CHECKSUM_FILE:-}" ]; then
    CFG_CHECKSUM_FILE="$LEDGE_CHECKSUM_FILE"
  fi
  if [ -n "${LEDGE_SOURCE_DIR:-}" ]; then
    CFG_SOURCE_DIR="$LEDGE_SOURCE_DIR"
  fi
  if [ "${LEDGE_FULL_BINARY:-0}" = "1" ]; then
    CFG_FULL_BINARY="1"
  fi
  if [ "${LEDGE_CONFIGURE_ONLY:-0}" = "1" ]; then
    CFG_CONFIGURE_ONLY="1"
  fi
  if [ "${LEDGE_UPDATE_SHELL_RC:-}" = "1" ] || [ "${LEDGE_UPDATE_SHELL_RC:-}" = "0" ]; then
    CFG_UPDATE_SHELL_RC="$LEDGE_UPDATE_SHELL_RC"
  fi
  if [ "${LEDGE_SKIP_VERIFY:-0}" = "1" ]; then
    CFG_VERIFY="0"
  fi
  if [ "${LEDGE_NON_INTERACTIVE:-0}" = "1" ]; then
    CFG_MODE="non-interactive"
  fi
}

require_arg_value() {
  local flag="$1"
  local count="$2"
  if [ "$count" -lt 2 ]; then
    usage_err "Missing value for ${flag}"
  fi
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --url)
        require_arg_value "$1" "$#"
        CFG_URL="$2"
        CFG_HOST=""
        PROVIDED_URL="1"
        shift 2
        ;;
      --url=*)
        CFG_URL="${1#*=}"
        CFG_HOST=""
        PROVIDED_URL="1"
        shift
        ;;
      --host)
        require_arg_value "$1" "$#"
        CFG_HOST="$2"
        CFG_URL=""
        PROVIDED_URL="1"
        shift 2
        ;;
      --host=*)
        CFG_HOST="${1#*=}"
        CFG_URL=""
        PROVIDED_URL="1"
        shift
        ;;
      --token|--token=*)
        usage_err "Plaintext --token flag is disabled so secrets do not appear in process listings (ps); use --token-file <PATH>, --token-stdin, or LEDGE_READ_TOKEN"
        ;;
      --token-file)
        require_arg_value "$1" "$#"
        CFG_TOKEN_FILE="$2"
        CFG_TOKEN_VALUE=""
        CFG_TOKEN_FROM_STDIN="0"
        CFG_TOKEN_SOURCE="file"
        PROVIDED_TOKEN="1"
        shift 2
        ;;
      --token-file=*)
        CFG_TOKEN_FILE="${1#*=}"
        CFG_TOKEN_VALUE=""
        CFG_TOKEN_FROM_STDIN="0"
        CFG_TOKEN_SOURCE="file"
        PROVIDED_TOKEN="1"
        shift
        ;;
      --token-stdin)
        CFG_TOKEN_FROM_STDIN="1"
        CFG_TOKEN_FILE=""
        CFG_TOKEN_SOURCE="value"
        PROVIDED_TOKEN="1"
        shift
        ;;
      --ca-cert)
        require_arg_value "$1" "$#"
        CFG_CA_CERT="$2"
        shift 2
        ;;
      --ca-cert=*)
        CFG_CA_CERT="${1#*=}"
        shift
        ;;
      --timeout)
        require_arg_value "$1" "$#"
        CFG_TIMEOUT="$2"
        shift 2
        ;;
      --timeout=*)
        CFG_TIMEOUT="${1#*=}"
        shift
        ;;
      --config-dir)
        require_arg_value "$1" "$#"
        CFG_CONFIG_DIR="$2"
        shift 2
        ;;
      --config-dir=*)
        CFG_CONFIG_DIR="${1#*=}"
        shift
        ;;
      --bin-dir)
        require_arg_value "$1" "$#"
        CFG_BIN_DIR="$2"
        shift 2
        ;;
      --bin-dir=*)
        CFG_BIN_DIR="${1#*=}"
        shift
        ;;
      --bin-name)
        require_arg_value "$1" "$#"
        CFG_BIN_NAME="$2"
        shift 2
        ;;
      --bin-name=*)
        CFG_BIN_NAME="${1#*=}"
        shift
        ;;
      --binary)
        require_arg_value "$1" "$#"
        CFG_BINARY="$2"
        CFG_DOWNLOAD_URL=""
        shift 2
        ;;
      --binary=*)
        CFG_BINARY="${1#*=}"
        CFG_DOWNLOAD_URL=""
        shift
        ;;
      --download-url)
        require_arg_value "$1" "$#"
        CFG_DOWNLOAD_URL="$2"
        CFG_BINARY=""
        shift 2
        ;;
      --download-url=*)
        CFG_DOWNLOAD_URL="${1#*=}"
        CFG_BINARY=""
        shift
        ;;
      --checksum)
        require_arg_value "$1" "$#"
        CFG_CHECKSUM="$2"
        shift 2
        ;;
      --checksum=*)
        CFG_CHECKSUM="${1#*=}"
        shift
        ;;
      --checksum-file)
        require_arg_value "$1" "$#"
        CFG_CHECKSUM_FILE="$2"
        shift 2
        ;;
      --checksum-file=*)
        CFG_CHECKSUM_FILE="${1#*=}"
        shift
        ;;
      --source-dir)
        require_arg_value "$1" "$#"
        CFG_SOURCE_DIR="$2"
        shift 2
        ;;
      --source-dir=*)
        CFG_SOURCE_DIR="${1#*=}"
        shift
        ;;
      --full-binary)
        CFG_FULL_BINARY="1"
        shift
        ;;
      --configure-only)
        CFG_CONFIGURE_ONLY="1"
        shift
        ;;
      --update-shell-rc)
        CFG_UPDATE_SHELL_RC="1"
        shift
        ;;
      --no-shell-rc)
        CFG_UPDATE_SHELL_RC="0"
        shift
        ;;
      --verify)
        CFG_VERIFY="1"
        shift
        ;;
      --skip-verify)
        CFG_VERIFY="0"
        shift
        ;;
      -y|--yes|--non-interactive)
        CFG_MODE="non-interactive"
        shift
        ;;
      --interactive)
        CFG_MODE="interactive"
        shift
        ;;
      -h|--help)
        print_usage
        exit 0
        ;;
      *)
        usage_err "Unknown option: $1 (run ${SCRIPT_NAME} --help for usage)"
        ;;
    esac
  done
}

detect_source_dir() {
  if [ -n "$CFG_SOURCE_DIR" ]; then
    return 0
  fi
  local candidate=""
  if candidate="$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd -P)"; then
    if [ -n "$candidate" ] && [ -f "$candidate/go.mod" ] && [ -d "$candidate/cmd/ledge-cli" ]; then
      CFG_SOURCE_DIR="$candidate"
    fi
  fi
}

default_config_dir() {
  if [ -n "${XDG_CONFIG_HOME:-}" ]; then
    printf '%s/ledge' "${XDG_CONFIG_HOME%/}"
  else
    printf '%s/.config/ledge' "${HOME%/}"
  fi
}

detect_shell_rc() {
  local sh_name
  sh_name="$(basename "${SHELL:-sh}")"
  case "$sh_name" in
    zsh)
      printf '%s/.zshrc' "$HOME"
      ;;
    bash)
      if [ "$OS_NAME" = "darwin" ] && [ -f "$HOME/.bash_profile" ] && [ ! -f "$HOME/.bashrc" ]; then
        printf '%s/.bash_profile' "$HOME"
      else
        printf '%s/.bashrc' "$HOME"
      fi
      ;;
    *)
      printf '%s/.profile' "$HOME"
      ;;
  esac
}

dir_in_path() {
  local target="$1"
  case ":$PATH:" in
    *":${target}:"*) return 0 ;;
    *) return 1 ;;
  esac
}

# ---------------------------------------------------------------------------
# Interactive TUI helpers (Bash 3.2 compatible)
# ---------------------------------------------------------------------------

tui_banner() {
  local mode_desc="Portable CLI (pure Go)"
  if [ "$CFG_CONFIGURE_ONLY" = "1" ]; then
    mode_desc="Configure only"
  elif [ -n "$CFG_BINARY" ]; then
    mode_desc="Prebuilt local binary"
  elif [ -n "$CFG_DOWNLOAD_URL" ]; then
    mode_desc="HTTPS binary download"
  elif [ "$CFG_FULL_BINARY" = "1" ]; then
    mode_desc="Full Ledge binary (CGO)"
  fi

  printf '\n'
  printf '%s╭──────────────────────────────────────────────────────────────╮%s\n' "$C_CYAN" "$C_RESET"
  printf '%s│%s  %sLedge CLI Installer & Configuration%s                         %s│%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$C_RESET" "$C_CYAN" "$C_RESET"
  printf '%s│%s  %-58s  %s│%s\n' "$C_CYAN" "$C_RESET" "Platform: ${OS_LABEL} (${ARCH_NAME})  •  ${mode_desc}" "$C_CYAN" "$C_RESET"
  printf '%s╰──────────────────────────────────────────────────────────────╯%s\n' "$C_CYAN" "$C_RESET"
  printf '\n'
}

tui_step() {
  local num="$1"
  local total="$2"
  local title="$3"
  printf '\n%s[%s/%s] %s%s\n' "$C_BOLD$C_CYAN" "$num" "$total" "$title" "$C_RESET"
}

prompt_line() {
  local label="$1"
  local default_val="$2"
  local answer=""
  if [ -n "$default_val" ]; then
    printf '  %s %s[%s]%s: ' "$label" "$C_DIM" "$default_val" "$C_RESET" >&2
  else
    printf '  %s: ' "$label" >&2
  fi
  if ! IFS= read -r answer; then
    if [ -z "$answer" ]; then
      die "Input closed (EOF); cancelled."
    fi
  fi
  answer="$(trim "$answer")"
  if [ -z "$answer" ]; then
    printf '%s' "$default_val"
  else
    printf '%s' "$answer"
  fi
}

prompt_secret() {
  local label="$1"
  local answer=""
  printf '  %s: ' "$label" >&2
  if [ -t 0 ]; then
    if ! IFS= read -r -s answer; then
      printf '\n' >&2
      if [ -z "$answer" ]; then
        die "Input closed (EOF); cancelled."
      fi
    else
      printf '\n' >&2
    fi
  else
    if ! IFS= read -r answer; then
      if [ -z "$answer" ]; then
        die "Input closed (EOF); cancelled."
      fi
    fi
  fi
  answer="$(trim "$answer")"
  printf '%s' "$answer"
}

prompt_yes_no() {
  local label="$1"
  local default_yn="$2"   # "y" or "n"
  local hint="Y/n"
  if [ "$default_yn" = "n" ]; then
    hint="y/N"
  fi
  local answer=""
  while true; do
    printf '  %s %s[%s]%s: ' "$label" "$C_DIM" "$hint" "$C_RESET" >&2
    if ! IFS= read -r answer; then
      if [ -z "$answer" ]; then
        die "Input closed (EOF); cancelled."
      fi
    fi
    answer="$(trim "$answer")"
    if [ -z "$answer" ]; then
      [ "$default_yn" = "y" ] && return 0 || return 1
    fi
    case "$answer" in
      y|Y|yes|YES|Yes) return 0 ;;
      n|N|no|NO|No)    return 1 ;;
      *) warn "Please enter y or n." ;;
    esac
  done
}

run_interactive_tui() {
  tui_banner

  local total_steps="5"
  local step="1"

  # Step 1: Binary installation options
  tui_step "$step" "$total_steps" "CLI Binary Installation"
  if [ "$CFG_CONFIGURE_ONLY" = "1" ]; then
    info "Configure-only mode: skipping binary installation."
  else
    local default_bin_dir="${CFG_BIN_DIR:-$HOME/.local/bin}"
    CFG_BIN_DIR="$(prompt_line "Install directory" "$default_bin_dir")"
    CFG_BIN_DIR="$(expand_tilde "$CFG_BIN_DIR")"

    local default_bin_name="${CFG_BIN_NAME:-ledge}"
    while true; do
      CFG_BIN_NAME="$(prompt_line "Binary name" "$default_bin_name")"
      local err_msg=""
      if err_msg="$(validate_bin_name "$CFG_BIN_NAME")"; then
        break
      fi
      warn "$err_msg"
    done

    if [ -z "$CFG_BINARY" ] && [ -z "$CFG_DOWNLOAD_URL" ]; then
      if [ -n "$CFG_SOURCE_DIR" ] && command -v go >/dev/null 2>&1; then
        info "Will build portable pure-Go CLI from ${CFG_SOURCE_DIR}/cmd/ledge-cli"
        if ! prompt_yes_no "Build from local repository checkout?" "y"; then
          local src_choice=""
          src_choice="$(prompt_line "Enter local binary path, https:// download URL, or 'skip'" "skip")"
          case "$src_choice" in
            skip|SKIP)
              CFG_CONFIGURE_ONLY="1"
              ;;
            https://*)
              CFG_DOWNLOAD_URL="$src_choice"
              ;;
            *)
              CFG_BINARY="$(expand_tilde "$src_choice")"
              ;;
          esac
        fi
      else
        if [ -x "${CFG_BIN_DIR}/${CFG_BIN_NAME}" ] || command -v "$CFG_BIN_NAME" >/dev/null 2>&1; then
          info "No local Go build environment detected; an existing '${CFG_BIN_NAME}' binary was found."
          if prompt_yes_no "Keep existing binary and only configure Ledge?" "y"; then
            CFG_CONFIGURE_ONLY="1"
          fi
        fi
        if [ "$CFG_CONFIGURE_ONLY" != "1" ]; then
          while true; do
            local bin_input=""
            bin_input="$(prompt_line "Path to prebuilt binary or https:// download URL" "")"
            bin_input="$(expand_tilde "$bin_input")"
            case "$bin_input" in
              https://*)
                CFG_DOWNLOAD_URL="$bin_input"
                break
                ;;
              "")
                warn "Provide a local binary path or https:// URL (or rerun from a Ledge repo with Go installed)."
                ;;
              *)
                if [ -f "$bin_input" ]; then
                  CFG_BINARY="$bin_input"
                  break
                fi
                warn "File not found: ${bin_input}"
                ;;
            esac
          done
        fi
      fi
    fi
  fi

  # Step 2: Core Ledge URL / Host
  step=$((step + 1))
  tui_step "$step" "$total_steps" "Ledge Server Endpoint"
  printf '  %sEnter a host (e.g. logs.example.com) or full URL (https://logs.example.com or http://127.0.0.1:8787).%s\n' "$C_DIM" "$C_RESET"
  local default_url="$CFG_URL"
  if [ -z "$default_url" ] && [ -n "$CFG_HOST" ]; then
    default_url="$(normalize_url_or_host "$CFG_HOST")"
  fi
  if [ -z "$default_url" ] && [ -n "$EXISTING_URL" ]; then
    default_url="$EXISTING_URL"
  fi
  while true; do
    local raw_url=""
    raw_url="$(prompt_line "Ledge URL or Host" "$default_url")"
    raw_url="$(normalize_url_or_host "$raw_url")"
    local url_err=""
    if url_err="$(validate_base_url "$raw_url")"; then
      CFG_URL="$raw_url"
      break
    fi
    warn "$url_err"
  done

  # Step 3: Read-only API token
  step=$((step + 1))
  tui_step "$step" "$total_steps" "API Read Token"
  printf '  %sMint a read-only token in Ledge at /admin/sources -> Read-Only API Tokens (scope: read or operator_read).%s\n' "$C_DIM" "$C_RESET"
  printf '  %sStored in a private 0600 file; never echoed or placed in cli.json or shell rc files.%s\n' "$C_DIM" "$C_RESET"

  local default_tok_path="${CFG_CONFIG_DIR}/read.token"
  local existing_tok_candidate=""
  if [ -n "$CFG_TOKEN_FILE" ] && validate_existing_token_file "$CFG_TOKEN_FILE" >/dev/null 2>&1; then
    existing_tok_candidate="$CFG_TOKEN_FILE"
  elif [ -n "$EXISTING_TOKEN_FILE" ] && validate_existing_token_file "$EXISTING_TOKEN_FILE" >/dev/null 2>&1; then
    existing_tok_candidate="$EXISTING_TOKEN_FILE"
  elif validate_existing_token_file "$default_tok_path" >/dev/null 2>&1; then
    existing_tok_candidate="$default_tok_path"
  fi

  local need_token_prompt="1"
  if [ "$CFG_TOKEN_SOURCE" = "value" ] && [ -n "$CFG_TOKEN_VALUE" ]; then
    info "Token supplied via environment."
    if prompt_yes_no "Use the supplied token and save to ${default_tok_path} (0600)?" "y"; then
      need_token_prompt="0"
    fi
  elif [ -n "$existing_tok_candidate" ]; then
    info "Found existing valid 0600 token file: ${existing_tok_candidate}"
    if prompt_yes_no "Keep using ${existing_tok_candidate}?" "y"; then
      CFG_TOKEN_FILE="$existing_tok_candidate"
      CFG_TOKEN_SOURCE="file"
      CFG_TOKEN_VALUE=""
      need_token_prompt="0"
    fi
  fi

  if [ "$need_token_prompt" = "1" ]; then
    while true; do
      printf '  %sChoose: (1) Paste API token (masked)  (2) Reference existing 0600 token file%s\n' "$C_DIM" "$C_RESET"
      local tok_choice=""
      tok_choice="$(prompt_line "Token input method [1/2]" "1")"
      case "$tok_choice" in
        1)
          local pasted=""
          pasted="$(prompt_secret "Paste API read token (input hidden)")"
          if [ -z "$pasted" ]; then
            warn "Token cannot be empty."
            continue
          fi
          if has_control_chars "$pasted"; then
            warn "Token contains invalid control characters."
            continue
          fi
          CFG_TOKEN_VALUE="$pasted"
          CFG_TOKEN_FILE="$default_tok_path"
          CFG_TOKEN_SOURCE="value"
          break
          ;;
        2)
          local fpath=""
          fpath="$(prompt_line "Path to existing 0600 token file" "$default_tok_path")"
          fpath="$(expand_tilde "$fpath")"
          local ferr=""
          if ferr="$(validate_existing_token_file "$fpath")"; then
            CFG_TOKEN_FILE="$fpath"
            CFG_TOKEN_VALUE=""
            CFG_TOKEN_SOURCE="file"
            break
          fi
          warn "$ferr"
          ;;
        *)
          warn "Please enter 1 or 2."
          ;;
      esac
    done
  fi

  # Step 4: Optional TLS CA cert & timeout
  step=$((step + 1))
  tui_step "$step" "$total_steps" "Optional TLS & Timeout Settings"
  local default_ca="${CFG_CA_CERT:-$EXISTING_CA_CERT}"
  while true; do
    local ca_hint="none - system trust store"
    if [ -n "$default_ca" ]; then
      ca_hint="$default_ca"
    fi
    local ca_in=""
    ca_in="$(prompt_line "Custom PEM CA cert path ('none' to clear)" "$ca_hint")"
    if [ "$ca_in" = "none - system trust store" ] || [ "$ca_in" = "none" ] || [ "$ca_in" = "NONE" ]; then
      CFG_CA_CERT=""
      break
    fi
    ca_in="$(expand_tilde "$ca_in")"
    local ca_err=""
    if ca_err="$(validate_ca_cert_file "$ca_in")"; then
      CFG_CA_CERT="$ca_in"
      break
    fi
    warn "$ca_err"
  done

  local default_timeout="${CFG_TIMEOUT:-${EXISTING_TIMEOUT:-15s}}"
  while true; do
    local to_in=""
    to_in="$(prompt_line "HTTP request timeout" "$default_timeout")"
    local to_err=""
    if to_err="$(validate_duration "$to_in")"; then
      CFG_TIMEOUT="$to_in"
      break
    fi
    warn "$to_err"
  done

  # Step 5: Shell RC & Verification
  step=$((step + 1))
  tui_step "$step" "$total_steps" "Shell Integration & Verification"
  local default_cfg_dir
  default_cfg_dir="$(default_config_dir)"
  local needs_rc="0"
  if [ "$CFG_CONFIGURE_ONLY" != "1" ] && ! dir_in_path "$CFG_BIN_DIR"; then
    needs_rc="1"
  fi
  if [ "$CFG_CONFIG_DIR" != "$default_cfg_dir" ]; then
    needs_rc="1"
  fi

  if [ -z "$CFG_UPDATE_SHELL_RC" ]; then
    if [ "$needs_rc" = "1" ]; then
      local rc_target
      rc_target="$(detect_shell_rc)"
      if prompt_yes_no "Add PATH / config environment block to ${rc_target}?" "y"; then
        CFG_UPDATE_SHELL_RC="1"
      else
        CFG_UPDATE_SHELL_RC="0"
      fi
    else
      CFG_UPDATE_SHELL_RC="0"
    fi
  fi

  if [ -z "$CFG_VERIFY" ]; then
    if prompt_yes_no "Test connection & auth against ${CFG_URL} after install?" "y"; then
      CFG_VERIFY="1"
    else
      CFG_VERIFY="0"
    fi
  fi

  # Summary & confirmation
  printf '\n%sSummary%s\n' "$C_BOLD" "$C_RESET"
  printf '  %-18s %s (%s)\n' "Platform:" "$OS_LABEL" "$ARCH_NAME"
  if [ "$CFG_CONFIGURE_ONLY" = "1" ]; then
    printf '  %-18s %s\n' "Binary:" "(configure-only; skip binary install)"
  else
    printf '  %-18s %s/%s\n' "Install target:" "$CFG_BIN_DIR" "$CFG_BIN_NAME"
  fi
  printf '  %-18s %s/cli.json (0600)\n' "Config file:" "$CFG_CONFIG_DIR"
  printf '  %-18s %s\n' "Ledge URL:" "$CFG_URL"
  if [ "$CFG_TOKEN_SOURCE" = "value" ]; then
    printf '  %-18s %s (new token, mode 0600)\n' "Token file:" "${CFG_TOKEN_FILE:-${CFG_CONFIG_DIR}/read.token}"
  else
    printf '  %-18s %s (existing 0600 file)\n' "Token file:" "$CFG_TOKEN_FILE"
  fi
  printf '  %-18s %s\n' "CA cert:" "${CFG_CA_CERT:-(system trust store)}"
  printf '  %-18s %s\n' "Timeout:" "$CFG_TIMEOUT"
  if [ "$CFG_UPDATE_SHELL_RC" = "1" ]; then
    printf '  %-18s %s\n' "Shell RC:" "$(detect_shell_rc)"
  else
    printf '  %-18s %s\n' "Shell RC:" "(unchanged)"
  fi
  printf '  %-18s %s\n' "Verify:" "$([ "$CFG_VERIFY" = "1" ] && printf 'yes' || printf 'no')"
  printf '\n'

  if ! prompt_yes_no "Proceed with installation?" "y"; then
    info "Cancelled; no files were modified."
    exit 0
  fi
}

# ---------------------------------------------------------------------------
# Binary verification, build, download, and install
# ---------------------------------------------------------------------------

verify_binary_checksum() {
  local bin_path="$1"
  local expected=""

  if [ -n "$CFG_CHECKSUM" ]; then
    expected="$(printf '%s' "$CFG_CHECKSUM" | tr 'A-F' 'a-f')"
    if ! printf '%s' "$expected" | grep -Eq '^[0-9a-f]{64}$'; then
      usage_err "Invalid --checksum value: expected 64 hex characters"
    fi
  elif [ -n "$CFG_CHECKSUM_FILE" ]; then
    if [ ! -f "$CFG_CHECKSUM_FILE" ]; then
      die "Checksum file not found: ${CFG_CHECKSUM_FILE}"
    fi
    local bname
    bname="$(basename "$bin_path")"
    expected="$(awk -v name="$bname" '$2 == name || $2 == ("*" name) {print $1; exit}' "$CFG_CHECKSUM_FILE" | tr 'A-F' 'a-f')"
    if [ -z "$expected" ]; then
      # Fallback if the file has a single checksum entry (portable across BSD/macOS and GNU awk)
      local line_count
      line_count="$(awk 'length($1) == 64 && $1 ~ /^[0-9A-Fa-f]+$/ { c++ } END { print c+0 }' "$CFG_CHECKSUM_FILE")"
      if [ "$line_count" = "1" ]; then
        expected="$(awk 'length($1) == 64 && $1 ~ /^[0-9A-Fa-f]+$/ { print $1; exit }' "$CFG_CHECKSUM_FILE" | tr 'A-F' 'a-f')"
      else
        die "Could not find checksum entry for ${bname} in ${CFG_CHECKSUM_FILE}"
      fi
    fi
  else
    return 0
  fi

  local actual
  actual="$(sha256_file "$bin_path" | tr 'A-F' 'a-f')"
  if [ "$actual" != "$expected" ]; then
    die "SHA-256 mismatch for ${bin_path}: got ${actual}, want ${expected}"
  fi
  ok "SHA-256 checksum verified (${actual:0:12}...)"
}

prepare_binary() {
  STAGED_BIN="$TMP_DIR/${CFG_BIN_NAME}"

  if [ -n "$CFG_BINARY" ]; then
    if [ ! -f "$CFG_BINARY" ]; then
      die "Prebuilt binary not found: ${CFG_BINARY}"
    fi
    verify_binary_checksum "$CFG_BINARY"
    cp "$CFG_BINARY" "$STAGED_BIN"
    chmod 0755 "$STAGED_BIN"
    return 0
  fi

  if [ -n "$CFG_DOWNLOAD_URL" ]; then
    case "$CFG_DOWNLOAD_URL" in
      https://*) ;;
      *) usage_err "--download-url must use https://" ;;
    esac
    command -v curl >/dev/null 2>&1 || die "curl is required for --download-url"
    info "Downloading binary from ${CFG_DOWNLOAD_URL}..."
    local dl_name
    dl_name="$(basename "${CFG_DOWNLOAD_URL%%\?*}")"
    [ -n "$dl_name" ] || dl_name="$CFG_BIN_NAME"
    local dl_path="$TMP_DIR/${dl_name}"
    curl -fsSL --proto '=https' --tlsv1.2 --output "$dl_path" "$CFG_DOWNLOAD_URL"
    verify_binary_checksum "$dl_path"
    cp "$dl_path" "$STAGED_BIN"
    chmod 0755 "$STAGED_BIN"
    return 0
  fi

  # Build from local source checkout
  if [ -z "$CFG_SOURCE_DIR" ] || [ ! -f "$CFG_SOURCE_DIR/go.mod" ]; then
    die "No binary source available: run from the Ledge repository, pass --source-dir, --binary, --download-url, or --configure-only"
  fi
  command -v go >/dev/null 2>&1 || die "Go toolchain not found in PATH; install Go or supply a prebuilt binary with --binary"

  local ver="dev" commit="unknown" build_time="unknown"
  if command -v git >/dev/null 2>&1 && git -C "$CFG_SOURCE_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    commit="$(git -C "$CFG_SOURCE_DIR" rev-parse --short=12 HEAD 2>/dev/null || printf 'unknown')"
    build_time="$(TZ=UTC git -C "$CFG_SOURCE_DIR" show -s --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD 2>/dev/null || printf 'unknown')"
    ver="$(git -C "$CFG_SOURCE_DIR" describe --tags --exact-match 2>/dev/null || printf 'dev')"
  fi
  local ldflags="-s -w -buildid= -X main.Version=${ver} -X main.Commit=${commit} -X main.BuildTime=${build_time}"

  if [ "$CFG_FULL_BINARY" = "1" ]; then
    if [ "$OS_NAME" != "linux" ] || [ "$ARCH_NAME" != "amd64" ]; then
      die "--full-binary is only supported on linux/amd64; omit --full-binary to build the portable pure-Go CLI"
    fi
    info "Building full Ledge binary (./cmd/ledge, CGO_ENABLED=1)..."
    (
      cd "$CFG_SOURCE_DIR"
      CGO_ENABLED=1 go build -trimpath -tags "fts5 sqlite_omit_load_extension" -ldflags "$ldflags" -o "$STAGED_BIN" ./cmd/ledge
    )
  else
    info "Building portable Ledge CLI (./cmd/ledge-cli, CGO_ENABLED=0, ${OS_NAME}/${ARCH_NAME})..."
    (
      cd "$CFG_SOURCE_DIR"
      CGO_ENABLED=0 GOOS="$OS_NAME" GOARCH="$ARCH_NAME" go build -trimpath -ldflags "$ldflags" -o "$STAGED_BIN" ./cmd/ledge-cli
    )
  fi

  chmod 0755 "$STAGED_BIN"
}

run_with_optional_sudo() {
  local need_sudo="$1"
  shift
  if [ "$need_sudo" = "1" ]; then
    if ! command -v sudo >/dev/null 2>&1; then
      die "Cannot write to target directory without elevated privileges and 'sudo' is unavailable (try --bin-dir \$HOME/.local/bin)"
    fi
    if [ "$CFG_MODE" = "non-interactive" ] || [ ! -t 0 ]; then
      sudo -n "$@" || die "Non-interactive sudo failed; rerun with privileges or use a writable --bin-dir (e.g. \$HOME/.local/bin)"
    else
      sudo "$@"
    fi
  else
    "$@"
  fi
}

install_binary() {
  local staged_bin="$1"
  local dest_path="${CFG_BIN_DIR}/${CFG_BIN_NAME}"

  # Sanity-check the staged binary runs `version` before installing
  if [ "$OS_NAME" = "linux" ] && command -v ldd >/dev/null 2>&1; then
    local ldd_out
    ldd_out="$(ldd "$staged_bin" 2>&1 || true)"
    if printf '%s' "$ldd_out" | grep -q 'not found'; then
      err "Dynamic library check failed (ldd):"
      printf '%s\n' "$ldd_out" >&2
      die "Installed binary is missing shared libraries on this host"
    fi
  fi

  if ! "$staged_bin" version >/dev/null 2>&1; then
    die "Staged binary failed self-check ('${CFG_BIN_NAME} version'); aborting install"
  fi

  local need_sudo="0"
  if [ -d "$CFG_BIN_DIR" ]; then
    [ -w "$CFG_BIN_DIR" ] || need_sudo="1"
  else
    local parent="$CFG_BIN_DIR"
    while [ ! -d "$parent" ] && [ "$parent" != "/" ]; do
      parent="$(dirname "$parent")"
    done
    [ -w "$parent" ] || need_sudo="1"
    run_with_optional_sudo "$need_sudo" mkdir -p "$CFG_BIN_DIR"
  fi

  run_with_optional_sudo "$need_sudo" install -m 0755 "$staged_bin" "$dest_path"
  ok "Installed CLI binary to ${dest_path}"
}

# ---------------------------------------------------------------------------
# Private config & token file writers (0700 dir, 0600 files, no symlinks)
# ---------------------------------------------------------------------------

write_private_file_atomic() {
  local target_path="$1"
  local content="$2"

  if [ -L "$target_path" ]; then
    die "Refusing to write through symlink: ${target_path}"
  fi
  if [ -d "$target_path" ]; then
    die "Target path is a directory: ${target_path}"
  fi

  local dir
  dir="$(dirname "$target_path")"
  local tmp_file
  tmp_file="$(mktemp "${dir}/.ledge-tmp.XXXXXX")"
  chmod 0600 "$tmp_file"
  printf '%s\n' "$content" > "$tmp_file"
  chmod 0600 "$tmp_file"
  mv -f "$tmp_file" "$target_path"
}

write_config_and_token() {
  umask 077

  if [ -L "$CFG_CONFIG_DIR" ]; then
    die "Refusing to use symlinked config directory: ${CFG_CONFIG_DIR}"
  fi
  if [ ! -d "$CFG_CONFIG_DIR" ]; then
    install -d -m 0700 "$CFG_CONFIG_DIR"
  else
    chmod 0700 "$CFG_CONFIG_DIR"
  fi

  local final_token_file=""
  if [ "$CFG_TOKEN_SOURCE" = "value" ]; then
    final_token_file="${CFG_CONFIG_DIR}/read.token"
    write_private_file_atomic "$final_token_file" "$CFG_TOKEN_VALUE"
    # Clear secret from variable as soon as written
    CFG_TOKEN_VALUE=""
    ok "Wrote API read token to ${final_token_file} (mode 0600)"
  else
    final_token_file="$CFG_TOKEN_FILE"
    ok "Configured existing API read token file: ${final_token_file}"
  fi

  local cfg_file="${CFG_CONFIG_DIR}/cli.json"
  local esc_url esc_tok esc_ca esc_timeout
  esc_url="$(json_escape "$CFG_URL")"
  esc_tok="$(json_escape "$final_token_file")"
  esc_ca="$(json_escape "$CFG_CA_CERT")"
  esc_timeout="$(json_escape "$CFG_TIMEOUT")"

  local json_body
  json_body="$(printf '{\n  "url": "%s",\n  "token_file": "%s",\n  "ca_cert": "%s",\n  "timeout": "%s"\n}' \
    "$esc_url" "$esc_tok" "$esc_ca" "$esc_timeout")"
  write_private_file_atomic "$cfg_file" "$json_body"
  ok "Wrote non-secret CLI config to ${cfg_file} (mode 0600)"
}

# ---------------------------------------------------------------------------
# Idempotent shell RC PATH / LEDGE_CONFIG block (never writes secrets)
# ---------------------------------------------------------------------------

update_shell_rc_file() {
  local rc_file
  rc_file="$(detect_shell_rc)"
  local start_marker="# >>> ledge cli >>>"
  local end_marker="# <<< ledge cli <<<"

  local default_cfg_dir
  default_cfg_dir="$(default_config_dir)"

  local include_path="0"
  if [ "$CFG_CONFIGURE_ONLY" != "1" ] || [ -x "${CFG_BIN_DIR}/${CFG_BIN_NAME}" ]; then
    include_path="1"
  fi
  local include_config="0"
  if [ "$CFG_CONFIG_DIR" != "$default_cfg_dir" ]; then
    include_config="1"
  fi

  if [ "$include_path" = "0" ] && [ "$include_config" = "0" ]; then
    info "No PATH or LEDGE_CONFIG entries needed in ${rc_file}; leaving it unchanged"
    return 0
  fi

  local block=""
  block="${start_marker}"
  if [ "$include_path" = "1" ]; then
    block="${block}
case \":\$PATH:\" in
  *:\"${CFG_BIN_DIR}\":*) ;;
  *) export PATH=\"${CFG_BIN_DIR}:\$PATH\" ;;
esac"
  fi
  if [ "$include_config" = "1" ]; then
    block="${block}
export LEDGE_CONFIG=\"${CFG_CONFIG_DIR}/cli.json\""
  fi
  block="${block}
${end_marker}"

  if [ ! -f "$rc_file" ]; then
    touch "$rc_file"
  fi

  local cleaned_rc="$TMP_DIR/rc.cleaned"
  awk -v s="$start_marker" -v e="$end_marker" '
    $0 == s { skip=1; next }
    $0 == e { skip=0; next }
    !skip { print }
  ' "$rc_file" > "$cleaned_rc"

  {
    if [ -s "$cleaned_rc" ]; then
      cat "$cleaned_rc"
      printf '\n%s\n' "$block"
    else
      printf '%s\n' "$block"
    fi
  } > "$TMP_DIR/rc.new"

  cp "$TMP_DIR/rc.new" "$rc_file"
  ok "Updated ${rc_file} (non-secret PATH/config block only)"
}

# ---------------------------------------------------------------------------
# Live connectivity & auth verification
# ---------------------------------------------------------------------------

resolve_installed_bin() {
  if [ "$CFG_CONFIGURE_ONLY" != "1" ]; then
    printf '%s/%s' "$CFG_BIN_DIR" "$CFG_BIN_NAME"
    return 0
  fi
  if [ -x "${CFG_BIN_DIR}/${CFG_BIN_NAME}" ]; then
    printf '%s/%s' "$CFG_BIN_DIR" "$CFG_BIN_NAME"
    return 0
  fi
  if command -v "$CFG_BIN_NAME" >/dev/null 2>&1; then
    command -v "$CFG_BIN_NAME"
    return 0
  fi
  return 1
}

verify_connection() {
  local bin_path=""
  if ! bin_path="$(resolve_installed_bin)"; then
    warn "Cannot verify: '${CFG_BIN_NAME}' binary not found on PATH or in ${CFG_BIN_DIR}"
    return 1
  fi

  local cfg_file="${CFG_CONFIG_DIR}/cli.json"
  info "Verifying TLS & authentication via ${bin_path} sources --config ${cfg_file}..."
  local out=""
  if out="$("$bin_path" sources --config "$cfg_file" 2>&1)"; then
    ok "Authenticated successfully against ${CFG_URL}"
    if [ -n "$out" ]; then
      printf '%s\n' "$out" | sed 's/^/    /'
    fi
    return 0
  else
    err "Verification failed against ${CFG_URL}:"
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    return 1
  fi
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

main() {
  umask 077
  setup_colors
  detect_platform
  apply_env_defaults
  parse_args "$@"
  detect_source_dir

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ledge-install.XXXXXX")"

  # Apply default paths
  if [ -z "$CFG_CONFIG_DIR" ]; then
    CFG_CONFIG_DIR="$(default_config_dir)"
  fi
  CFG_CONFIG_DIR="$(expand_tilde "$CFG_CONFIG_DIR")"

  if [ -z "$CFG_BIN_DIR" ]; then
    CFG_BIN_DIR="$HOME/.local/bin"
  fi
  CFG_BIN_DIR="$(expand_tilde "$CFG_BIN_DIR")"

  if [ -z "$CFG_BIN_NAME" ]; then
    CFG_BIN_NAME="ledge"
  fi

  # Read token from stdin if requested (before interactive TUI could read stdin)
  if [ "$CFG_TOKEN_FROM_STDIN" = "1" ]; then
    local stdin_tok=""
    IFS= read -r stdin_tok || true
    stdin_tok="$(trim "$stdin_tok")"
    if [ -z "$stdin_tok" ]; then
      usage_err "--token-stdin was set but stdin provided an empty token"
    fi
    if has_control_chars "$stdin_tok"; then
      usage_err "Token from stdin contains invalid control characters"
    fi
    CFG_TOKEN_VALUE="$stdin_tok"
    CFG_TOKEN_SOURCE="value"
  fi

  load_existing_config_defaults "$CFG_CONFIG_DIR"

  # Decide whether to run the interactive TUI
  local run_tui="0"
  case "$CFG_MODE" in
    interactive)
      if [ ! -t 0 ] && [ "${LEDGE_FORCE_TUI_STDIN:-0}" != "1" ]; then
        usage_err "--interactive requires a TTY on stdin"
      fi
      run_tui="1"
      ;;
    non-interactive)
      run_tui="0"
      ;;
    "")
      if [ "$PROVIDED_URL" = "1" ] && [ "$PROVIDED_TOKEN" = "1" ]; then
        run_tui="0"
      elif [ -t 0 ] || [ "${LEDGE_FORCE_TUI_STDIN:-0}" = "1" ]; then
        run_tui="1"
      else
        usage_err "Non-interactive stdin detected with missing configuration. Pass --url/--host and --token-file/--token-stdin (or set LEDGE_URL/LEDGE_HOST and LEDGE_READ_TOKEN/LEDGE_TOKEN_FILE)."
      fi
      ;;
  esac

  if [ "$run_tui" = "1" ]; then
    run_interactive_tui
  else
    # Normalize & finalize defaults for non-interactive mode
    if [ -z "$CFG_URL" ] && [ -n "$CFG_HOST" ]; then
      CFG_URL="$(normalize_url_or_host "$CFG_HOST")"
    elif [ -n "$CFG_URL" ]; then
      CFG_URL="$(normalize_url_or_host "$CFG_URL")"
    elif [ -n "$EXISTING_URL" ]; then
      CFG_URL="$EXISTING_URL"
    fi

    if [ -z "$CFG_TOKEN_SOURCE" ] && [ -n "$EXISTING_TOKEN_FILE" ]; then
      CFG_TOKEN_FILE="$EXISTING_TOKEN_FILE"
      CFG_TOKEN_SOURCE="file"
    fi
    if [ -z "$CFG_TIMEOUT" ]; then
      CFG_TIMEOUT="${EXISTING_TIMEOUT:-15s}"
    fi
    if [ -z "$CFG_CA_CERT" ] && [ -n "$EXISTING_CA_CERT" ]; then
      CFG_CA_CERT="$EXISTING_CA_CERT"
    fi
    if [ -z "$CFG_VERIFY" ]; then
      CFG_VERIFY="1"
    fi
    if [ -z "$CFG_UPDATE_SHELL_RC" ]; then
      CFG_UPDATE_SHELL_RC="0"
    fi
  fi

  # Final validation (applies equally to interactive & non-interactive paths)
  local verr=""
  if ! verr="$(validate_bin_name "$CFG_BIN_NAME")"; then
    usage_err "$verr"
  fi
  if ! verr="$(validate_base_url "$CFG_URL")"; then
    usage_err "Invalid Ledge URL: ${verr}"
  fi
  if ! verr="$(validate_duration "$CFG_TIMEOUT")"; then
    usage_err "Invalid timeout: ${verr}"
  fi
  if [ -n "$CFG_CA_CERT" ]; then
    CFG_CA_CERT="$(expand_tilde "$CFG_CA_CERT")"
    if ! verr="$(validate_ca_cert_file "$CFG_CA_CERT")"; then
      usage_err "$verr"
    fi
  fi

  if [ "$CFG_TOKEN_SOURCE" = "value" ]; then
    if [ -z "$CFG_TOKEN_VALUE" ]; then
      usage_err "API read token is required (pass --token-file, --token-stdin, or set LEDGE_READ_TOKEN)"
    fi
    if has_control_chars "$CFG_TOKEN_VALUE"; then
      usage_err "API read token contains invalid control characters"
    fi
  elif [ "$CFG_TOKEN_SOURCE" = "file" ]; then
    CFG_TOKEN_FILE="$(expand_tilde "$CFG_TOKEN_FILE")"
    if ! verr="$(validate_existing_token_file "$CFG_TOKEN_FILE")"; then
      usage_err "$verr"
    fi
  else
    usage_err "API read token is required (pass --token-file, --token-stdin, or set LEDGE_READ_TOKEN)"
  fi

  # Execute install steps
  if [ "$CFG_CONFIGURE_ONLY" != "1" ]; then
    prepare_binary
    install_binary "$STAGED_BIN"
  fi

  write_config_and_token

  if [ "$CFG_UPDATE_SHELL_RC" = "1" ]; then
    update_shell_rc_file
  fi

  if [ "$CFG_VERIFY" = "1" ]; then
    verify_connection
  fi

  # Final instructions
  local default_cfg_dir
  default_cfg_dir="$(default_config_dir)"
  printf '\n%sLedge CLI is ready.%s\n' "$C_BOLD$C_GREEN" "$C_RESET"
  if [ "$CFG_UPDATE_SHELL_RC" = "1" ]; then
    info "Reload your shell or run: source $(detect_shell_rc)"
  elif [ "$CFG_CONFIGURE_ONLY" != "1" ] && ! dir_in_path "$CFG_BIN_DIR"; then
    info "Add ${CFG_BIN_DIR} to your PATH to invoke '${CFG_BIN_NAME}' directly:"
    printf "    export PATH=\"%s:\$PATH\"\n" "$CFG_BIN_DIR"
  fi
  if [ "$CFG_CONFIG_DIR" != "$default_cfg_dir" ] && [ "$CFG_UPDATE_SHELL_RC" != "1" ]; then
    info "Export LEDGE_CONFIG to use your custom config directory automatically:"
    printf '    export LEDGE_CONFIG="%s/cli.json"\n' "$CFG_CONFIG_DIR"
  fi
  info "Try running:"
  printf '    %s sources\n' "$CFG_BIN_NAME"
  printf '    %s errors list --status open\n' "$CFG_BIN_NAME"
  printf '    %s query --since 15m --severity ERROR\n' "$CFG_BIN_NAME"
}

main "$@"
