#!/usr/bin/env bash
set -euo pipefail

# First-launch token initializer for ja-agent-computer-use.
# Creates a per-user 256-bit bearer token at ~/.ja-agent-computer-use/auth.token (0600)
# if it does not exist yet (or is shorter than 24 chars).

DATA_DIR="${JA_COMPUTER_DATA_DIR:-$HOME/.ja-agent-computer-use}"
TOKEN_FILE="$DATA_DIR/auth.token"
PORT="${JA_COMPUTER_DASHBOARD_PORT:-18766}"
ROTATE=0
COPY=0
PRINT=0

for arg in "$@"; do
  case "$arg" in
    --rotate) ROTATE=1 ;;
    --copy) COPY=1 ;;
    --print) PRINT=1 ;;
    -h|--help)
      echo "Usage: $0 [--rotate] [--copy] [--print]"
      echo "  --rotate  Overwrite existing token with a new random 256-bit token"
      echo "  --copy    Copy the token to clipboard (macOS pbcopy)"
      echo "  --print   Print the raw token to stdout"
      exit 0
      ;;
  esac
done

mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

NEED_CREATE=0
if [[ ! -f "$TOKEN_FILE" || "$ROTATE" -eq 1 ]]; then
  NEED_CREATE=1
else
  EXISTING="$(tr -d '\r\n' < "$TOKEN_FILE")"
  if [[ ${#EXISTING} -lt 24 ]]; then
    NEED_CREATE=1
  fi
fi

if [[ "$NEED_CREATE" -eq 1 ]]; then
  umask 077
  python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$TOKEN_FILE"
  chmod 600 "$TOKEN_FILE"
  if [[ "$ROTATE" -eq 1 ]]; then
    echo "Rotated auth token at: $TOKEN_FILE"
  else
    echo "Created new auth token at: $TOKEN_FILE"
  fi
else
  chmod 600 "$TOKEN_FILE"
  echo "Using existing auth token at: $TOKEN_FILE"
fi

TOKEN="$(tr -d '\r\n' < "$TOKEN_FILE")"

if [[ "$COPY" -eq 1 ]] && command -v pbcopy >/dev/null 2>&1; then
  printf '%s' "$TOKEN" | pbcopy
  echo "Copied token to clipboard."
fi

if [[ "$PRINT" -eq 1 ]]; then
  echo ""
  echo "Auth token: $TOKEN"
fi

echo ""
echo "Dashboard URL: http://127.0.0.1:${PORT} (sign in via POST form with your token)"
