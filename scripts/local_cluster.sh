#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_HEIGHT=5
WORK_DIR=""
FOREVER=0
BUILD_FIRST=1
BASE_PORT=26600
CHAIN_ID=1
BLOCK_INTERVAL_MS=1000

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target-height)
      TARGET_HEIGHT="$2"
      shift 2
      ;;
    --work-dir)
      WORK_DIR="$2"
      shift 2
      ;;
    --forever)
      FOREVER=1
      shift
      ;;
    --no-build)
      BUILD_FIRST=0
      shift
      ;;
    --base-port)
      BASE_PORT="$2"
      shift 2
      ;;
    --chain-id)
      CHAIN_ID="$2"
      shift 2
      ;;
    --block-interval-ms)
      BLOCK_INTERVAL_MS="$2"
      shift 2
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 1
      ;;
  esac
done

if [[ -z "$WORK_DIR" ]]; then
  WORK_DIR="$(mktemp -d /tmp/centrium-cluster.XXXXXX)"
else
  mkdir -p "$WORK_DIR"
fi

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

cd "$ROOT_DIR"

if [[ "$BUILD_FIRST" -eq 1 ]]; then
  cargo build --bin centrium-node --locked
fi

NODE_BIN="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug/centrium-node"
if [[ ! -x "$NODE_BIN" ]]; then
  echo "centrium-node binary not found at $NODE_BIN" >&2
  exit 1
fi

"$NODE_BIN" init-testnet \
  --out "$WORK_DIR" \
  --base-port "$BASE_PORT" \
  --chain-id "$CHAIN_ID" \
  --block-interval-ms "$BLOCK_INTERVAL_MS"

EXTRA_ARGS=()
if [[ "$FOREVER" -eq 0 ]]; then
  EXTRA_ARGS=(--max-height "$TARGET_HEIGHT")
fi

for idx in 0 1 2 3; do
  "$NODE_BIN" run --config "$WORK_DIR/node${idx}.json" "${EXTRA_ARGS[@]}" \
    >"$WORK_DIR/node${idx}.log" 2>&1 &
  PIDS+=("$!")
done

if [[ "$FOREVER" -eq 1 ]]; then
  echo "4-node Centrium local cluster running in $WORK_DIR (Ctrl+C to stop)..."
  wait
  exit 0
fi

# Wait cleanly for all 4 processes (max 60s safety timeout).
DEADLINE=$((SECONDS + 60))
while true; do
  ALL_DONE=1
  for idx in 0 1 2 3; do
    pid="${PIDS[$idx]}"
    if kill -0 "$pid" 2>/dev/null; then
      ALL_DONE=0
    fi
  done
  if [[ "$ALL_DONE" -eq 1 ]]; then
    break
  fi
  if [[ "$SECONDS" -ge "$DEADLINE" ]]; then
    echo "Timed out waiting for cluster to finalize height $TARGET_HEIGHT" >&2
    for idx in 0 1 2 3; do
      echo "=== node${idx}.log ===" >&2
      cat "$WORK_DIR/node${idx}.log" >&2 || true
    done
    exit 1
  fi
  sleep 0.2
done

# Check exit status and matching state_root at TARGET_HEIGHT across all 4 nodes.
REF_ROOT=""
for idx in 0 1 2 3; do
  wait "${PIDS[$idx]}"
  LINE="$(grep -E "FINALIZED node=node${idx} height=${TARGET_HEIGHT} " "$WORK_DIR/node${idx}.log" | tail -n 1 || true)"
  if [[ -z "$LINE" ]]; then
    echo "Missing FINALIZED log at height $TARGET_HEIGHT for node${idx}" >&2
    cat "$WORK_DIR/node${idx}.log" >&2 || true
    exit 1
  fi
  STATE_ROOT="$(echo "$LINE" | sed -n 's/.*state_root=\([0-9a-f]*\).*/\1/p')"
  echo "$LINE"
  if [[ -z "$REF_ROOT" ]]; then
    REF_ROOT="$STATE_ROOT"
  elif [[ "$STATE_ROOT" != "$REF_ROOT" ]]; then
    echo "state_root mismatch on node${idx}: $STATE_ROOT != $REF_ROOT" >&2
    exit 1
  fi
done

echo "SUCCESS: all 4 TCP Simplex nodes finalized height=$TARGET_HEIGHT with identical state_root=$REF_ROOT"
