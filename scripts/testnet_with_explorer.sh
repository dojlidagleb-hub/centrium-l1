#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR=""
BUILD_FIRST=1
BASE_PORT=26600
CHAIN_ID=1
BLOCK_INTERVAL_MS=1000
EXPLORER_PORT=8080

while [[ $# -gt 0 ]]; do
  case "$1" in
    --work-dir)
      WORK_DIR="$2"
      shift 2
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
    --explorer-port)
      EXPLORER_PORT="$2"
      shift 2
      ;;
    *)
      echo "Unknown flag: $1" >&2
      exit 1
      ;;
  esac
done

OWN_WORK_DIR=0
if [[ -z "$WORK_DIR" ]]; then
  WORK_DIR="$(mktemp -d /tmp/centrium-explorer.XXXXXX)"
  OWN_WORK_DIR=1
else
  mkdir -p "$WORK_DIR"
fi

RPC_BASE_PORT=$((BASE_PORT + 1000))
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  if [[ "$OWN_WORK_DIR" -eq 1 ]]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT INT TERM

cd "$ROOT_DIR"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug"
NODE_BIN="$TARGET_DIR/centrium-node"
WALLET_BIN="$TARGET_DIR/crx-wallet"

if [[ "$BUILD_FIRST" -eq 1 || ! -x "$NODE_BIN" || ! -x "$WALLET_BIN" ]]; then
  cargo build --locked --bin centrium-node --bin crx-wallet
fi

"$NODE_BIN" init-testnet \
  --out "$WORK_DIR" \
  --base-port "$BASE_PORT" \
  --chain-id "$CHAIN_ID" \
  --block-interval-ms "$BLOCK_INTERVAL_MS"

for idx in 0 1 2 3; do
  "$NODE_BIN" run --config "$WORK_DIR/node${idx}.json" \
    >"$WORK_DIR/node${idx}.log" 2>&1 &
  PIDS+=("$!")
done

RPC0="http://127.0.0.1:${RPC_BASE_PORT}"
DEADLINE=$((SECONDS + 45))
while true; do
  for idx in 0 1 2 3; do
    pid="${PIDS[$idx]}"
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "node${idx} exited unexpectedly before explorer startup" >&2
      cat "$WORK_DIR/node${idx}.log" >&2 || true
      exit 1
    fi
  done

  if FINALITY_JSON="$("$WALLET_BIN" finality --rpc "$RPC0" 2>/dev/null)"; then
    if python3 - "$FINALITY_JSON" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
sys.exit(0 if data["finalized_height"] >= 1 else 1)
PY
    then
      break
    fi
  fi

  if [[ "$SECONDS" -ge "$DEADLINE" ]]; then
    echo "Timed out waiting for node0 RPC $RPC0 to reach height >= 1" >&2
    exit 1
  fi
  sleep 0.5
done

mkdir -p "$WORK_DIR/wallets"
"$WALLET_BIN" keygen --out "$WORK_DIR/wallets/faucet.json" --seed 1 >/dev/null

EXPLORER_LOG="$WORK_DIR/explorer.log"
python3 "$ROOT_DIR/tools/explorer/server.py" \
  --host 0.0.0.0 \
  --port "$EXPLORER_PORT" \
  --rpc-base-port "$RPC_BASE_PORT" \
  --work-dir "$WORK_DIR" \
  --wallet-bin "$WALLET_BIN" \
  >"$EXPLORER_LOG" 2>&1 &
EXPLORER_PID=$!
PIDS+=("$EXPLORER_PID")

EXPLORER_DEADLINE=$((SECONDS + 15))
while true; do
  if ! kill -0 "$EXPLORER_PID" 2>/dev/null; then
    echo "Explorer exited unexpectedly before binding port ${EXPLORER_PORT}" >&2
    cat "$EXPLORER_LOG" >&2 || true
    exit 1
  fi
  if grep -q "EXPLORER_LISTENING" "$EXPLORER_LOG" 2>/dev/null; then
    break
  fi
  if [[ "$SECONDS" -ge "$EXPLORER_DEADLINE" ]]; then
    echo "Timed out waiting for explorer to bind port ${EXPLORER_PORT}" >&2
    cat "$EXPLORER_LOG" >&2 || true
    exit 1
  fi
  sleep 0.2
done

echo "================================================================"
echo "Centrium L1 Testnet + Web Explorer is RUNNING!"
echo "  Web UI:  http://127.0.0.1:${EXPLORER_PORT}"
echo "  RPC URL: http://127.0.0.1:${EXPLORER_PORT}/rpc"
echo "  WorkDir: ${WORK_DIR}"
echo "  Log:     ${EXPLORER_LOG}"
echo "Press Ctrl+C to stop all 4 validators and the explorer."
echo "================================================================"

wait "$EXPLORER_PID"
