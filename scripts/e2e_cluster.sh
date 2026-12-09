#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/centrium-e2e.XXXXXX)"
BASE_PORT=26700
RPC_BASE_PORT=$((BASE_PORT + 1000))
CHAIN_ID=1
BLOCK_INTERVAL_MS=500

PIDS=()
cleanup() {
  local exit_code=$?
  if [[ "$exit_code" -ne 0 ]]; then
    echo "=== E2E FAILED (exit=$exit_code) — dumping node log tails ===" >&2
    for idx in 0 1 2 3; do
      if [[ -f "$WORK_DIR/node${idx}.log" ]]; then
        echo "--- node${idx}.log ---" >&2
        tail -n 40 "$WORK_DIR/node${idx}.log" >&2 || true
      fi
    done
  fi
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  wait 2>/dev/null || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT INT TERM

cd "$ROOT_DIR"

cargo build --locked --bin centrium-node --bin crx-wallet

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug"
NODE_BIN="$TARGET_DIR/centrium-node"
WALLET_BIN="$TARGET_DIR/crx-wallet"

if [[ ! -x "$NODE_BIN" ]]; then
  echo "centrium-node binary not found at $NODE_BIN" >&2
  exit 1
fi
if [[ ! -x "$WALLET_BIN" ]]; then
  echo "crx-wallet binary not found at $WALLET_BIN" >&2
  exit 1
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
RPC1="http://127.0.0.1:$((RPC_BASE_PORT + 1))"
RPC2="http://127.0.0.1:$((RPC_BASE_PORT + 2))"
RPC3="http://127.0.0.1:$((RPC_BASE_PORT + 3))"

# Poll until height >= 2 and all 4 RPC servers are responsive.
DEADLINE=$((SECONDS + 45))
while true; do
  for idx in 0 1 2 3; do
    pid="${PIDS[$idx]}"
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "node${idx} exited unexpectedly before E2E readiness" >&2
      exit 1
    fi
  done

  if FINALITY_JSON="$("$WALLET_BIN" finality --rpc "$RPC0" 2>/dev/null)"; then
    if python3 - "$FINALITY_JSON" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data["chain_id"] == 1, data
cert = data.get("finalization_cert_hex") or ""
sys.exit(0 if data["finalized_height"] >= 2 and len(cert) > 0 else 1)
PY
    then
      break
    fi
  fi

  if [[ "$SECONDS" -ge "$DEADLINE" ]]; then
    echo "Timed out waiting for cluster RPC and finalized_height >= 2" >&2
    exit 1
  fi
  sleep 0.5
done

echo "Cluster ready (height >= 2 with finality cert verified). Generating wallets..."

FAUCET_WALLET="$WORK_DIR/faucet.json"
ALICE_WALLET="$WORK_DIR/alice.json"
BOB_WALLET="$WORK_DIR/bob.json"
CAROL_WALLET="$WORK_DIR/carol.json"

"$WALLET_BIN" keygen --out "$FAUCET_WALLET" --seed 1 >/dev/null
ALICE_KEYGEN="$("$WALLET_BIN" keygen --out "$ALICE_WALLET")"
BOB_KEYGEN="$("$WALLET_BIN" keygen --out "$BOB_WALLET")"
CAROL_KEYGEN="$("$WALLET_BIN" keygen --out "$CAROL_WALLET")"

ALICE_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["account_id"])' "$ALICE_KEYGEN")"
BOB_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["account_id"])' "$BOB_KEYGEN")"
CAROL_ID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["account_id"])' "$CAROL_KEYGEN")"

# 1. Create accounts for Alice, Bob, and Carol.
echo "1. Creating accounts for alice, bob, carol..."
for target in "$ALICE_WALLET" "$BOB_WALLET" "$CAROL_WALLET"; do
  "$WALLET_BIN" create-account \
    --rpc "$RPC0" \
    --wallet "$FAUCET_WALLET" \
    --target-wallet "$target" \
    --wait >/dev/null
done

for pair in "alice:$ALICE_ID" "bob:$BOB_ID" "carol:$CAROL_ID"; do
  name="${pair%%:*}"
  id="${pair#*:}"
  acc_json="$("$WALLET_BIN" account --rpc "$RPC0" --id "$id")"
  python3 - "$name" "$acc_json" <<'PY'
import json, sys
name, raw = sys.argv[1], sys.argv[2]
acc = json.loads(raw)
assert acc is not None, f"{name} account missing"
assert acc["balance"] == 0, acc
assert acc["locked"] == 0, acc
assert acc["frozen"] is False, acc
PY
done

# 2. Fund Alice with 5,000 CRX from faucet.
echo "2. Funding alice with 5,000 CRX from faucet..."
FUND_RES="$("$WALLET_BIN" send \
  --rpc "$RPC0" \
  --wallet "$FAUCET_WALLET" \
  --to "$ALICE_ID" \
  --amount 5000000000000 \
  --wait)"
python3 - "$FUND_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
alice = res["target_account"]
assert alice["balance"] == 5_000_000_000_000, alice
assert alice["locked"] == 0, alice
PY

# 3a. Alice sends 100 CRX to Bob -> instant (<= 1,000 CRX) and establishes contact.
echo "3. Testing instant transfer to contact (100 CRX + 1,500 CRX to bob)..."
T1_RES="$("$WALLET_BIN" send \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --to "$BOB_ID" \
  --amount 100000000000 \
  --wait)"
python3 - "$T1_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["target_account"]["balance"] == 100_000_000_000, res
assert res["sender_account"]["locked"] == 0, res
PY

# 3b. Alice sends 1,500 CRX to existing contact Bob -> settles instantly (no Pending).
T2_RES="$("$WALLET_BIN" send \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --to "$BOB_ID" \
  --amount 1500000000000 \
  --wait)"
python3 - "$T2_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["target_account"]["balance"] == 1_600_000_000_000, res
assert res["sender_account"]["locked"] == 0, res
PY

# 4. Alice sends 1,500 CRX to new non-contact Carol -> enters Pending (Undo Window).
echo "4. Testing large transfer to non-contact carol (enters Pending)..."
T3_RES="$("$WALLET_BIN" send \
  --rpc "$RPC1" \
  --wallet "$ALICE_WALLET" \
  --to "$CAROL_ID" \
  --amount 1500000000000 \
  --wait)"
PENDING_ID="$(python3 - "$T3_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["sender_account"]["locked"] == 1_500_000_000_000, res
assert res["target_account"]["balance"] == 0, res
pid = res["tx"]["pending_id"]
assert pid and len(pid) == 64, res
print(pid)
PY
)"

PENDING_LIST="$("$WALLET_BIN" pending --rpc "$RPC0" --id "$PENDING_ID")"
python3 - "$PENDING_LIST" "$PENDING_ID" "$ALICE_ID" "$CAROL_ID" <<'PY'
import json, sys
items = json.loads(sys.argv[1])
pid, alice_id, carol_id = sys.argv[2], sys.argv[3], sys.argv[4]
assert len(items) == 1, items
assert items[0]["id"] == pid, items[0]
assert items[0]["from"] == alice_id, items[0]
assert items[0]["to"] == carol_id, items[0]
assert items[0]["amount"] == 1_500_000_000_000, items[0]
PY

# 5. Cancel pending transfer on Lane 0 -> locked returns to 0, pending disappears.
echo "5. Canceling pending transfer $PENDING_ID..."
CANCEL_RES="$("$WALLET_BIN" cancel \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --pending-id "$PENDING_ID" \
  --wait)"
python3 - "$CANCEL_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["sender_account"]["locked"] == 0, res
assert res["tx"]["lane"] == 0, res
PY

PENDING_AFTER_CANCEL="$("$WALLET_BIN" pending --rpc "$RPC0" --id "$PENDING_ID")"
python3 - "$PENDING_AFTER_CANCEL" <<'PY'
import json, sys
items = json.loads(sys.argv[1])
assert items == [], items
PY

# 6. Freeze Alice -> verify transfers while frozen are rejected.
echo "6. Freezing alice and verifying Transfer rejection while frozen..."
FREEZE_RES="$("$WALLET_BIN" freeze \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --wait)"
python3 - "$FREEZE_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["sender_account"]["frozen"] is True, res
assert res["tx"]["lane"] == 0, res
PY

set +e
FROZEN_SEND_OUT="$("$WALLET_BIN" send \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --to "$BOB_ID" \
  --amount 1000000000 2>&1)"
FROZEN_SEND_RC=$?
set -e
if [[ "$FROZEN_SEND_RC" -eq 0 ]]; then
  echo "Expected transfer from frozen account to fail, but succeeded: $FROZEN_SEND_OUT" >&2
  exit 1
fi

# 7. Unfreeze Alice via SLH-DSA-SHA2-192s recovery key (submitted via node1 to exercise gossip).
echo "7. Unfreezing alice via SLH-DSA recovery key (submitted on node1)..."
UNFREEZE_RES="$("$WALLET_BIN" unfreeze \
  --rpc "$RPC1" \
  --wallet "$ALICE_WALLET" \
  --wait)"
python3 - "$UNFREEZE_RES" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["sender_account"]["frozen"] is False, res
assert res["tx"]["lane"] == 0, res
PY

# 8. Rotate Alice's hot key via SLH-DSA recovery key, then send 10 CRX using rotated hot key.
echo "8. Rotating alice hot key via SLH-DSA and sending 10 CRX with new hot key..."
BEFORE_ROTATE_ACC="$("$WALLET_BIN" account --rpc "$RPC0" --id "$ALICE_ID")"
OLD_HOT_PK_HASH="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["hot_pk_hash"])' "$BEFORE_ROTATE_ACC")"

ROTATE_RES="$("$WALLET_BIN" rotate \
  --rpc "$RPC0" \
  --wallet "$ALICE_WALLET" \
  --wait)"
python3 - "$ROTATE_RES" "$ALICE_ID" "$OLD_HOT_PK_HASH" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
alice_id, old_hash = sys.argv[2], sys.argv[3]
acc = res["sender_account"]
assert acc["account_id"] == alice_id, acc
assert acc["hot_pk_hash"] != old_hash, acc
PY

AFTER_ROTATE_SEND="$("$WALLET_BIN" send \
  --rpc "$RPC2" \
  --wallet "$ALICE_WALLET" \
  --to "$BOB_ID" \
  --amount 10000000000 \
  --wait)"
FINAL_HEIGHT="$(python3 - "$AFTER_ROTATE_SEND" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
assert res["target_account"]["balance"] == 1_610_000_000_000, res
print(res["sender_account"]["chain_height"])
PY
)"

# 9. Wait briefly for all 4 nodes to catch up to FINAL_HEIGHT and assert byte-identical block_hash & state_root.
echo "9. Verifying identical block_hash and state_root at height $FINAL_HEIGHT across all 4 nodes..."
DEADLINE=$((SECONDS + 20))
while true; do
  B0="$("$WALLET_BIN" block --rpc "$RPC0" --height "$FINAL_HEIGHT" 2>/dev/null || echo null)"
  B1="$("$WALLET_BIN" block --rpc "$RPC1" --height "$FINAL_HEIGHT" 2>/dev/null || echo null)"
  B2="$("$WALLET_BIN" block --rpc "$RPC2" --height "$FINAL_HEIGHT" 2>/dev/null || echo null)"
  B3="$("$WALLET_BIN" block --rpc "$RPC3" --height "$FINAL_HEIGHT" 2>/dev/null || echo null)"

  if python3 - "$FINAL_HEIGHT" "$B0" "$B1" "$B2" "$B3" <<'PY'
import json, sys
target_h = int(sys.argv[1])
blocks = [json.loads(arg) for arg in sys.argv[2:]]
if any(b is None for b in blocks):
    sys.exit(1)
hashes = {b["block_hash"] for b in blocks}
roots = {b["state_root"] for b in blocks}
assert all(b["height"] == target_h for b in blocks), blocks
assert len(hashes) == 1, hashes
assert len(roots) == 1, roots
print(f"Consensus verified on all 4 nodes at height={target_h}: block_hash={next(iter(hashes))} state_root={next(iter(roots))}")
PY
  then
    break
  fi

  if [[ "$SECONDS" -ge "$DEADLINE" ]]; then
    echo "Timed out waiting for all 4 nodes to commit height $FINAL_HEIGHT" >&2
    exit 1
  fi
  sleep 0.25
done

echo "E2E cluster verification PASSED!"
