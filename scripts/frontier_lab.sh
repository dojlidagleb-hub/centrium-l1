#!/usr/bin/env bash
# Container-only, disposable local testnet for scripts/android_pair.py.
# Publish only 127.0.0.1:27700 on the host. Fresh validator keys, public testnet faucet.
set -euo pipefail
umask 077
NODE=/target/debug/centrium-node
WALLET=/target/debug/crx-wallet
LAB=/tmp/frontier-lab
if [[ ! -f /.dockerenv || ! -x "$NODE" || ! -x "$WALLET" ]]; then
  echo "Run the lab in a disposable Docker container with compiled binaries mounted at /target." >&2
  exit 2
fi
mkdir "$LAB"
"$NODE" init-testnet --fresh-validators --out "$LAB" --base-port 26700 --chain-id 1 --block-interval-ms 1000
"$WALLET" keygen --out "$LAB/faucet.json" --seed 1 >/dev/null
pids=()
stop() {
  trap - EXIT INT TERM
  if ((${#pids[@]} > 0)); then
    kill "${pids[@]}" 2>/dev/null || true
    wait || true
  fi
}
trap stop EXIT
trap 'exit 0' INT TERM
for i in 0 1 2 3; do
  args=()
  if ((i == 0)); then args+=(--rpc-addr 0.0.0.0:27700); fi
  "$NODE" run --config "$LAB/node$i.json" "${args[@]}" >"$LAB/node$i.log" 2>&1 &
  pids+=("$!")
done
echo "Four validators started. Check crx_getFinality for readiness."
wait -n "${pids[@]}" || true
echo "A validator stopped unexpectedly." >&2
exit 1
