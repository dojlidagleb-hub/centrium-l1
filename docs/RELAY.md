# Deliver a Frontier payment through a courier

A merchant can give a payment path to a courier who gets online first. The courier signs one `Present` transaction and pays the L1 fee. The plan fixes the recipient and amount. No participant gives the courier a wallet or signing key.

This Rust testnet command handles **one path ending at a sink** (a recipient with no outgoing edges). It uses the existing consensus rules. It does not implement BLE discovery, Android path export, a background service or a courier reward.

## Run a complete local sale

On Windows with Docker Desktop and the project's `centrium-dev` image, run this from the repository root. It creates a fresh evidence directory under `artifacts` and checks the receipt again in a container with networking disabled.

```powershell
./scripts/demo_relay.ps1
```

To run the test directly with Rust dependencies available, use

```sh
cargo test --locked -p centrium-node --test relay -- --include-ignored --nocapture
```

For a fixed replay directory instead, the following PowerShell command exports the files used below. Choose a new directory on each run.

```powershell
./scripts/dev.ps1 bash -c 'CENTRIUM_RELAY_DEMO_DIR=/workspace/artifacts/relay-demo cargo test --locked -p centrium-node --test relay -- --include-ignored --nocapture'
```

The test starts four local validators with fresh validator keys on ports 27100–27103 and 28100–28103. A sponsor locks 9 test CRX. An intermediary forwards to a merchant for 4. A fourth account outside the plan submits the two-hop path. The test checks the merchant's +4, the sponsor's +5 refund, the courier's single fee and nonce increment, and a repeated delivery with the same credit ID. The exported directory contains only the test path, two public snapshots and a JSON report. The generated pin is for this disposable test only.

To replay without a running network, use the following commands from the same PowerShell directory. The first snapshot should produce `preview`, the second `already_paid`.

```powershell
$demo = Get-Content artifacts/relay-demo/demo.json -Raw | ConvertFrom-Json
foreach ($stage in 'ready','paid') {
    ./scripts/dev.ps1 /target/debug/centrium-node relay --path artifacts/relay-demo/sale.cfr --pin $demo.pin --min-height 1 --proof "artifacts/relay-demo/$stage.cfw"
}
```

## Use a live, isolated testnet

1. Obtain a trusted committee fingerprint independently of the courier and RPC server. Set `FLOOR` to a recent verified height for this network. A lower bound cannot establish current tip freshness.
2. Provide the original binary **CFR1** bytes from the recipient's verified path (`Route.encode()` on Android). The size is 38 bytes plus 32 bytes per hop, or 102 bytes for two hops. Never use the BLE payment envelope, a hex string or a wallet file as the path. Treat openings as sensitive. Anyone with the path can present it or a prefix. Share only with the recipient's permission. Keep a backup until the credit is verified.
3. Preview against a pinned snapshot. Use `--proof ready.cfw` instead of `--rpc "$RPC"` for an offline preview.

```sh
centrium-node relay --path sale.cfr --pin "$PIN" --min-height "$FLOOR" --rpc "$RPC"
```

4. Check the plan, recipient, amount, deadline and projected refund. Amounts are base units (one test CRX is 1,000,000,000). For `preview`, copy the exact `path_sha256` to `APPROVED`. Raise `FLOOR` to at least the preview height. Use a dedicated disposable courier wallet with a fee budget. The example caps the fee at 1,000 base units.

```sh
centrium-node relay --path sale.cfr --pin "$PIN" --min-height "$FLOOR" --rpc "$RPC" \
  --submit "$APPROVED" --wallet courier.json --max-fee 1000 --out paid.cfw
```

5. Check the saved receipt independently against the order. Use the merchant's own expected values. Record the stable credit ID once in the [checkout register](RECEIPTS.md).

```sh
centrium-node verify-receipt --proof paid.cfw --pin "$PIN" --min-height "$FLOOR" \
  --plan "$PLAN" --recipient "$MERCHANT" --amount "$AMOUNT"
```

## Interpret results

| Status | Evidence |
|---|---|
| `preview` | The verified snapshot permits the proposed payment. No signature or payout yet. |
| `paid` | After submission a newer CFW1 proves the recipient credit. Another relayer may have won the race. The proof alone does not establish which transaction paid the fee. |
| `already_paid` | The initial live snapshot already proves that credit. No wallet is loaded and no transaction is sent. Optional `--out` saves the existing proof. |

The command never overwrites a receipt. The submission path polls for up to 30 seconds after RPC acknowledgement. A timeout or transport failure leaves the result uncertain. Check a new snapshot before retrying. After closing height H, the ledger discards bindings, so use `verify-receipt` on a final plan proof. Inclusion must occur **before H**.

RPC still supplies the reported tip, fee quote, balance and nonce. A stale snapshot can hide a prior payment. A different route carrying new edges can incur a fee even for an already paid sink. Coordinate couriers and budget accordingly. A copied path cannot guarantee timely delivery or prevent duplicate physical fulfillment.
