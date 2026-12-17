# Centrium L1 · Frontier

**Pass a payment by Bluetooth. Verify the payout in airplane mode.**

[![CI](https://github.com/dojlidagleb-hub/centrium-l1/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dojlidagleb-hub/centrium-l1/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1-orange.svg)](rust-toolchain.toml)
[![Android 12+](https://img.shields.io/badge/Android-12%2B-31af91.svg)](docs/ANDROID.md)

[**Download Android APK**](https://github.com/dojlidagleb-hub/centrium-l1/releases/download/v0.5.0-testnet/Centrium-Frontier-v0.5.0-testnet.apk) · [Release & SHA-256](https://github.com/dojlidagleb-hub/centrium-l1/releases/tag/v0.5.0-testnet) · [Website](https://dojlidagleb-hub.github.io/centrium-l1/) · [Whitepaper](docs/WHITEPAPER.md) · [Test results](docs/FINAL_REPORT.md)

Centrium is an experimental Rust layer 1 with a native Android wallet. Participants agree on a small payment network and lock a reserve online. Phones can then exchange and forward claims over Bluetooth LE while disconnected. A participant reconnects to settle before a closing block. Once a payout is finalized, anyone with a trusted committee fingerprint can check its receipt offline.

**Testnet only.** Use disposable keys and test CRX with no monetary value. This code has no independent cryptographic audit.

## Try it in one minute

1. Install [Frontier 0.5 for Android 12+](https://github.com/dojlidagleb-hub/centrium-l1/releases/download/v0.5.0-testnet/Centrium-Frontier-v0.5.0-testnet.apk). [Verify the package and signer](docs/ANDROID.md). The signed testnet app can coexist with the debug wallet.
2. Turn on airplane mode. Tap **Verify sample receipt**. No account, node or Bluetooth permission is needed for this check.
3. Compare block **29** with **149**. The same 16 CRX reserve became payouts of 7 and 4 plus a refund of 5. Tap **Change one bit & verify** to see the altered proof fail.

<p>
<img src="docs/assets/android-demo.png" alt="Centrium wallet in airplane mode" width="238">
<img src="docs/assets/android-receipt.png" alt="Three votes certify a closed plan and 11 CRX paid" width="238">
<img src="docs/assets/android-tamper.png" alt="An altered Merkle path fails verification" width="238">
</p>

## The experiment

Suppose a participant copies every transferable claim and sends copies down different routes. How much collateral would cover every payout that can coexist? Frontier computes this maximum for a precommitted directed acyclic graph of **2–12 public accounts**. It updates that bound as the L1 sees more edges. Irrevocable sink payouts can settle early and excess reserve returns to the sponsor.

In one [three-device Android emulator run](docs/benchmarks/android-35-gatt.txt), Alice authorized 9 CRX for Ben. Ben forwarded his claim to pay Cara 4. Both BLE sessions were interrupted, resumed and repeated with no active Android network. Cara reconnected first. The chain paid her 4 once and returned 5 to Alice. [Check that payout yourself](docs/RECEIPTS.md#replay-the-published-three-device-test).

| Stage | What the user has |
|---|---|
| Before going offline | A funded plan, one device binding per participant, known destinations and a deadline H |
| At handoff | A compact path and acknowledgement. The first payment is 154 bytes and each extra hop adds 32 |
| Before H | A path must enter the ledger. Forwarding gives up the predecessor's independent claim |
| After finality | A portable receipt for a signed historical state. Different blocks can describe one credit |

A lost path, censorship or a missed deadline can prevent payout. Account balances, fees and tip freshness still depend on RPC. The BLE identity key uses P-256. L1 transactions and votes require chained Ed25519 and ML-DSA-65 signatures. Checkpoints and cold recovery use SLH-DSA-SHA2-192s. The ledger also supports delayed large transfers and priority cancellation and freeze operations.

## Build, reproduce and review

| Goal | Start here |
|---|---|
| Test phones or run the local Android lab | [Installation, provisioning and field protocol](docs/ANDROID.md) |
| Deliver an offline claim through a separate fee payer | [Rust courier and four-validator test](docs/RELAY.md) |
| Check a receipt or race eight checkouts for one order | [CFW1 and the merchant demo](docs/RECEIPTS.md) |
| Inspect the math and assumptions | [Whitepaper](docs/WHITEPAPER.md) · [Lean proofs](formal/README.md) |
| Compare alternative designs | [Research](docs/STATE_OF_THE_ART.md) · [Design review](docs/DESIGN_REVIEW.md) |
| Reproduce the bytes | [Frontier fixtures](test-vectors/README.md) · [Wire v3.1.1](testvectors/README.md) |
| Review evidence | [Report](docs/FINAL_REPORT.md) · [Raw results](docs/benchmarks/) · [Changelog](CHANGELOG.md) |
| Review deployment limits | [Security policy](SECURITY.md) · [Attestation](docs/ATTESTATION.md) · [Core history](docs/CORE.md) |

Use a fresh isolated chain and this revision on every validator. Frontier changes consensus rules. Older core releases cannot service these plans. The browser explorer demonstrates the core. Use the [dedicated lab](docs/ANDROID.md#four-validator-local-network) for the mobile protocol.

## Architecture

```mermaid
flowchart LR
    Android["Android Keystore + Compose, BLE GATT"] --> RPC
    RPC["centrium-rpc + crx-wallet\n(jsonrpsee HTTP RPC & CLI)"] --> Node["centrium-node\n(Mempool O(1) Dedup, P2P Gossip)"]
    Node --> Consensus["centrium-consensus\n(Simplex BFT, HybridVoteScheme, SLH Checkpoints)"]
    Consensus --> State["centrium-state\n($CRX v3 Engine, Merkle state_root, redb)"]
    State --> Frontier["centrium-frontier, escrow and edge proofs"]
    State --> Types["centrium-types\n(Wire v3.1.1, commonware-codec)"]
    Types --> Crypto["centrium-crypto\n(Ed25519 + ML-DSA-65, SLH-DSA-192s)"]
```

## Run four local validators

Spin up 4 live Hybrid PQ validators + the local Web Explorer & Demo Wallet (`http://127.0.0.1:8080`) with one command (see [Development Commands](#development-commands) for full options and Linux/Docker instructions):

```powershell
.\scripts\start_testnet.ps1
```

Found a consensus divergence, supply-invariant violation, mempool zombie DoS, or crypto edge case? See [`SECURITY.md`](./SECURITY.md) for responsible disclosure and bug-hunting scope.

## Workspace Layout (7 Rust crates and an Android app)

- `android/app` contains the Kotlin wallet, GATT client and server, WorkManager, inspector and device tests.
- `crates/centrium-frontier` computes liability, checks paths and signatures and settles a plan.
- `crates/centrium-crypto`: Wire v3.1.1 prehash, chained `Ed25519 + ML-DSA-65`, `SLH-DSA-SHA2-192s`, KAT vectors.
- `crates/centrium-types`: Transactions, blocks, headers, accounts, canonical `commonware-codec` serialization.
- `crates/centrium-state`: `$CRX v3` state machine, Merkle `state_root`, `redb` persistence.
- `crates/centrium-consensus`: `commonware-consensus::simplex` integration, Lane 0 preemption, `SLH-DSA` checkpoints.
- `crates/centrium-node`: Node binary (`centrium-node`), P2P, mempool, genesis, local cluster harness.
- `crates/centrium-rpc`: `jsonrpsee` API and CLI wallet (`crx-wallet`).

## Development commands

### Testnet and explorer on Windows

Start all 4 Hybrid PQ validators plus the local Web Explorer & Demo Wallet (`http://127.0.0.1:8080`, JSON-RPC proxy at `http://127.0.0.1:8080/rpc`):

```powershell
.\scripts\start_testnet.ps1
```

Only share a disposable demo network with trusted testers. The optional `-Share` mode exposes a server-controlled demo wallet and faucet over a public tunnel. Anyone with the URL may be able to operate the demo. Never expose personal keys or a real ledger.

```powershell
.\scripts\start_testnet.ps1 -Share
```

Optional alternative tunnel providers (`localhostrun` or `cloudflare`):

```powershell
.\scripts\start_testnet.ps1 -Share -Provider localhostrun
.\scripts\start_testnet.ps1 -Share -Provider cloudflare
```

Build the local dev container once:

```powershell
docker build -f Dockerfile.dev -t centrium-dev .
```

Run checks inside the container without installing Rust or WSL locally:

```powershell
.\scripts\dev.ps1 cargo fmt --all -- --check
.\scripts\dev.ps1 cargo build --workspace --locked
.\scripts\dev.ps1 cargo test --workspace --locked
.\scripts\dev.ps1 cargo clippy --workspace --all-targets --locked -- -D warnings
.\scripts\dev.ps1 cargo deny --locked check
```

Run the 4-node local TCP cluster (`scripts/local_cluster.sh`) and full RPC/wallet E2E cluster (`scripts/e2e_cluster.sh`) inside the container:

```powershell
.\scripts\dev.ps1 bash ./scripts/local_cluster.sh --target-height 5
.\scripts\dev.ps1 bash ./scripts/e2e_cluster.sh
```

Run the fuzz targets (`cargo-fuzz` + nightly):

```powershell
.\scripts\dev.ps1 cargo +nightly fuzz run verify_chained '--' -max_total_time=1800 -max_len=16400 -rss_limit_mb=1024
.\scripts\dev.ps1 cargo +nightly fuzz run decode_tx '--' -max_total_time=1800 -max_len=25000 -rss_limit_mb=1024
.\scripts\dev.ps1 cargo +nightly fuzz run apply_tx '--' -max_total_time=1800 -max_len=25000 -rss_limit_mb=1024
```

## License

Choose either license.

- Apache License, Version 2.0 ([`LICENSE-APACHE`](./LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](./LICENSE-MIT))
