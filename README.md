![Centrium L1 Banner](./docs/assets/banner.png)

# Centrium L1 (`$CRX`) — Post-Quantum Rust Layer-1 Core (`v0.1`)

[![CI](https://github.com/dojlidagleb-hub/centrium-l1/actions/workflows/ci.yml/badge.svg)](https://github.com/dojlidagleb-hub/centrium-l1/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MIT](https://img.shields.io/badge/license-Apache--2.0%20OR%20MIT-blue.svg)](#license)
[![Rust 1.100.1](https://img.shields.io/badge/rust-1.100.1-orange.svg)](./rust-toolchain.toml)
[![unsafe_code](https://img.shields.io/badge/unsafe__code-forbid-brightgreen.svg)](./Cargo.toml)
[![Release](https://img.shields.io/github/v/release/dojlidagleb-hub/centrium-l1?include_prereleases)](https://github.com/dojlidagleb-hub/centrium-l1/releases)

**Sovereign post-quantum Rust Layer-1 core (`centrium-l1`)** built on chained `Ed25519 + ML-DSA-65` signatures, `SLH-DSA-SHA2-192s` finality checkpoints & cold recovery, protocol-native Undo Windows, and `Lane 0` security preemption — with `#![forbid(unsafe_code)]`, zero BLS12-381, and zero EVM.

[Live Landing Page](https://dojlidagleb-hub.github.io/centrium-l1/) · [Releases](https://github.com/dojlidagleb-hub/centrium-l1/releases) · [Security & Bug Hunting](./SECURITY.md) · [Wire v3.1.1 Vectors](./testvectors/README.md)

## Frontier 0.3 · portable finality receipts

[Verify a sample offline](docs/RECEIPTS.md) · [Mobile setup](docs/ANDROID.md) ·
[Four public proof vectors](test-vectors/cfw1/vectors.json) · [Merchant demo](scripts/merchant_demo.py)

A third party with an independently authenticated committee fingerprint can
verify a plan on Android without creating an account, or run
`centrium-node verify-receipt` without a network. The merchant demo races eight
processes against two valid certificates for one credit. A shared SQLite
register accepts the matching order once. From a local Docker build on
Windows use `.\scripts\demo_checkout.ps1`.

## Frontier offline testnet

This branch adds an experimental consensus rule and a native Android 12+ wallet.
Use a fresh, isolated testnet with all validators on this revision. The existing
tagged releases and the web demo do not implement these operations. Do not
use production keys or funds.

The sponsor authorizes a bounded directed acyclic graph and escrows the exact
maximum joint payout under the full-copying model. A recipient can forward a
claim to a known next vertex while both devices are offline. Each additional
hop adds 32 bytes. Present a valid path before the closing block. A Bluetooth
receipt alone cannot guarantee inclusion. Holders who forward give up their
own claim. The participant graph is public. A pinned mobile wallet verifies plan inclusion and finality.
Account reads, fees and tip freshness still rely on the selected RPC. The BLE authentication layer uses P-256.

[Research](docs/STATE_OF_THE_ART.md) · [Design review](docs/DESIGN_REVIEW.md) ·
[Specification](docs/WHITEPAPER.md) · [Lean proofs](formal/README.md) ·
[Build, lab and field test](docs/ANDROID.md) · [Results](docs/FINAL_REPORT.md) ·
[Shared Rust and Kotlin vectors](test-vectors/README.md)

## Why Centrium L1?

- **Hybrid Post-Quantum Signatures (`Ed25519 ZIP-215 + ML-DSA-65`):** Every hot transaction and validator vote requires both classical and FIPS 204 ML-DSA-65 signatures bound via Wire v3.1.1 domain-separated prehash (`CENTRIUM-V3.1.1\0`) with `Verify-After-Sign` and small-order key rejection at registration.
- **Stateless Hash-Based Recovery & Checkpoints (`SLH-DSA-SHA2-192s`):** Cold recovery (`Unfreeze`, `RotateKey`, `MigrateToSelf`) and `2f+1` validator checkpoints (`3,600` blocks & epoch boundaries) rely on FIPS 205 hash-based signatures, independent of lattice assumptions.
- **Protocol-Native Anti-Drainer Defenses:** Non-contact transfers above `max(1000 CRX, 10% balance)` enter a `Pending` Undo Window (`CancelPending` before `release_h`), while `Freeze` / `CancelPending` run in `Lane 0` with `>= 5%` gas and `>= 128 KiB` reserved block capacity and O(1) mempool preemption over `Lane 1`.
- **Clean Systems Architecture:** Pure Rust 2024 workspace (`#![forbid(unsafe_code)]`), `commonware-consensus::simplex` BFT, `redb` deterministic state with Merkle `state_root`, and an explicit `deny.toml` banlist (no `pqcrypto-mldsa` per `RUSTSEC-2026-0586`, no BLS12-381, no DKG, no EVM).
- **Adversarially Tested:** `220M+` zero-crash `cargo-fuzz` runs across `decode_tx`, `verify_chained`, and `apply_tx`, NIST ACVP & Wycheproof KATs, `10,000`-message `ml-dsa` vs `aws-lc-rs` differential tests, and live 4-node cluster chaos/race tests.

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

## Try or Break the Local 4-Node Testnet

Spin up 4 live Hybrid PQ validators + the local Web Explorer & Demo Wallet (`http://127.0.0.1:8080`) with one command (see [Development Commands](#development-commands-via-docker-centrium-dev) for full options and Linux/Docker instructions):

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

## Current Status

- **Milestone M0 (Complete):** Reproducible Docker Rust `1.100.1` toolchain, 6-crate workspace scaffold, `deny.toml` banlist (including `pqcrypto-mldsa` per `RUSTSEC-2026-0586`, BLS12-381, DKG, and EVM crates), pinned `Cargo.lock`, `DEPS.md`, and GitHub Actions CI.
- **Milestone M1 (`centrium-crypto`, Complete):** Wire v3.1.1 prehash (`CENTRIUM-V3.1.1\0`), chained `Ed25519 (ZIP-215) + ML-DSA-65` (`ctx = ""`, Verify-After-Sign), `SLH-DSA-SHA2-192s`, dedicated `4 MiB` PQ worker pool, Ed25519 small-order/non-canonical registration guard, NIST ACVP & Wycheproof KAT tests, 10,000-message differential `ml-dsa` vs `aws-lc-rs` test, exported `testvectors/centrium_wire_v311.json`, and `verify_chained` fuzz target (10-minute run with 0 panics).
- **Milestone M2 (`centrium-types`, Complete):** `Hash32`, `AccountId`, `Lane`, `merkle_root`, `AccountPolicy`, `Account`, `Pending`, `Tx` / `TxKind` (all 7 `$CRX v3` kinds) / `TxSignature` / `SignedTx`, `BlockHeader`, and `Block` with bounded `commonware-codec 2026.11.0` serialization, `proptest` round-trip and garbage-byte suites, and `decode_tx` fuzz target (6M+ runs with 0 panics).
- **Milestone M3 (`centrium-state`, Complete):** Persistent `redb 5.0.1` ledger (`accounts`, `contacts`, `pending`, `meta`), binary SHA-256 Merkle `state_root`, 6-bucket genesis (`TOTAL_SUPPLY`), deterministic `$CRX v3` state machine (`begin_block`, `apply_tx`, `end_block`, `execute_block`) with Undo Window (`Pending`/`CancelPending`), `Freeze`/`Unfreeze` (SLH-DSA + 60-block cooldown), `RotateKey`, `sunset_algs` (`MigrateToSelf`), Lane ordering, scenario tests, 1,000-sequence supply-invariant `proptest`, and `apply_tx` fuzz target (454k+ runs with 0 panics).
- **Milestone M4 (`centrium-consensus` block builder + `centrium-node` mempool, Complete):** O(1) `(sender, nonce)` and `tx_hash` mempool deduplication before signature verification, `Ed25519 -> ML-DSA-65` ordered checks, per-sender/size limits, authenticated `Lane 0` preemption, deterministic `build_block` / `verify_block` enforcing `Lane 0` before `Lane 1` and reserving `>= 5%` gas and `>= 128 KiB` exclusively for `Lane 0`.
- **Milestone M5 (`centrium-consensus` Simplex Stage 1 + `centrium-node` P2P, Complete):** Pipelined unfinalized overlay execution (`begin_block_with_base` / `build_block_with_base`), persistent `redb` `BlockStore`, Simplex `Automaton`/`CertifiableAutomaton`/`Relay`/`Reporter` + generic `spawn_simplex_node` (Stage 1 on built-in `ed25519::Scheme`), deterministic 4-node simulator gate (`simplex_cluster_sim`: 10,000 blocks at `1,000 ms` avg virtual cadence with mixed `$CRX` txs + byte-for-byte identical `state_root`, 1-node-down liveness + rejoin catch-up, 2-nodes-down halt + recovery), and live 4-node TCP `centrium-node` cluster (`genesis.json` + `scripts/local_cluster.sh`).
- **Milestone M6 (`centrium-consensus` Hybrid PQ Stage 2 + `centrium-node`, Complete):** Wire v3.1.1 attributable `HybridVoteScheme` (`domain_tag = 0x02`, deterministic chained `Ed25519 + ML-DSA-65`, small-order key rejection at registration, `VoteGate` view-window -> `(view, voter, kind)` dedup -> `Ed25519` -> `ML-DSA-65` admission order, bounded verified-vote cache), `FisherYatesRoundRobin` (`optimistic_views = 0`, SHA-256 rejection sampling seeded by `(epoch, prev_epoch_finalized_hash)`), attributable `FaultProof` + `ValidatorStakeRegistry` (`14`-day `VALIDATOR_MIN_UNBOND_SECS` unbonding lock + double-vote slashing), `2f+1` `SLH-DSA-SHA2-192s` checkpoints (`3,600`-block cadence and epoch boundaries) + safe certificate pruning strictly `< last_slh_height - 1`, 5-test `simplex_hybrid_pq_sim` suite (10,000 blocks at `1,000 ms` avg virtual cadence, 1-node offline/rejoin, 2-node halt/recovery, live equivocation `FaultProof` -> 14d unbond slash, epoch-boundary checkpoint pruning), and live 4-node TCP Hybrid PQ `centrium-node` cluster.
- **Milestone M7 (`centrium-rpc` + `crx-wallet` + live E2E cluster, Complete):** `jsonrpsee 0.26.2` HTTP JSON-RPC server & client (`crx_sendTx`, `crx_getAccount`, `crx_getPending`, `crx_getBlock`, `crx_getFinality`), cross-node `TxGossip` (`BlockNetMsg::TxGossip`) over `BLOCK_CHANNEL`, `crx-wallet` CLI (`keygen`, `create-account`, `send`, `cancel`, `freeze`, `unfreeze`, `rotate`, `account`, `pending`, `block`, `finality`), RPC wired into `centrium-node` (`NodeConfig.rpc_addr`, `--rpc-addr`), and full live 4-node Hybrid PQ TCP E2E suite (`scripts/e2e_cluster.sh`) verifying account creation, instant contact transfers, non-contact Undo Window `Pending` + `CancelPending`, `Freeze` rejection + `SLH-DSA` `Unfreeze` + `RotateKey`, and byte-for-byte identical `block_hash`/`state_root` across all 4 nodes.
- **Milestone M8 (Zero-Bug Gate & `v0.1.0-testnet`, Complete):** Added 4-node 500-mixed-transaction determinism simulation (`hybrid_pq_determinism_4_nodes_500_mixed_txs_identical_state_root`), Android handoff documentation (`testvectors/README.md`), CI E2E cluster gate, 30-minute zero-crash fuzz campaigns (`decode_tx`, `verify_chained`, `apply_tx`), and full 15/15 Zero-Bug Gate sign-off for tag `v0.1.0-testnet`.

## Zero-Bug Gate (`v0.1.0-testnet`, 15 / 15)

| # | Gate Check | Verification Evidence |
|---|---|---|
| 1 | Wire v3.1.1 KAT + Wycheproof + ML-DSA-65 differential (`ml-dsa` vs `aws-lc-rs`) | `centrium-crypto`: `kat_vectors` (5 tests), `wire_v311_vectors`, `differential_10000_messages_ml_dsa_vs_aws_lc_rs` |
| 2 | ZIP-215 verification + small-order / non-canonical key rejection at registration | `centrium-crypto`: `genuine_keys_pass_registration_and_zip215_allows_small_order_verify`, `rejects_all_eight_small_order_and_non_canonical_keys_at_registration`, `single_ed25519_zebra_version_in_cargo_lock` |
| 3 | Domain separation & bit-flip sensitivity (`CENTRIUM-V3.1.1\0`, `domain_tag`, `chain_id`, `alg_id`) | `centrium-crypto`: `prehash_domain_chain_alg_separation`, `chained_roundtrip_and_512_bit_flip`, `slh_roundtrip_and_512_bit_flip` |
| 4 | Canonical `commonware-codec` round-trip & garbage-byte safety (`decode_tx` / `Block` / `Account`) | `centrium-types`: 11 unit tests + `codec_proptest` (`prop_roundtrip_*`, `prop_garbage_bytes_never_panic`) |
| 5 | `$CRX v3` supply invariant (`Σbalance + Σlocked + burned + Σdeposits == TOTAL_SUPPLY`) | `centrium-state`: `supply_invariant_proptest` (1,000 random sequences + SLH recovery) |
| 6 | Undo Window (`Pending`, `CancelPending` before release, maturation, cancel after release rejected) | `centrium-state`: `transfer_instant_adds_directed_contact_and_large_non_contact_creates_pending`, `pending_cancel_before_release_via_hot_and_guardians`, `pending_matures_at_release_and_cancel_after_release_rejected` + live `scripts/e2e_cluster.sh` |
| 7 | `Freeze`, SLH-DSA `Unfreeze`, and 60-block freeze cooldown | `centrium-state`: `frozen_account_cannot_transfer_and_unfreeze_requires_slh_with_cooldown` + live `scripts/e2e_cluster.sh` |
| 8 | Sunset algorithm migration mode (`MigrateToSelf` only allowed tx when hot alg in `sunset_algs`) | `centrium-state`: `sunset_algorithm_allows_only_migrate_to_self` |
| 9 | Strict `Lane 0` before `Lane 1`, `>= 5%` gas / `>= 128 KiB` reserve, zero-revert `Lane 0` | `centrium-consensus`: `block_builder` (5 integration tests) + `limits::tests` |
| 10 | O(1) pre-signature mempool dedup, `Ed25519 -> ML-DSA-65` order, state admission & zombie-tx pruning | `centrium-node`: `mempool_and_builder` (8 integration tests) |
| 11 | Hybrid PQ BFT quorum, attributable `FaultProof`, 14-day `VALIDATOR_MIN_UNBOND_SECS` slash | `centrium-consensus`: `unbond_lock_14_days_and_double_vote_slashing`, `fault_proof_captures_and_verifies_all_three_equivocation_types`, `hybrid_pq_double_vote_produces_fault_proof_and_slashes_14d_unbonding_stake` |
| 12 | `2f+1` `SLH-DSA` checkpoints (`3,600` blocks & epoch boundary) + safe pruning `< last_slh_height - 1` | `centrium-consensus`: `slh_checkpoint_trigger_and_quorum_verification`, `slh_checkpoint_safe_pruning_and_fault_proof_round_trip`, `slh_checkpoint_epoch_boundary_and_pruning_never_deletes_newer_than_checkpoint` |
| 13 | 4-node determinism across 500 mixed `$CRX` txs (distinct queue permutations, identical `state_root`) | `centrium-consensus`: `hybrid_pq_determinism_4_nodes_500_mixed_txs_identical_state_root` + live `scripts/local_cluster.sh` + `scripts/e2e_cluster.sh` |
| 14 | Banlist & dependency audit (`deny.toml`: `pqcrypto-mldsa`, BLS12-381, DKG, EVM) | `cargo deny --locked check` (`advisories ok, bans ok, licenses ok, sources ok`) + `no_centrium_crate_uses_bls12381_or_blst` |
| 15 | 30-minute `cargo-fuzz` runs (0 crashes, 0 panics, 0 artifacts) | `decode_tx`: 195,713,725 runs (1,801s); `verify_chained`: 1,992,795 runs (1,801s); `apply_tx`: 22,409,724 runs (1,801s) |

## Android Test Vectors

Cryptographic fixtures and Wire v3.1.1 domain-separation rules for the Android / Kotlin FFI client are published under [`testvectors/`](./testvectors/README.md), with canonical Wire v3.1.1 payloads in [`testvectors/centrium_wire_v311.json`](./testvectors/centrium_wire_v311.json).

## Honest Scope Notice (v0.1 Core)

Per the v0.1 build plan (Parts B.4 and D), the following features are **not implemented** in v0.1:

- KPI-gated team vesting (the 6 genesis buckets are plain accounts in v0.1; KPI vesting is planned for v0.2).
- EIP-1559 dynamic fee market and USDC gas fee payments (v0.1 uses a fixed `min_base_fee` in `$CRX` that is burned, plus proposer tips).
- Business accounts without transfer delay, 2-of-3 Blind Guardians recovery flows, and Android UniFFI E2E (v0.2).
- `OfflineVault` (Tier 3B / Tier 1), `MuleNet`, `FlowGuardEscrow` bridge, native DEX, `PQ-Attest`, `x402`, and shielded privacy pools (v0.3+).

## Development Commands (via Docker `centrium-dev`)

### Quickstart: One-Click Local Testnet + Web Explorer (Windows PowerShell)

Start all 4 Hybrid PQ validators plus the local Web Explorer & Demo Wallet (`http://127.0.0.1:8080`, JSON-RPC proxy at `http://127.0.0.1:8080/rpc`):

```powershell
.\scripts\start_testnet.ps1
```

To share your running testnet with external testers via a **free temporary public HTTPS link** (`Pinggy` over HTTPS port `443` — zero server cost, no account/card required, 60-min free sessions while your PC stays on, protected by demo faucet/wallet rate limits):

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
.\scripts\dev.ps1 cargo build --workspace
.\scripts\dev.ps1 cargo test --workspace
.\scripts\dev.ps1 cargo clippy --workspace --all-targets -- -D warnings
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

Dual-licensed under either of:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](./LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](./LICENSE-MIT))

at your option.
