# Centrium L1 (`$CRX`) — Core v0.1

Sovereign post-quantum Rust Layer-1 core workspace (`centrium-l1`).

## Workspace Layout (6 Crates)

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
- **Milestone M8 (Not yet implemented):** Final Zero-Bug Gate (`v0.1.0-testnet` tag) and 30-minute fuzz runs (`decode_tx`, `verify_chained`, `apply_tx`) are pending.

## Honest Scope Notice (v0.1 Core)

Per the v0.1 build plan (Parts B.4 and D), the following features are **not implemented** in v0.1:

- KPI-gated team vesting (the 6 genesis buckets are plain accounts in v0.1; KPI vesting is planned for v0.2).
- EIP-1559 dynamic fee market and USDC gas fee payments (v0.1 uses a fixed `min_base_fee` in `$CRX` that is burned, plus proposer tips).
- Business accounts without transfer delay, 2-of-3 Blind Guardians recovery flows, and Android UniFFI E2E (v0.2).
- `OfflineVault` (Tier 3B / Tier 1), `MuleNet`, `FlowGuardEscrow` bridge, native DEX, `PQ-Attest`, `x402`, and shielded privacy pools (v0.3+).

## Development Commands (via Docker `centrium-dev`)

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
.\scripts\dev.ps1 cargo +nightly fuzz run verify_chained '--' -max_total_time=600 -max_len=16400
.\scripts\dev.ps1 cargo +nightly fuzz run decode_tx '--' -max_total_time=60 -max_len=25000
.\scripts\dev.ps1 cargo +nightly fuzz run apply_tx '--' -max_total_time=30 -max_len=25000
```
