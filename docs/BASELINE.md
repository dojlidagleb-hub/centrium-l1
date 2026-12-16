# Centrium L1 before Frontier

Snapshot taken on 15 December 2026 before any changes. The clean local checkout and [upstream HEAD](https://github.com/dojlidagleb-hub/centrium-l1/tree/c591d33f1063b0832fcbb81cdedc667872607cb3) both pointed to `c591d33`. That revision had 50 commits and 103 tracked files. `cargo build --workspace --locked` passed in the existing `centrium-dev` image with Rust 1.100.1.

## Follow a transaction

1. `centrium-rpc/src/wallet.rs` constructs a `Tx`. `centrium-types/src/tx.rs` encodes it with commonware-codec. The Wire v3.1.1 prehash covers version, domain, chain, algorithm, key fingerprint and length. Its outer integers are little-endian. The inner codec has its own rules. `AccountId` derives from the initial policy and survives rotation.
2. `centrium-crypto` applies Ed25519 with ZIP-215 verification and separate registration checks, then ML-DSA-65 over a digest including the first signature. The pair takes 3,373 bytes. Cold SLH-DSA-SHA2-192s uses 16,224 bytes. Heavy operations run on separate stacks. Tests include ACVP, Wycheproof, differential checks against aws-lc-rs and Wire fixtures.
3. `crx_sendTx` decodes exact bytes with a 64 KiB limit. The local `TxSubmitter` forwards them to `centrium-node/src/mempool.rs` and TxGossip. The pool indexes hashes and sender/nonce, tests quotas and state, and requires authentication before priority eviction. The base configuration limits entries to 4,096 total, 32 MiB and 16 per account. Pool admission alone moves no funds.
4. `centrium-consensus/src/builder.rs` sorts by sender, selects ready transactions and reserves at least 5% of gas and 128 KiB for Lane 0. A block has 10 million gas and 2 MiB of transaction space. `simplex_app.rs` overlays unfinalized base deltas for proposal, verification and certification. Finalization rechecks execution and saves state and block. `simplex_runner.rs` runs Commonware Simplex with hybrid votes, shuffled leaders, equivocation evidence and periodic SLH checkpoints. The validator stake model confers no authority to debit a mobile escrow.
5. `centrium-state/src/engine.rs` checks chain ID, minimum fee, nonce, sunset policy and signatures. Pending transfers mature before block transactions. Transfers to new recipients above max(1,000 CRX, 10% of balance) lock for a default 43,200 blocks. Freeze, CancelPending and cold operations use Lane 0. Base fees burn and the block author receives the remainder.
6. `overlay.rs` merges redb and deltas in key order. The root covers accounts, contacts, pending and meta. Adding escrow requires extending the original equality of locked amounts and Pending, while preserving total supply of 10¹⁸ base units. `BlockStore` and `StateStore` use different databases. Atomicity within one redb transaction cannot ensure cross-file atomicity on power loss.
7. Five original RPC methods retrieve an account, pending transfers, a block and finality data, or submit a signed transaction. The baseline lacks mobile account inclusion verification. The browser demo and local generator include reproducible development identities. Keep those out of user APKs.

## History and integration constraints

| Range | Existing capabilities | Required for Frontier |
|---|---|---|
| M0–M2, `3e48b29`…`1b0e126` | Cargo.lock, unsafe prohibition, cryptography, codecs | Separate tags, length bounds and shared vectors |
| M3–M4, `cec4397`…`2fac12a` | Memory execution, redb, supply checks, priorities | Include collateral in state transitions, pricing and admission |
| M5–M6, `7714c91`…`879369a` | Simulators, live TCP cluster, BFT, checkpoints | Keep HTTP, hardware time and Android-local properties outside consensus |
| M7, `1ed9ec1`…`436478f` | Gossip, CLI, JSON-RPC, end-to-end tests | Synchronize finalized plans, proofs and outcomes |
| M8–M8.7, `c8c156c`…`c591d33` | Determinism, fuzzing, CI, explorer, blocked-head eviction | No Android client existed. `testvectors/` described a handoff to a future team |

The baseline included mixed transaction tests, four-validator fault tests, three cargo-fuzz targets and a wallet script. Historical counters in the [core history](CORE.md) apply only to those codecs. The new rules require coordinated validators and a separate network. Local testing needs no public tunnel.
