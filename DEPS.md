# Centrium L1 v0.1 Pinned Dependencies (`DEPS.md`)

Verified against `crates.io` on **2026-12-08**.

## Toolchain & Tooling

| Component | Version | Notes |
|---|---|---|
| Rust toolchain (`rust-toolchain.toml`) | `1.100.1` | `clippy`, `rustfmt` (`edition = "2024"`, `MSRV = 1.100.1`) |
| Nightly toolchain (container only) | `nightly` | Minimal profile for `cargo-fuzz` in M1/M2/M8 |
| `cargo-deny` | `0.22.3` | Enforces `deny.toml` banlist, advisories, licenses, sources |
| `cargo-fuzz` | `0.13.2` | Fuzzing runner |

## Workspace Dependencies (Rule A.3)

| Purpose | Crate | Version | Last Updated (`crates.io`) | Notes |
|---|---|---|---|---|
| ML-DSA-65 (primary) | `ml-dsa` | `0.1.2` | 2026-10-31 | RustCrypto FIPS 204 |
| ML-DSA-65 (differential ref) | `aws-lc-rs` | `1.19.0` | 2026-10-28 | `[dev-dependencies]` only in `centrium-crypto` |
| Ed25519 (ZIP-215) | `ed25519-zebra` | `5.0.1` | 2026-12-01 | Single version in `Cargo.lock` |
| SLH-DSA-SHA2-192s | `slh-dsa` | `0.2.0` | 2026-12-03 | RustCrypto FIPS 205 |
| Hashing | `sha2` | `0.11.3` | 2026-11-30 | SHA-256 and SHA-512 only |
| OS CSPRNG | `getrandom` | `0.4.4` | 2026-12-02 | Transitive dep of `ml-dsa`; `sys_rng` feature |
| Secret zeroization | `zeroize` | `1.9.2` | 2026-11-28 | Transitive dep of `ml-dsa` / `ed25519-zebra` |
| Consensus | `commonware-consensus` | `2026.11.0` | 2026-11-20 | Coordinated version |
| P2P networking | `commonware-p2p` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Runtime | `commonware-runtime` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Canonical codecs | `commonware-codec` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Cryptography traits | `commonware-cryptography` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Embedded storage | `redb` | `5.0.1` | 2026-12-02 | State and block persistence |
| Byte buffers | `bytes` | `1.12.1` | 2026-08-01 | Codec buffer trait (`commonware-codec`) |
| JSON-RPC | `jsonrpsee` | `0.26.2` | 2026-11-18 | RPC server/client |
| Async runtime | `tokio` | `1.54.1` | 2026-10-21 | Async runtime |
| Serialization | `serde` | `1.0.229` | 2026-07-18 | Derive + core |
| JSON | `serde_json` | `1.0.157` | 2026-12-07 | KAT vectors & RPC payloads |
| Property testing | `proptest` | `1.12.0` | 2026-10-10 | `[dev-dependencies]` |

## Architectural Note for Milestone M5 (`blst` / `commonware-consensus 2026.11.0`)

During dependency verification on `2026-12-08`, `commonware-consensus 2026.11.0` was found to declare a non-optional dependency on `commonware-cryptography ^2026.11.0` with feature `bls12381`, which enables optional `blst ^0.3.16` inside `commonware-cryptography`. Meanwhile, `blst` is banned in `deny.toml` per Centrium hard constraints.

- **Impact on M0–M4:** None. `commonware-consensus` is not yet wired into any crate's `[dependencies]`, so `blst` is absent from `Cargo.lock` and `deny.toml` stays strict.
- **Decision required before M5:** Either patch/fork `commonware-consensus` to remove the `bls12381` feature flag on `commonware-cryptography`, or introduce an explicit documented exemption for the transitive unused `blst` edge while banning its usage in `centrium-*` crates.
