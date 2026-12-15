# Centrium L1 v0.1 Pinned Dependencies (`DEPS.md`)

The v0.1 baseline was checked on **2026-12-08**. The Frontier additions below refer to the lock files tested on **2026-12-15**.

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
| Consensus actors | `commonware-actor` | `2026.11.0` | 2026-11-20 | Actor `Feedback` trait (M5+) |
| Parallel strategy | `commonware-parallel` | `2026.11.0` | 2026-11-20 | `Sequential` verification strategy |
| P2P networking | `commonware-p2p` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Runtime | `commonware-runtime` | `2026.11.0` | 2026-11-20 | Deterministic sim & Tokio runtime |
| P2P encrypted stream | `commonware-stream` | `2026.11.0` | 2026-11-20 | `SakeCups` handshake & cipher |
| Canonical codecs | `commonware-codec` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Cryptography traits | `commonware-cryptography` | `2026.11.0` | 2026-11-20 | Coordinated version |
| Commonware utils | `commonware-utils` | `2026.11.0` | 2026-11-20 | `Set`, `Map`, channels, durations |
| Embedded storage | `redb` | `5.0.1` | 2026-12-02 | State and block persistence |
| Byte buffers | `bytes` | `1.12.1` | 2026-08-01 | Codec buffer trait (`commonware-codec`) |
| Async utilities | `futures` | `0.3.34` | 2026-09-14 | `select!` multiplexing in node loop |
| RNG traits | `rand_core` | `0.10.1` | 2026-09-01 | Commonware runtime RNG bound |
| JSON-RPC | `jsonrpsee` | `0.26.2` | 2026-11-18 | RPC server/client |
| Async runtime | `tokio` | `1.54.1` | 2026-10-21 | Async runtime |
| Structured logging | `tracing` | `0.1.44` | 2026-08-20 | Node/consensus observability |
| Log subscriber | `tracing-subscriber` | `0.3.23` | 2026-08-20 | CLI `RUST_LOG` formatting |
| Serialization | `serde` | `1.0.230` | See lock | Derive + core, replacing yanked 1.0.229 |
| JSON | `serde_json` | `1.0.157` | 2026-12-07 | KAT vectors & RPC payloads |
| Property testing | `proptest` | `1.12.0` | 2026-10-10 | `[dev-dependencies]` |

## Architectural Note for Milestone M5 (`blst` / `commonware-consensus 2026.11.0`)

`commonware-consensus 2026.11.0` unconditionally activates `commonware-cryptography/bls12381` (which pulls `blst ^0.3.16`), even when using Commonware's `ed25519` scheme (M5) or a custom post-quantum scheme (M6).

- **Resolution adopted (M5.1):** Keep `blst` strictly banned in `deny.toml` for all crates except the single unavoidable upstream wrapper `wrappers = ["commonware-cryptography"]`, and actively enforce **zero BLS12-381 / `blst` usage** inside all `centrium-*` crates via:
  1. GitHub Actions manifest check (`.github/workflows/ci.yml`), and
  2. Unit test `no_centrium_crate_uses_bls12381_or_blst` in `crates/centrium-consensus/src/lib.rs` scanning every crate manifest and non-test Rust source file.

## Frontier additions

| Layer | Component | Selected version | Use |
|---|---|---|---|
| Rust | `p256` / `ecdsa` | 0.14.0 / 0.17.1 | Low-S ECDSA row possession and BLE. Both lock files avoid yanked 0.17.0. [Upstream changelog](https://github.com/RustCrypto/signatures/blob/master/ecdsa/CHANGELOG.md) |
| Rust | `hmac` / `sha2` | 0.13.0 / 0.11.3 | Domain-separated edge openings, commitments and plan hashes |
| Rust | `crc32fast` | 1.5.0 | Accidental corruption detection only |
| RPC | `der` / `rustls-webpki` / `rustls-pki-types` | 0.8.3 / 0.103.17 / 1.16.0 | KeyDescription and certificate path validation |
| RPC | `reqwest` / `rustls` | 0.13.5 / 0.23.48 | HTTPS status list only. Uses the same ring provider as jsonrpsee. Revisit this provider at the next jsonrpsee upgrade |
| Host Android build | JDK / Gradle / AGP | 21 / 8.11.1 / 8.9.2 | JVM 17 bytecode, Android API 31 minimum, target 35 |
| Android | Kotlin / Compose BOM | 2.1.21 / 2025.05.01 | Native UI |
| Android | `bcprov-jdk15to18` | 1.87 | Lightweight API for Ed25519, ML-DSA-65 and SLH-DSA-SHA2-192s |
| Android | WorkManager | 2.10.1 | Reconciliation after network connectivity returns |

The Gradle wrapper JAR has SHA-256 `2db75c40782f5e8ba1fc278a5574bab070adccb2d21ca5a6e5ed840888448046`.
The wrapper configuration pins the [distribution checksum](https://gradle.org/release-checksums/).
The Android app uses platform providers for Keystore, AES-GCM, HMAC-SHA-256 and live P-256.
The public Android certificate corpus is described in [ATTESTATION](docs/ATTESTATION.md).
