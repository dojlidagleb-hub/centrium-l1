# Centrium Wire v3.1.1 Test Vectors for Android

This directory contains authoritative cryptographic test vectors for Android / Kotlin FFI clients (`v0.1.0-testnet`):

- [`centrium_wire_v311.json`](./centrium_wire_v311.json): End-to-end Centrium Wire v3.1.1 hybrid PQ vectors (`tx_v311`, `bft_vote_v311`, `checkpoint_v311`, `block_v311`).
- [`nist_acvp/`](./nist_acvp/): Unmodified NIST ACVP FIPS 204 (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`) JSON suites.
- [`wycheproof/`](./wycheproof/): Unmodified C2SP Wycheproof `ML-DSA-65` sign-seed and verification JSON suites (`mldsa_65_sign_seed_test.json`, `mldsa_65_verify_test.json`).
- [`SOURCES.md`](./SOURCES.md): Download provenance and SHA-256 checksums for all upstream vector files.

## Wire v3.1.1 Specification Summary

- **Prehash (`M'`, 64 bytes):**
  `SHA-512("CENTRIUM-V3.1.1\0" || domain_tag:u8 || chain_id:u64le || alg_id:u8 || pk_hash[32] || payload_len:u32le || payload)`
- **`pk_hash` (32 bytes):**
  - Hybrid `alg_id = 0x01`: `SHA-512(0x01 || pk_ed[32] || pk_mldsa[1952])[..32]`
  - Recovery `alg_id = 0x02`: `SHA-512(0x02 || pk_slh[48])[..32]`
- **Domain Tags (`domain_tag`):**
  - `0x01` = Transaction (`Tx`)
  - `0x02` = BFT Consensus Vote (`BftVote`)
  - `0x03` = SLH-DSA Checkpoint (`Checkpoint`)
  - `0x04` = Block (`Block`)
- **Chained Hybrid Signature (`alg_id = 0x01`, `3373` bytes):**
  1. `sig_ed = Ed25519.sign(M')` (`64` bytes, verified per ZIP-215).
  2. `M_pq = SHA-512("CENTRIUM-CHAIN-PQ" || M' || sig_ed)` (`64` bytes).
  3. `sig_pq = ML-DSA-65.sign(ctx="", M_pq)` (`3309` bytes, empty `ctx` always).
  4. `chained_sig = sig_ed[64] || sig_pq[3309]`.
  5. Verification order: Ed25519 **first**, ML-DSA-65 **second**. Both must pass.
- **Cold Recovery / Checkpoint Signature (`alg_id = 0x02`, `16224` bytes):**
  - `SLH-DSA-SHA2-192s` (`48`-byte public key, `16224`-byte signature) over `M'`.

## Regenerating / Verifying Vectors

```bash
cargo run -p centrium-crypto --example export_wire_v311 > testvectors/centrium_wire_v311.json
cargo test -p centrium-crypto --test wire_v311_vectors --test kat_vectors --locked
```
