# Changelog

## 0.4.0-testnet · 16 December 2026

- Ship a separately signed, non-debuggable Android 12+ APK. It can coexist with the debug lab wallet. Both editions have English UI, errors, inspection events and test assertions. The explorer, launcher and project documentation use English too.
- Try two public CFW1 snapshots of one plan without an account, network or Bluetooth permission. Inspect 16 test CRX locked at height 29 and payments of 7 + 4 with 5 refunded at height 149. Flip one Merkle proof bit in a copy and watch the real verifier reject it.
- Add the release build and lint to CI. Keep private signing material out of Gradle, the repository and hosted runners. See [Android](docs/ANDROID.md) for verification and field tests.
- Verify all 13 host-side Android tests including a four-validator integration. Check the signed APK on a clean API 35 emulator with no active network or Bluetooth grants.
- Repeat the interrupted two-hop exchange on three API 35 emulators. WorkManager settlement was observed after 6.33 seconds. Verify the [same payment at height 119](docs/benchmarks/frontier-04.json) in a separate offline Rust process.

## 0.3.0 · Portable receipts · 16 December 2026

- Add state inclusion proofs with O(log N) working memory. Test 8,385 leaf positions for tree sizes 1–129. Add `crx_getFrontierProof` with a state path, header and Simplex votes.
- Generate fresh validators per lab. Keep the public development faucet separate. Test non-overwrite and validator key independence.
- Verify Ed25519 and ML-DSA-65 votes, committee, block, path and accounting in Kotlin without network access. Stop all four validators and exercise 21 negative cases.
- Add a standalone receipt screen, import/export and committee pinning before a wallet's first plan. Repeat A → B → C on three emulators with one genesis pin, interruptions, duplicates and automatic settlement.
- Add `centrium-node verify-receipt` with order matching, height and stable credit IDs. Verify four public snapshots from two networks in Rust and Kotlin. Race eight processes against one SQLite checkout register in CI. Document [CFW1](docs/RECEIPTS.md), RPC trust and the shared register requirement.

## 0.2.0 · Offline Frontier · 15–16 December 2026

Based on `c591d33`. This is a consensus change for an isolated testnet.

### Design and proofs

- Record the six-crate [baseline](docs/BASELINE.md), [related work and constraints](docs/STATE_OF_THE_ART.md), two rounds of [review of three candidates](docs/DESIGN_REVIEW.md) and the [formal model and wire format](docs/WHITEPAPER.md) before implementation.
- Check seven statements in Lean 4.22.0 with warnings as errors. Cover compatible unions, exact reserve, irrevocable terminal payouts and conservation in the abstract model.
- Compute a maximizing recipient set independently in Rust and Kotlin. Check four shared examples, the growth criterion and the covering reduction on all covering 3 × 3 matrices. Display the maximizing set in the wallet.

### Rust L1

- Implement `centrium-frontier`, exact collateral, public commitment rows, compact paths and authenticated GATT messages. Compare 680 graph/weight pairs against independent enumeration including extensions.
- Sign each CFB1 row with its P-256 device key before account authorization. Maximum row size is 518 bytes. Add Lane 1 Open, Bind and Present, sponsor liability accounting, expiry at H, `crx_getFrontier` and mobile account creation from public proof of possession.
- Add advisory P-256 [attestation](docs/ATTESTATION.md) outside consensus. Check two archived Google chains and a separate online revocation list download.
- Reject bad account signatures and insufficient balances before path checks. Revalidate the mempool against plan changes and deadlines. Keep compatible payments through new edge disclosures. Test six state integration scenarios with real signatures and redb.
- Replace withdrawn ecdsa and serde resolutions in Cargo.lock. Check cargo-deny. Document cryptographic and Android dependencies.

### Android and interoperability

- Add [shared fixtures](test-vectors/centrium_protocol_vectors.json) for a plan, bindings, two hops, invoice, ACK, ATT frames, UUIDv8, registration proof and signed hybrid transaction.
- Add Gradle 8.11.1 wrapper verification, disabled backups and loopback-only cleartext development RPC. Implement the independent Kotlin reserve calculation, hybrid signing, edge openings and fragmentation.
- Persist encrypted journals with AES-GCM and atomic replacement. Test immutable CFM1 retries, crash after rename, conflicting recipients, duplicate detection, frozen final snapshots and isolation of damaged plan files.
- Register by proof of possession and sign Open, Bind and Present. Check the durable queue against observed edges and handle compacted receipts. Run four Rust processes in an isolated Docker network including a fork and root comparison at H = 64.
- Report individual P-256, AES and HMAC Keystore levels. Add optional issuance-time attestation, bounded Protocol Inspector logs, export and WorkManager reconnection.
- Implement advertising, scanning, GATT client/server, Read Blob, MTU-aware writes with responses, timeouts and retry of the same payment. Add Compose screens for wallet, plans, BLE and Protocol Inspector. Verify a debug APK with v2 signing.
- Exercise two API 35 emulators offline with interruption at MTU 23, retry at 517 and background submission. Repeat on A → B → C through Android netsim with duplicates. A 9 → 4 transfer refunds 5 test CRX.

### Evidence

- Add `frontier_wire` fuzzing for parsing, signatures, assembly and payouts. The initial 126-second run completed 361,358 executions and the later 241-second run completed 657,569 with no observed crash.
- Benchmark 1, 3 and 11 hops, a block with 36 hybrid-signed presentations, redb commit and six simultaneous expiries. Archive Android, Keystore and height 93 data and the [report and field protocol](docs/FINAL_REPORT.md).
- Add CI checks for Lean, shared vectors, the fuzz target, the four-node Kotlin integration, lint and two lab APK artifacts.
