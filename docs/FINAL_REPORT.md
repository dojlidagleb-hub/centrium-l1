# Centrium Frontier · Research and test report

16 December 2026 · [Frontier 0.4 testnet](https://github.com/dojlidagleb-hub/centrium-l1/releases/tag/v0.4.0-testnet) · original core `c591d33`

**Observed outcome.** Three separate Android 15 installations transferred a claim A → B → C with no active network. Both hops survived an interruption and a duplicate exchange. Only C initially reconnected. Four Rust validators settled the payment. Out of 9 test CRX, C received 4 and the sponsor recovered 5. This used the Android Bluetooth stack over simulated radio. Physical phone tests remain open.

[Install and reproduce](ANDROID.md) · [Specification](WHITEPAPER.md) · [Formal model](../formal/README.md) · [Core baseline](BASELINE.md) · [Vectors](../test-vectors/README.md) · [Measurements](benchmarks/)

## Current release

The signed Android 12+ APK installs as `org.centrium.frontier.testnet`, version code 3. The public package and debug lab use separate stores. The English demo verifies historical test data in airplane mode without creating a wallet. [Check the file and signer](ANDROID.md#installation-and-verification).

| Evidence | Outcome |
|---|---|
| [Android 0.4 results](benchmarks/frontier-04.json) | 13 JVM tests passed including one with four native processes. Both debug and release lint checks reported no issues in the local offline build. The lab wallet, instrumentation package and non-debuggable release were built. |
| Signed APK, API 35 | On a clean emulator with airplane mode enabled, no active default network and no Bluetooth grants, the wallet verified block 149, verified the earlier block 29, rejected one changed Merkle proof bit, then verified the original again. |
| [Three-emulator trace](benchmarks/android-35-gatt.txt) | All ten radio phase reports show `noActiveNetwork=true`. Successful A → B and B → C retries at MTU 23 took 1,380 and 1,526 ms. Duplicate sessions at MTU 517 took 618 and 639 ms. These figures exclude preceding interrupted attempts. |
| Automatic settlement | The host observed payout after 6.33 s in this run. The first synchronized receipt at height 68 had `paid_mask=4` and zero locked. A separate offline Rust process checked a [later snapshot at height 119](RECEIPTS.md#replay-the-published-three-device-test). |
| CFW1 verification on A, B, C | 21 timed calls per AVD. For 19,152-byte files, median/p95 in ms were 7.140/10.007 for A, 7.402/12.611 for B and 10.127/15.332 for C. Every quorum was 3 of 4. |
| Checkout race | Eight concurrent processes offered proofs at heights 101 and 103 for one 4 CRX credit. One entry was accepted, seven duplicates were rejected and a repeat after restart was a duplicate. One shared SQLite store is required. |

[0.3 receipt tests](RECEIPTS.md#evidence-from-030) document the earlier 117 Rust passes, separate live status test, 11 JVM passes, negative cases and independent emulator runs. The [CI workflow](../.github/workflows/ci.yml) builds the unsigned release too. The release signer stays outside CI.

## 1. Result and limits of the research claim

Before going offline, a sponsor selects 2–12 accounts, allowed directions and an amount per position. Each participant can pass authorization onward along an allowed edge, relinquishing its own claim. All arrivals at one position yield at most one payment. L1 unions new witnessed edges with previous ones. Two actions that would conflict on an honest phone can both be recorded without selecting a winner by arrival order.

Consider two first recipients worth 9 and 7 CRX. Both can forward to the same shop for 4. A copied payer can create a simultaneous need for 9 and 7, so lock 16. After a path through the first recipient reaches the shop, the maximum drops to 7 + 4. The ledger pays the shop 4, refunds 5 and holds 7. A second path to the shop does not pay it twice. If instead the other recipient receives directly and never forwards, that recipient gets 7 at closure.

Let F denote presented edges, I their sources plus root, T reached vertices with no presented outgoing edge, and D the members of T with no permitted outgoing edge. For each internally root-reachable set S containing I, sum the weights of its direct external neighbors once each. Write C(I) for the maximum.

$$
\max_{F'\supseteq F} w(T(F'))=C(I),\qquad L_{\min}(F)=C(I)-w(D).
$$

The boundary of its source set bounds every continuation. Conversely, choose a maximizing S and present paths to each external neighbor without making any such neighbor a source. Equality assumes intermediaries can open the required authorizations and that presentations can arrive before H. Holding less leaves some continuation uncovered. Lost keys, unopenable commitments or insufficient time can make the reserve conservative.

The contribution is the exact connection between payout entitlement, conditional liability, irrevocable early payments and reserve release. [Section 2](WHITEPAPER.md#2-mathematical-core) gives a one-path growth test, a constructive explanation for the wallet and a set-cover reduction for the general problem.

**Priority remains unestablished.** The [review](STATE_OF_THE_ART.md) covers [OGP](https://github.com/caiomodesti/offline-guarantee-protocol), with a proportional allocation option under shortfall, [PayOff](https://arxiv.org/abs/2408.06956), with privacy, limits and secure-element failure analysis, and [directed leaf problems](https://www.cs.tau.ac.il/~nogaa/PDFS/maxleaf.pdf). We did not find the full combination of a preauthorized DAG with relinquishment, exact conditional liability under merging and early irrevocable payout in that sample. This limited search cannot establish uniqueness, patentability or acceptance for publication.

### Two rejected ideas

- **Secret extraction and insurance auction.** At k separate sales of v with only B available, aggregate shortfall is at least max(0, kv − B). Identifying a cheater cannot fund that difference. A lottery exposes honest recipients to nonpayment.
- **Local quorums.** Quorum intersection assumes known membership and available witnesses. Two disconnected phones may lack the witnesses. Arbitrary committee replacement loses guaranteed overlap. See both rounds of [design review](DESIGN_REVIEW.md).

## 2. Implementation

| Layer | Delivered |
|---|---|
| [Rust core](../crates/centrium-frontier/src) | DAG rules, exact reserve and maximizing payees, SHA-256 commitments, HMAC-SHA-256 openings, P-256 possession, canonical packets, ATT fragments and settlement |
| [Execution](../crates/centrium-state/src/engine/frontier.rs) | `0x20` Open, Bind, Present, inclusion of escrow in locked and supply invariants, early payouts, refunds, closure at the start of H, fees, gas, freeze, nonces and mempool rechecks |
| [RPC](../crates/centrium-rpc/src) | `crx_getFrontier`, `crx_getFrontierProof`, `crx_deviceChallenge`, `crx_verifyDevice`, existing `crx_sendTx` and faucet registration with verified public possession proof |
| [Wallet](../android/app/src/main/java/org/centrium/frontier) | Native Compose account, graph, handoff, proofs and Protocol Inspector. Android Keystore P-256, HMAC and AES, software Ed25519 + ML-DSA-65, AES-GCM persistence, atomic intent and receipt, durable queue and WorkManager |
| [Radio](../android/app/src/main/java/org/centrium/frontier/Radio.kt) | Advertising, scanning, GATT server/client, offset reads, writes with response, CRC32, signatures and bounded retries. After disconnect the same packet resumes from offset zero |
| [Device assessment](ATTESTATION.md) | Pinned supported roots, challenge, P-256 possession, verified boot and revocation checks. External HTTP stays outside consensus |
| [Offline evidence](RECEIPTS.md) | Rust and Kotlin check committee, hybrid Finalize votes, state path and plan accounting. The CLI can require an exact order. The checkout demo uses a stable credit ID |

The block rules require a coordinated validator revision and a fresh isolated chain. Publishing the code and APK does not launch a monetary network.

## 3. Reproducibility and earlier runs

### Formal results

[Frontier.lean](../formal/Frontier.lean) passed `lean -DwarningAsError=true formal/Frontier.lean` with Lean 4.22.0. Seven results cover valid least union, equivalence of budget conditions, exact irrevocability, minimum locked remainder and two balance identities. No `#print axioms` list contains `sorryAx`. The four graph results list no axioms. The three arithmetic results use `propext` and `Quot.sound`. The assumptions include the observation model, monotone weight and an optimum for statements about sums. The article supplies separate arguments for cryptography and recovery. Lean does not verify the Rust or Kotlin implementations.

### Initial 0.2 test campaign

| Check | Result for that revision |
|---|---|
| `cargo build`, `cargo test` and `cargo clippy -- -D warnings` | Passed. 113 Rust tests passed, zero failures, one network test ignored by default |
| `cargo test --locked -p centrium-rpc --lib google_live_status -- --ignored --nocapture` | Passed separately with 1,875 Google status records. Archived TEE and StrongBox chains used historical test time |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, formatting both manifests and `cargo deny --locked check` | Passed. cargo-deny reported multiple versions of some transitive dependencies |
| [Adversarial tests](../crates/centrium-frontier/tests), [node integration](../crates/centrium-node/tests/adversarial_frontier.rs) | Independent enumeration on 680 graph/weight combinations up to five vertices, 343 cover matrices × 8 conditions, proptest, cloning, conflict, reordering, replay, corrupted bytes, interruptions, timeouts and balances |
| [libFuzzer](../fuzz/fuzz_targets/frontier_wire.rs) | 657,569 executions in 241 s, up to 6,144 bytes, peak 429 MiB. No observed crash. Started with public vectors and prior corpus |
| `bash scripts/e2e_cluster.sh` | Four nodes agreed at height 20 after normal transfers, cancellation, freeze, unfreeze and rotation |
| [Kotlin and interoperability](benchmarks/android-build.json) | 10 of 10. Four protocol tests, five journal/frame tests and one native Rust cluster integration. Both implementations read the [same JSON](../test-vectors/centrium_protocol_vectors.json) |
| Gradle and CI definition | `testDebugUnitTest lintDebug assembleDebug assembleDebugAndroidTest` with `-PcentriumBin=/target/debug` passed. Lint reported seven available updates, no errors. Local actionlint 1.7.9 passed |

The [Rust summary](benchmarks/rust-tests.txt) includes the live status test. To repeat mutations with nightly and cargo-fuzz installed, run

```sh
python3 scripts/frontier_corpus.py
cargo +nightly fuzz run frontier_wire fuzz/corpus/frontier_wire -- -max_total_time=240 -max_len=6144 -timeout=10 -print_final_stats=1
```

### Two distinct end-to-end experiments

**Branching.** [MobileClusterTest](../android/app/src/clusterTest/java/org/centrium/frontier/MobileClusterTest.kt) used four JVM wallets with JCA keys, four native processes and signed transactions. This test passed fragments in memory through the codecs. One root authorized 0 → 1 → 3 and 0 → 2. A damaged record was detected while a valid neighboring plan was submitted. At height 64 all nodes agreed after closure. Of 16 CRX, the ledger paid 4 and 7, returned 5 and locked zero. The original test took 36.647 s including setup and block waits.

**Radio.** [OnDeviceTest](../android/app/src/androidTest/java/org/centrium/frontier/OnDeviceTest.kt) and the [driver](../scripts/android_pair.py) ran three API 35 x86-64 AVDs under WHPX, Android Emulator 37.3.10 with shared netsim. The app called Android BluetoothGatt and BluetoothGattServer. The host controlled launch and interruption and supplied public registration and plan IDs. The invoice, payment and ACK went through virtual BLE. Wi-Fi, cellular data and RPC reverses were absent during exchange. All ten phase reports showed `noActiveNetwork=true`. Apps reopened their journals between phases.

| Event in the initial campaign | Observation |
|---|---|
| Setup | Height 68, 9 CRX locked |
| A → B after interruption | 154 B, 13 writes at MTU 23, 1,402 ms to verified ACK in the successful session |
| Repeat on B | MTU 517, one write, prior ACK, 625 ms |
| B → C after interruption | 186 B, 16 writes at MTU 23, 1,543 ms |
| Repeat on C | MTU 517, one write, prior ACK, 639 ms |
| Before reconnection | Height 90, paid_mask=0, 9 CRX still locked |
| C reconnects first | Automatic submission observed after 2.19 s before manual sync. One transaction in block 93 |
| Reconciled | paid_mask=4, zero locked, 5 CRX refunded. Balances A, B, C ended at 5.999995, 9.999999 and 13.999998 CRX from initial 10 each |

The [historical trace](https://github.com/dojlidagleb-hub/centrium-l1/blob/d7409a18a0d401465bc68d49fc188c3946367cf7/docs/benchmarks/android-35-gatt.txt) redacts public IDs. [Four nodes](benchmarks/block-93.txt) agreed at height 93. Session times use each device's own monotonic clock and exclude prior failures. The 2.19 s observation used 0.5 s host polling with the Activity launched before reconnection. It is a single sample, with no delivery deadline guarantee. An earlier two-AVD 1 CRX direct trial also yielded one credit.

UI checks covered a partially released plan and saving **Log → Export .txt** via the system picker. The file had 39 event rows and one header. The in-memory log retains the latest 512 events. Durable proofs and intents live separately.

## 4. Bytes and performance

A path is $38+32h$ bytes and a payment is $122+32h$. Invoice size is 117, ACK size 100 and each fragment header 8 bytes.

| Hops | Path bytes | Payment bytes | Writes at MTU 23 / 247 / 517 | All ATT values at MTU 23 / 247 / 517, bytes |
|---:|---:|---:|---|---|
| 1 | 70 | 154 | 13 / 1 / 1 | 475 / 379 / 379 |
| 2 | 102 | 186 | 16 / 1 / 1 | 531 / 411 / 411 |
| 3 | 134 | 218 | 19 / 1 / 1 | 587 / 443 / 443 |
| 11 | 390 | 474 | 40 / 3 / 1 | 1011 / 715 / 699 |

The table excludes ATT control requests, advertising, discovery, retransmission and lower-layer packets. L1 pays the Ed25519 and ML-DSA-65 cost. A complete five-hop presentation transaction occupies 3,631 bytes.

The [Rust benchmark](benchmarks/frontier-linux-amd64.jsonl) ran a Linux x86-64 release build in Docker with four vCPUs on an AMD Ryzen 7 9800X3D. One block contained 36 presentations across six plans with six vertices each, 127,068 transaction bytes and 4,029,600 gas. Warm block verification p50/p95 was 36.89/43.06 ms. With redb commit on separate prepared copies it was 40.14/45.91 ms. A mean 41.32 ms per batch gives **871 presentations/s for this local operation**. It excludes network consensus, block waits, provisioning and competing users. Do not present it as network TPS. See the [method](WHITEPAPER.md#71-reproducible-measurements).

[Separate instrumented measurements](benchmarks/android-35-keystore.txt) used one AVD with software keys. After two warm-ups each operation ran 25 times except the hybrid operation with 12 trials.

| Android operation | p50 ms | p95 ms |
|---|---:|---:|
| P-256 in Keystore | 1.276 | 1.661 |
| HMAC in Keystore | 1.151 | 1.441 |
| Verify invoice and payment, one hop | 0.194 | 0.234 |
| Verify ACK | 0.083 | 0.170 |
| Sign and self-check hot transaction | 8.736 | 14.020 |
| Encrypted journal write and sync | 6.560 | 7.338 |

All tested AVDs reported `Software` for P-256, HMAC and AES. No live hardware attestation was established. Repeat with model and actual key levels on a physical device.

## 5. Distribution

Use the [signed 0.4 testnet APK](https://github.com/dojlidagleb-hub/centrium-l1/releases/download/v0.4.0-testnet/Centrium-Frontier-v0.4.0-testnet.apk) and [field guide](ANDROID.md). The older 0.2 lab package `org.centrium.frontier` had minSdk 31 and targetSdk 35. Both files below passed v2 signature checks with the same debug certificate. Their hashes describe **historical** artifacts only.

| Historical lab file | Bytes | SHA-256 |
|---|---:|---|
| `Centrium-Frontier-debug.apk` | 32,477,060 | `a2ca624c6c338bc06788cf652ed62557d850172ec1b0a0e0d86f1ec3f46d6bc5` |
| `Centrium-Frontier-androidTest.apk` | 854,998 | `737f67bb9f3483419d64bd2bb7be88931bb375dc97b3a3f98a5a5b171fe3da9a` |

Different debug keys or packaging order can change hashes. Git excludes APKs, private signing material, wallet data and faucet files. CI uploads two debug packages together. The release APK is signed separately. The four 0.4 release files were downloaded from GitHub and matched local SHA-256 values. The downloaded APK passed v3 signature and alignment checks.

## 6. Scope and outstanding risks

1. **Bounded transfers.** At most 11 hops, known participants and one position per account per plan. A star with k recipients of value v requires kv. A compromised intermediary can authorize multiple outcomes. A sponsor risks the entire signed reserve.
2. **Deadline and availability.** Payment requires timely inclusion, an authentic finalized snapshot, sufficient fee and an honest recipient that keeps its outgoing openings private. A missing registrant can stall the plan. The original 0.2 wallet trusted RPC. Pinned 0.3+ wallets verify positive Simplex plan proofs but still rely on RPC for tip, account balance, fees and availability.
3. **Hardware and operator.** Copies cannot exceed the L1 cap. Register rollback can cause duplicate physical delivery. Losing a phone may destroy a path. Even valid P-256 attestation cannot certify other keys, app, disk state or freedom from later compromise.
4. **Keys and privacy.** L1 uses hybrid signatures. P-256 and the supported X.509 chain are classical. Graph, denominations and presented edges are public. The discovery UUID is plan-linked. There is no application-layer BLE confidentiality. Hot and SLH-DSA keys are software keys wrapped by AES on the same phone. There is no independent Android cold backup, recovery interface or biometric authorization.
5. **Scale and operations.** Enumeration is exponential with a hard cap. Closed records accumulate. Study ledger growth, state-root cost, RPC availability and recovery between distinct base-node stores. Public source distribution is separate from deployment of a public value network. No live migration, independent audit or public monetary network trial has taken place.

### Physical field work still required

- Install on two dedicated phones, record models, versions and Keystore levels and compare with Google's chain check at real time. Try TEE and StrongBox where available.
- Prepare a 1 CRX plan. Check both snapshots, unplug USB and disable all networks except Bluetooth. Pay, interrupt at several points and retry. Record MTU and both roles. Require one persisted receipt and no duplicate credit.
- Restore one phone's internet. Measure WorkManager delay with screen on, battery saver and Doze. Compare interference, distances and reversed roles. Measure energy.
- With a third phone repeat 9 → 4 including a missed H. Reconcile balances, fees and journals using the [field criteria](ANDROID.md).

Until those tests and review are complete, treat this as a research testnet.
