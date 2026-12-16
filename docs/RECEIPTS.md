# Verify an L1 payout without a network connection

**Frontier · CFW1 · December 2026 testnet**

A participant brings a file from an already finalized block. A third party checks locally who received how much by that height. The same payment can appear in many certified blocks. A checkout register ties them to one credit.

The verifier needs an independently authenticated committee fingerprint. To produce a new receipt someone must reach a node after inclusion. Two phones can transfer a claim over BLE before that. A BLE acknowledgement establishes receipt of the path under honest execution. Payout requires timely inclusion before H.

## A one-minute check on Android

1. [Install the signed APK](ANDROID.md) on Android 12+. You can use **Verify sample receipt** in airplane mode or save [receipt.cfw](../test-vectors/cfw1/receipt.cfw) locally for manual import. No test package or wallet is required.
2. To check a file manually, disconnect, choose **Proof**, enter the **entire** demo network 17 fingerprint below and select the file.

```text
6bb20d46dc3f0d8d1f703cfe5dc6562c6e97dcfee8c3ea6e2c583e366c46b795
```

3. Expect block 149, three of four signatures, a closed plan, 7 and 4 test CRX paid to different accounts, 5 refunded, zero locked. The large figure sums all payouts. Check the row for your actual address.
4. Close the result and open [ready.cfw](../test-vectors/cfw1/ready.cfw) with the same pin. This valid earlier snapshot at height 29 has all 16 CRX locked and no payments.
5. Change one digit of the pin. Both files should fail. The built-in experiment also lets you flip one proof bit in a copy.

These paired examples demonstrate reproducibility. Obtain a trusted `genesis.json` independently of the presenter for your network. Run `python scripts/committee_pin.py genesis.json` and check the result with the operator. Two matching files from one untrusted source cannot establish the network's identity.

Pin the committee in a wallet **before** creating or importing its first plan for automatic verification of positive plan responses. The encrypted account stores this choice. Existing plans do not acquire verified status retroactively. A failed proof fetch never falls back to a plain plan response. See [lab setup](ANDROID.md).

### Replay the published three-device test

The [0.4 release](https://github.com/dojlidagleb-hub/centrium-l1/releases/tag/v0.4.0-testnet) also includes `gatt.cfw` and `gatt.json` from an independent four-validator run on network 1. The [test log](benchmarks/android-35-gatt.txt) records two interruptions, reconnects and duplicates with no active Android network. The first hop sent 154 bytes and the second 186. WorkManager settlement was observed 6.33 seconds after recipient reconnection in this single run.

The snapshot at height **119** is from later in the same run. Use this lab's own pin in **Proof** or run the offline Rust command below after building the workspace. The result should show a single 4 CRX credit, 5 CRX refunded and zero locked. The plan can remain open until H with zero collateral. The certificate authenticates the state at 119. The transport timeline comes from the log.

```sh
target/debug/centrium-node verify-receipt --proof gatt.cfw \
  --pin dee2af20cea43baa4523fcf8aabf76be288f193f195315758f3036722b6814e6 \
  --plan d132d4fdf0f28a4b5e76f00be8a4f2fa2ab48e997bb0de272864b0d500076dea \
  --recipient 92965d343621d9759e7d3a80732b717093ae851a010d6cd3041abebfa6b15f4c \
  --amount 4000000000 --min-height 68
```

## Offline checkout

With the local `centrium-dev` image and compiled binaries from [the build guide](ANDROID.md), run `.\scripts\demo_checkout.ps1` in PowerShell at the repository root. This uses a network-disabled read-only container with a temporary database. For Linux, use Python 3.10+ and a workspace build.

```sh
cargo build --workspace --locked
python3 scripts/merchant_demo.py target/debug/centrium-node
```

The [demo](../scripts/merchant_demo.py) races eight processes using blocks [101](../test-vectors/cfw1/block101.cfw) and [103](../test-vectors/cfw1/block103.cfw) from another network. Both attest the same 4 CRX credit. One process returned `accepted`, seven returned `duplicate` and a new process still returned `duplicate`. The check runs without a live network.

### Integrate a register

Use one persistent database per committee and account pair. Preconfigure trusted expectations. All amounts are integer base units, with 10⁹ units per CRX. This example only matches the two checkout samples.

```sh
NODE=target/debug/centrium-node
PIN=83e4f35843750015d64e8f1a02fc5d4487a999d5709d30adbc9046cd324ff301
PLAN=8ab5d18035d007a8cc004b1a7defcb9a447279945cdfd2979e31c461bad96cef
SHOP=6fe073a7307aace3db9df019361d261fffb5e93b621ec76ba6c8d8423d2901c4
python3 scripts/merchant.py --db shop.sqlite init --pin "$PIN" --recipient "$SHOP"
python3 scripts/merchant.py --db shop.sqlite expect --order sale-7 \
  --plan "$PLAN" --amount 4000000000 --min-height 100
python3 scripts/merchant.py --db shop.sqlite accept --order sale-7 \
  --proof test-vectors/cfw1/block101.cfw --node "$NODE"
python3 scripts/merchant.py --db shop.sqlite status --order sale-7
```

For a read-only check use the CLI directly.

```sh
"$NODE" verify-receipt --proof test-vectors/cfw1/block103.cfw --pin "$PIN" \
  --plan "$PLAN" --recipient "$SHOP" --amount 4000000000 --min-height 100
```

Without order parameters, inspection returns `matched_credit_id: null`. The register always supplies its local expectations. Match the order to the plan before delivering goods. Each account can be credited at most once per plan. A SQLite transaction combines `UPDATE ... WHERE credit IS NULL` with a unique credit field. Only `accepted` and exit 0 indicate a new entry for `accept`. Exit 3 means duplicate. After a crash between commit and response, read `status`. Never fulfill twice.

The stable ID is SHA-256 over ASCII `CRX-FRONTIER-CREDIT-1` followed by three 32-byte values, the committee pin, plan ID and recipient. It survives changes in block, quorum subset, route and order of presentation. A file digest changes across blocks.

**Scope.** One healthy database on one host catches duplicates. Separate tills, copies and rollback require additional coordination. Recording a row and physically handing over goods are separate events. A minimum height excludes some stale evidence. Even a newer block can show a previous payment. Use a new plan for each sale. The receipt says nothing about the presenter's identity or current balance.

## CFW1 encoding and trust model

The construction checks state against the root of an authenticated header. Compare the [IBC light client trust model](https://ibcprotocol.dev/docs/ibc-go/latest/light-clients/tendermint/overview). Centrium requires [Simplex Finalization](https://docs.rs/commonware-consensus/2026.11.0/commonware_consensus/simplex/struct.Engine.html). A Notarize vote is insufficient. The container links original Centrium votes, an existing redb state root and local CFS1 accounting. No extra vote, transaction or change to the root is required. We make no priority claim for portable receipts.

`crx_getFrontierProof` takes one 64-hex plan ID. Success returns the binary file in hexadecimal. A null result means the node found no record. There is no absence proof. Retry −32002 when the builder is busy or the direct certificate is temporarily unavailable. Code −32003 indicates an unsupported committee configuration.

The following fields occur in order. Container integers use big-endian encoding. Reject files above 700,000 bytes.

| Field | Bytes | Constraint |
|---|---:|---|
| Magic | 4 | ASCII CFW1 |
| Chain ID and member count n | 8 + 1 | 4 ≤ n ≤ 128 |
| Keys in Simplex member order | 1984n | Ed25519 and ML-DSA-65, sorted by transport key during formation |
| Header | 144 | Existing Centrium layout including height and state_root |
| View and parent | 16 | 0 ≤ parent < view, epoch 0 |
| Signature count q | 1 | n − floor((n−1)/3) ≤ q ≤ n |
| Votes | 3374q | Strictly increasing u8 index, Ed25519[64], ML-DSA-65[3309] |
| Plan record | 2 + L | CFS1 from meta, L ≤ 4708 |
| Depth and siblings | 1 + 33d | d ≤ 64, side 0 for right or 1 for left, then a 32-byte hash |
| End | 0 | Reject trailing bytes |

1. Compute SHA-256 over ASCII `CRX-COMMITTEE-1`, chain ID, n and the key array. Reject repeated components of either key type. Authenticate the committee in advance and keep its keys unique to the network. Fresh lab validators use OS randomness. The development faucet is public. Plain `init-testnet` without `--fresh-validators` uses known validator keys and cannot support a trust decision.
2. Hash the block under `CRX-BLK`. Reconstruct the Commonware Proposal from UInt(0), UInt(view), UInt(parent) and the 32-byte header hash. Prepend the LE32 length to the context `CENTRIUM-SIMPLEX-V01_FINALIZE` and append the Proposal. The Wire v3.1.1 prehash uses BftVote 0x02. Both signatures are mandatory.
3. Derive `cf1/live/` or `cf1/closed/` followed by the binary plan ID from CFS1. Under `CRX-STATE-LEAF` hash `meta`, key and value, each prefixed by its LE32 length. Prefix the digest with byte 00 and hash again. At each level apply SHA-256 to 01, left digest and right digest. Compare with the header root. Validate network, deadline, commitments, eligible edges, accounts, collateral and payouts.
4. Assuming Simplex safety, authentic committee selection, bounded faults, correct execution and secure signatures and hashes, substituting the leaf requires breaking the binding to the signed root. Reporting a false credit from a genuine CFS1 record would require a decoding or accounting error. Rust and Kotlin share [test files](../test-vectors/cfw1/vectors.json). This is a composition argument. The [Lean model](../formal/README.md) covers collateral. It does not verify CFW1 parsers or the checkout register.

Proof construction takes O(N) time in state leaves and O(log N) extra memory. A single redb snapshot suffices. The builder releases the node lock and limits scans to one per service. Public RPC needs rate limits and an indexed path structure. File size and verification time depend on committee size. The full certificate stays out of the small BLE payment.

RPC trust remains for committee provisioning, chain tip, availability, fees, nonce and balance. There is no committee rotation, subsequent epoch verification or protection against compromise of historical keys. Only positive plan responses are verified in pinned mode. A valid old certificate cannot prove freshness. Files expose accounts, amounts, relationships and live device bindings.

## Evidence from 0.3.0

[Local run data, sizes and APK hashes](benchmarks/cfw1.json) refer to 16 December. CFW1 leaves Frontier v1 consensus unchanged. Use the same revision across validators.

- `cargo build --workspace --locked` and `cargo test --workspace --locked` passed. The standard Rust run passed 117 of 118 tests with one ignored. That live `google_live_status` test passed separately with 1,881 entries. Both simulations finalized 10,000 blocks. Formatting, `cargo clippy --workspace --all-targets --locked -- -D warnings` and the `frontier_wire` build passed. No extended CFW1 fuzz campaign was run in that iteration.
- All 11 JVM tests, `lintDebug`, `assembleDebug` and `assembleDebugAndroidTest` passed. Lint reported seven available updates. Both debug packages passed v2 signature checks. The local bundle also contained stripped dev-profile Linux x86-64 executables. Four validators started inside the isolated container, agreed at block 3 and served the block hash over loopback.
- A JVM test and four native processes produced the 18,636-byte height-149 sample. The saved file was checked after the processes stopped. All 21 negative cases were rejected, including changes to header, keys, amount, signature or path, duplicate signer, wrong plan or committee, truncation and trailing bytes. A separate ephemeral committee closed a different plan at height 146.
- On a clean offline Android 15 installation the system file picker imported and exported block 149 without an account. Both files had SHA-256 `b041ed6018a0f35af292fe3b6d15e81d4a01fdb6cd601ca85c71117684f66d80`.
- A separate virtual BLE run on three AVDs exercised interrupted hops, retries and duplicates. C alone initially reconnected. Settlement of 4 CRX and a 5 CRX refund out of 9 were observed after 6.69 seconds. All four nodes agreed on the roots at block 70 with one transaction. Every emulator verified a 3-of-4 quorum.

| AVD role | Height | Bytes | p50 ms | p95 ms |
|---|---:|---:|---:|---:|
| A, sender | 72 | 19,152 | 8.292 | 14.556 |
| B, intermediary | 74 | 19,152 | 6.799 | 9.201 |
| C, recipient | 71 | 19,152 | 12.887 | 17.460 |

The table measures `Witness.verify` excluding RPC on Android 15 x86-64, two warm-ups and 21 trials per installation. All keys reported Software. Radio range, energy, TEE, StrongBox and physical performance need [field testing](ANDROID.md). That earlier build used a debug key. See the [0.4 run](benchmarks/frontier-04.json) for the separate release package.
