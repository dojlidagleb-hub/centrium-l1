# Centrium Frontier for Android

[Download the signed testnet APK](https://github.com/dojlidagleb-hub/centrium-l1/releases/download/v0.5.0-testnet/Centrium-Frontier-v0.5.0-testnet.apk) · [Release and checksums](https://github.com/dojlidagleb-hub/centrium-l1/releases/tag/v0.5.0-testnet) · [How receipts work](RECEIPTS.md)

**Android 12 or later. Test CRX have no monetary value.** The payer needs BLE Central. The receiver needs BLE Peripheral with advertising. Use a separate installation for each role. A third participant must cache the same plan before the offline interval.

## Online transfers in the development build

This section covers the 0.5.0-testnet release and current source build. Build the Android client and Rust nodes from the same checkout when testing against a local cluster. Use a disposable network and a registered, funded test account.

1. In **Wallet**, sync the account and tap **Send**. Paste the recipient's Centrium account ID or scan an account QR. A payment request tied to a Frontier order belongs in **Pay**. Sending a direct transfer will not settle that order.
2. Enter a positive amount with up to nine decimal places or choose **Max after fee**. Review the network, full recipient, amount, fee and total before confirming. The wallet checks the network, active key, fee, registration, spendable balance and nonce again during submission.
3. Open **Activity** and check the transaction hash. **Included** means the RPC server reports that exact signed transaction in a finalized block. It does not prove recipient credit. The regular L1 flow relies on the selected RPC server. It does not use a Frontier CFW1 receipt.
4. A transfer to a new recipient above the larger of 1,000 CRX and 10% of the sender's available balance enters the undo window. Check **Activity → Pending**. Only the sender can request **Cancel transfer**. The cancellation itself costs a fee and must enter a block strictly before the release height. An immediate transfer has no cancellation window.
5. On interruption, sync the existing operation. The encrypted outbox stores the signed bytes before submission. Frontier and ordinary transfers share this queue. Check the outcome before sending again. A missing pending entry alone cannot establish whether the funds were released or returned.

The wallet retains its last 100 ordinary outgoing submissions locally. The pending view comes from the node and includes outgoing holds independently of that limit. The merchant register retains up to 150 active order records. When it needs room, it saves the oldest fulfilled record and its order reference in encrypted files before removing the live entry. This protects against repeats on the same intact installation. It cannot recover records discarded by older builds or coordinate multiple cash registers.

The new read-only RPC method `crx_getTxHeight` accepts a single 64-digit transaction hash and returns the indexed finalized block height or `null`. The node indexes new blocks atomically with their storage. An upgraded database does not backfill historical blocks. A missing index entry is inconclusive. Use `scripts/cluster_test.ps1` to exercise mobile signing, inclusion, pending ownership, cancellation and balances against four local validators. Add `-Full` to include the Compose tests, Android lint and all APK builds. The script reuses the Gradle and Robolectric Maven caches in Docker volumes.

## Try it in airplane mode

1. Open **Centrium Frontier**. Select **Verify sample receipt**. No account, Bluetooth permission or connection is needed. The app checks a historical file against a built-in public test committee and plan ID.
2. Look for **11 CRX**, block **149**, **3 of 4** votes, two recipients and **5 CRX** refunded. Scroll to **See before payment** to verify block **29** of the same network with all 16 CRX locked.
3. Choose **Change one bit & verify**. The verifier rejects the modified Merkle proof. **See settlement** verifies the original file again. The experiment leaves your wallet settings unchanged.
4. To verify your own local file, close the result. In **Proof**, enter the committee fingerprint obtained through a separate authenticated channel and choose the file. Check the plan ID, payee, amount and block. A valid historical receipt can be stale or already used.

<img src="assets/android-demo.png" alt="Airplane mode entry point" width="225"> <img src="assets/android-receipt.png" alt="Receipt verified at block 149" width="225"> <img src="assets/android-tamper.png" alt="Tampered proof rejected" width="225">

## Installation and verification

Version `0.5.0-testnet`, version code 4, package `org.centrium.frontier.testnet`. This non-debuggable package has a separate data directory from the lab edition. It does not migrate old wallets. **Keep existing wallet data.** Clearing data or uninstalling can destroy access to keys and journals. Never override an unexpected signing identity.

```sh
sha256sum Centrium-Frontier-v0.5.0-testnet.apk
apksigner verify --verbose --print-certs Centrium-Frontier-v0.5.0-testnet.apk
```

| Check | Expected SHA-256 |
|---|---|
| APK bytes | `bd3e243a8211279e6a339625d815c1ff4ec7e82de8f184f04d613247179d8821` |
| Signing certificate | `6fae3baf968c1eaa9b366b844d67cc52da1690d83bb670140f316d95588bd7cf` |

Check the certificate against a previously trusted copy when updating. The digest distributed with a download detects corruption. It cannot independently authenticate a compromised distribution channel. See the Android [app signing guide](https://developer.android.com/studio/publish/app-signing) and [apksigner reference](https://developer.android.com/tools/apksigner).

### Build from source

Use JDK 21, Android SDK 35 and Build Tools 35.0.0 in `android/`. Windows users can substitute `.\gradlew.bat`.

```sh
./gradlew --no-daemon testDebugUnitTest lintDebug lintRelease assembleDebug assembleDebugAndroidTest assembleRelease
```

Outputs under `android/app/build/outputs/apk/`

| File | Purpose |
|---|---|
| `release/app-release-unsigned.apk` | Unsigned release build for independent signing |
| `debug/app-debug.apk` | Lab wallet `org.centrium.frontier` |
| `androidTest/debug/app-debug-androidTest.apk` | Instrumentation companion for the matching lab wallet only |

CI uploads the two debug packages as `Centrium-Frontier-testnet-debug`. Debug signers can differ across machines. For the Linux four-node JVM test build the workspace first with `cargo build --workspace --locked` and pass `-PcentriumBin=/absolute/path/to/target/debug` to Gradle. The test starts its own four loopback Rust processes.

The optional Windows maintainer script `scripts/sign_testnet.ps1` uses PowerShell 7.4+, Windows current-user DPAPI and a digest-pinned Android SDK image already present in Docker. Run it against a reviewed unsigned release. It checks the package, build flags, alignment and signature in a network-isolated container, writes to `artifacts/<version>/` and keeps the encrypted signing blob outside the tree. Only use `-Initialize` once when creating a **new** signing identity. Existing files are never replaced by initialization. A locally generated key cannot update the official distribution. Protect and back up the original Windows profile and signing identity separately. CI has no release key.

## Four-validator local network

Run from the repository root in PowerShell with Docker Desktop in Linux mode. Only `127.0.0.1:27700` is published on the host. Keep this RPC private. The disposable container contains four validators and a development faucet whose parameters are public.

```powershell
docker build -f Dockerfile.dev -t centrium-dev .
.\scripts\dev.ps1 cargo build --workspace --locked
$repo = (Get-Location).Path
docker run --rm -d --name centrium-frontier-lab `
  -p 127.0.0.1:27700:27700 `
  -v centrium_cargo_target:/target:ro -v "${repo}:/workspace:ro" `
  -w /workspace centrium-dev bash scripts/frontier_lab.sh
docker exec centrium-frontier-lab /target/debug/crx-wallet finality --rpc http://127.0.0.1:27700
```

Wait for `finalized_height` of at least 2. Linux users with prebuilt binaries can mount `"$PWD/target:/target:ro"` and `"$PWD:/workspace:ro"`. Keep this chain running for the entire experiment. `docker stop centrium-frontier-lab` removes it. A new genesis with the same chain ID starts a different history.

## Field test with two physical phones

### Prepare online

Each lab start generates a new validator set. Obtain and authenticate the public genesis from the operator's machine.

```powershell
New-Item -ItemType Directory -Force -Path ./artifacts | Out-Null
docker cp centrium-frontier-lab:/tmp/frontier-lab/genesis.json ./artifacts/lab-genesis.json
python scripts/committee_pin.py ./artifacts/lab-genesis.json
```

1. Record phone model, OS, patch level and charge. Check BLE visibility and advertising support. Select two dedicated phones with `adb devices -l`. Always specify `adb -s SERIAL`. Install the signed APK manually or with `adb -s SERIAL install Centrium-Frontier-v0.5.0-testnet.apk`. Grant Nearby devices permissions when requested.
2. On both phones, use `adb -s SERIAL reverse tcp:27700 tcp:27700`. Choose **Set up a wallet** and **Connect & create wallet** with `http://127.0.0.1:27700`. Trusted remote nodes require HTTPS. Compare P-256, HMAC and AES under **Key security** with the remote status. Software, unknown or missing attestation provides no hardware assurance. See [attestation scope](ATTESTATION.md).
3. **Before opening or importing any plan**, enter the host fingerprint under **Proof** and select **Pin for this wallet**. Match all 64 characters on both devices. This requires `crx_getFrontierProof`. Older wallets with plans can still check standalone files. Use clean test installations for a fresh chain.
4. Choose **Export registration .hex** under **Wallet** on each phone and save as two separate files. Only this public policy and proof of possession go to the host. Run the following for each account with the actual file and 64-character **My account** value.

```powershell
$registration = 'A.hex'
$account = 'REPLACE_WITH_ACCOUNT_ID'
docker cp $registration centrium-frontier-lab:/tmp/frontier-lab/public.hex
docker exec centrium-frontier-lab /target/debug/crx-wallet create-account `
  --rpc http://127.0.0.1:27700 --wallet /tmp/frontier-lab/faucet.json `
  --mobile-public /tmp/frontier-lab/public.hex --wait
docker exec centrium-frontier-lab /target/debug/crx-wallet send `
  --rpc http://127.0.0.1:27700 --wallet /tmp/frontier-lab/faucet.json `
  --to $account --amount 10000000000 --wait
```

5. Select **Sync** on both. Expect 10 test CRX each. On A, open **Plans → Create**, enter B's account, 1 CRX and 7,200 blocks of headroom. Review the account and fee before signing.
6. Send the plan ID to B. Use **Plans → By ID → Check & save**. Compare the **full** ID, accounts, amounts, directions and closing height H. Select **Bind my key** on each phone. Sync both to readiness. Verify 1 CRX locked. The sponsor must wait for closure before opening another plan, even with zero remaining reserve.

### Transfer offline and reconcile

7. On both devices remove `adb -s SERIAL reverse --remove tcp:27700`, unplug USB and disable Wi-Fi and mobile data. Exclude VPN, Ethernet and tethering. Keep Bluetooth enabled or turn it back on after enabling airplane mode. Keep both phones unlocked, foreground and offline throughout.
8. On B choose **Pay → Start receiving**. On A select B, check account and amount, and confirm. **Log** shows discovery, MTU, CFI1 read, signatures, fragments, persistence and ACK. Use **Export .txt** before restarting the process. Expect 13 payment writes at MTU 23 or one at 517. Record the actual MTU.
9. For interruption tests, stop mid-transfer or move out of range. Retry the same recipient. If B already recorded the packet, B returns an ACK again. Do not deliver goods twice. Missing ACK does not release A's outgoing slot. An ACK evidences a local write under honest implementation. Only L1 confirms payout.
10. Reconnect B first, restore the reverse for loopback and enable Android networking. WorkManager timing depends on the OS. Observe submission and the paid mask. Use **Sync** if delayed. Refresh A too. Expect `paid_mask=2`, `locked=0`, `refunded=0` and one credit for B. With only B presenting, balances after fees should be 8.999996 and 10.999998 CRX.
11. Record discovery, transfer and inclusion times, screen state, power settings, interruption, retries, heights and key levels. Use independent plans per trial. Report missed deadlines and nonpayment. Reverse roles, vary distance, try background operation and disconnect during submission. Measure energy under controlled loads on physical devices.

### Three participants

Fund C as above. Turn on **Multiple participants**. Use `1` for the root destinations and enter `<B account> 9 2` and `<C account> 4 -` as separate rows with full account IDs. Bind all three and refresh. Transfer A → B then B → C without intervening connectivity. B gives up its 9 CRX claim by forwarding. If C reconnects first and the two-hop path is included before H, C receives 4 CRX and A gets 5 back. If the second path is lost and only the first is included, B receives 9 at close. The two payments are alternatives.

## Instrumentation and repeatable BLE lab

For device timing install the two lab packages built together. The benchmark uses temporary keys and its own directory, then removes its own entries. Record the `frontier_*` fields, APK SHA-256 and device description.

```sh
adb -s SERIAL shell am instrument -w -e class 'org.centrium.frontier.OnDeviceTest#keystoreJournalAndHybridTiming' org.centrium.frontier.test/androidx.test.runner.AndroidJUnitRunner
```

For GATT use Python 3, adb, the running lab above and clean dedicated installations. Copy the debug and companion packages into `artifacts/` as `Centrium-Frontier-debug.apk` and `Centrium-Frontier-androidTest.apk`. Enable Bluetooth on all AVDs sharing Android [netsim](https://developer.android.com/studio/run/emulator-networking-advanced). Substitute actual serials. Never run on personal wallets.

```sh
python scripts/android_pair.py --sender emulator-5570 --receiver emulator-5572 --install artifacts --isolate-avds --interrupt --repeat --auto
```

Add `--via emulator-5574` for a fresh three-device run. `--install` refuses to replace existing installations. Without it the script expects both lab packages with permissions and never clears data. `--isolate-avds` temporarily disables Wi-Fi and data only on the selected emulators and restores their settings. `--interrupt` cuts the client after the first write response and retries at MTU 23. Part of the next frame may already be delivered. `--repeat` repeats the whole payment at the negotiated MTU.

`--auto` requires an observed L1 credit before manual sync. It opens the recipient app while Android networking is disabled and then restores networking. The USB reverse may already work independently of that network. Timing includes OS scheduling. Test sustained Doze separately.

After a radio failure, reuse an unpaid test plan with `--plan ID` and omit `--install`. Keep the same devices and order. On phones omit `--isolate-avds`, disable internet manually and use `--assert-offline` to check there is no active network during GATT. The script removes only its own RPC reverses.
