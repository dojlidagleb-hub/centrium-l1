# What the wallet knows about a key

The verifier in `centrium-rpc/src/attestation.rs` checks an Android statement about one P-256 key at creation. The client contacts a server it trusts. The response is diagnostic. Other BLE participants receive no portable certification from it and blocks contain no attestation result. The reserve calculation already allows a participant to copy all keys. Consensus has no dependency on Google, time zones, TLS or the phone clock.

## Creation flow

1. `crx_deviceChallenge []` returns 32 random bytes in hex. A single RPC process keeps at most 512 outstanding challenges in memory with a 300-second monotonic lifetime. Route both requests to the same instance behind a load balancer. Restart invalidates the challenges.
2. The client supplies these bytes to `setAttestationChallenge` while generating the Android Keystore pair. It signs `CFD1 || challenge[32] || public[65]` using SHA256withECDSA, normalizes s to the lower half of the order and writes r and s as two unsigned 32-byte big-endian numbers.
3. `crx_verifyDevice [{challenge_hex, device_hex, signature_hex, chain_hex}]` takes an uncompressed SEC1 P-256 point and a leaf-to-root list of 2–8 hex-encoded DER certificates, each at most 8,192 bytes. The challenge is consumed before proof verification. Success returns `level` in {`STRONGBOX`, `TEE`} with the same `device_hex` and `challenge_hex`. Rejection returns −32012. Regenerating a live key for a fresh challenge would prevent using the previous rows.
4. The service checks the request signature and [Google trust chain](https://developer.android.com/privacy-and-security/security-key-attestation). WebPKI verifies the path at server time, signatures, CA constraints and applicable extended key usage. All intermediates must appear in order. We omit the exception for expired legacy factory keys, reducing compatibility. The operator manages replacement of the pinned trust anchor.
5. The verifier permits [KeyDescription](https://source.android.com/docs/security/features/keystore/attestation) only on the directly attested leaf. Provisioning information, if present, belongs on the immediate issuer. It rejects extra descriptions, key or challenge mismatch, versions below Attestation 3 / Keymaster 4, software levels, inconsistent levels, an unlocked bootloader and any boot state other than Verified. The hardware-enforced list must include generated origin, EC, size 256, P-256, SIGN and SHA-256. No minimum patch date, package, APK signature, ownership, user authentication or device uniqueness is enforced.
6. Only after cryptographic verification does RPC retrieve the [Google certificate status list](https://android.googleapis.com/attestation/status). It uses HTTPS with system CAs, no redirects, a 12-second timeout and a 4 MiB bound. Cache lifetime is at most max(0, min(3600, max-age − Age)) seconds. All serials are rechecked. Any listed serial causes rejection. Failure to download or parse after cache expiry is an error. Publication of revocations can lag.
7. Operators need a reliable clock, rate limits on external RPC and TLS. Request exhaustion can affect diagnostic availability. A chain may reveal app and device configuration. Keep it out of the Inspector and public ledger.

## Trust anchor changes and fixtures

At release time compare the [published roots](https://android.googleapis.com/attestation/root) and [Google guidance](https://developer.android.com/privacy-and-security/security-key-attestation). `ROOTS` pins SHA-256 of DER SubjectPublicKeyInfo for the supported RSA and EC keys. `ANCHOR_DER` also pins the complete certificates including a previous RSA certificate for the same key in an archived chain. This prevents serial substitution before revocation checking. New roots require review of both lists, signature-algorithm support, a passing chain fixture and an RPC release. Never adopt network-supplied roots automatically.

**16 December 2026 compatibility check.** Both RSA and EC certificates in the live Google set matched the pinned certificate and key digests. The set also included `PQC Key Attestation CA1` with algorithm OID `2.16.840.1.101.3.4.3.19`. This P-256 attestation profile does not support that trust path. A device supplying only an unsupported chain must remain unverified. This restriction is independent of hybrid validator signatures.

The only material in `test-vectors/android` is public certificate data from [android/keyattestation](https://github.com/android/keyattestation/tree/32cdbd817c68e3a3d24066f679154633db088000) under [Apache License 2.0](../LICENSE-APACHE). The original files are [StrongBox, tegu](https://github.com/android/keyattestation/blob/32cdbd817c68e3a3d24066f679154633db088000/testdata/tegu/sdk36/SB_EC_2026_ROOT.pem) and [TEE, caiman](https://github.com/android/keyattestation/blob/32cdbd817c68e3a3d24066f679154633db088000/testdata/caiman/sdk36/TEE_EC_RKP.pem). Tests use a date inside validity, the sample challenge and local sets of revoked serials. They establish reproducibility only. Test live list retrieval separately.

```sh
cargo test -p centrium-rpc --lib attestation
cargo test -p centrium-rpc --lib google_live_status -- --ignored --nocapture
```

AES-GCM and HMAC levels come from local KeyInfo. Ed25519, ML-DSA-65 and SLH-DSA are generated in software. Encrypted storage and P-256 attestation cannot rule out access to process memory, file rollback or OS compromise after creation.
