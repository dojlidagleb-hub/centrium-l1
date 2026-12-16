# Security Policy & Open Testnet Review

Centrium L1 (Frontier testnet) is an open-source post-quantum Layer-1 core undergoing public community review and adversarial testing. It has **not yet undergone an external formal cryptographic audit** and is not intended for mainnet value custody.

## Frontier testnet

Use an isolated chain with test-only funds. Frontier changes consensus rules
and needs a coordinated upgrade. Neither a production activation nor a state
migration is provided. The Lean results cover the mathematical accounting
model. The binaries and the assumptions linking a mobile device to observed
chain state have not been verified end to end by a proof assistant.

Treat device status and authorization separately. The Android wallet can pin a static
committee before the first plan. Positive plan reads then require signed
inclusion proofs. Authenticate the complete fingerprint independently and
never reuse the public development seeds for real decisions. The selected
RPC still supplies account state, fees and current height. A valid old
receipt may be replayed. Require a known plan, recipient and exact amount,
and use one durable order register for all cashiers. See [CFW1](docs/RECEIPTS.md). Its P-256 key,
HMAC key and wrapping key can have different security levels. The application
can use software-backed storage. The optional server check covers the P-256
key when issued. See [attestation policy](docs/ATTESTATION.md).
All builds are for test funds only. The GitHub testnet APK is a separate
non-debuggable package. Verify both the [APK and signing certificate](docs/ANDROID.md)
before installation. Lab builds allow instrumentation and debugging. Files, logs and
receipts can reveal accounts, amounts, device bindings and timing. Use disposable
test identities and redact private data before sharing reports.

A plan is public. Its sponsor can lose the full signed reserve plus fees,
including when an authorized device is copied. An outgoing payment may have
been observed even if no ACK returns. Never release a second item on a repeat.
Full coverage assumes the recipient keeps control of its outgoing permissions
and gets a valid proof included before the closing height. There is no
general guarantee against censorship, rollback of a local journal or missing
the deadline. Freezing a sponsor does not revoke already granted rights.
Keep registrations, logs, certificates and testnet key files out of public
issues. See [limits and test evidence](docs/FINAL_REPORT.md).

## Supported Versions

| Version | Status |
|---|---|
| `main` (`v0.1.x-testnet`) | Supported — actively maintained |
| `< v0.1.0-testnet` | Not supported |

## Reporting a Vulnerability

Please report security-sensitive bugs privately via **GitHub Security Advisories**:

- https://github.com/dojlidagleb-hub/centrium-l1/security/advisories/new

For non-sensitive testnet UX bugs, build issues, or reproducibility questions, feel free to open a public GitHub Issue.

When reporting a vulnerability, please include:
1. Component / crate affected (e.g., `centrium-crypto`, `centrium-state`, `centrium-consensus`, `centrium-node`, `centrium-rpc`).
2. Minimal reproduction steps, unit test, or malformed input payload.
3. Expected invariant vs. observed behavior.

## High-Priority Testnet Bug-Hunting Scope

> **Bounty notice:** This is a volunteer open-source testnet review with **$0 cash bounty budget** at v0.1. Valid security findings receive public credit in `SECURITY.md` and release notes (unless you prefer anonymity).

We especially welcome adversarial testing against:
- **Consensus safety / liveness:** state divergence across validators (`state_root` / `block_hash`), equivocation handling (`FaultProof`), `SLH-DSA` checkpoint/pruning bypasses, or `Lane 0` reserve violations.
- **Ledger & supply invariants:** breaking `Σbalance + Σlocked + burned + Σdeposits == TOTAL_SUPPLY`, bypassing the Undo Window (`Pending` / `CancelPending`), or circumventing `Freeze` / `Unfreeze` cooldowns.
- **Cryptography & wire parsing:** malleability, domain-separation collisions (`CENTRIUM-V3.1.1\0`), small-order / non-canonical Ed25519 registration bypasses, `ML-DSA-65` / `SLH-DSA-SHA2-192s` verification flaws, or `commonware-codec` panics/OOMs.
- **Mempool & RPC DoS:** memory exhaustion, unexecutable "zombie" transactions blocking sender nonces, or pre-signature CPU amplification.

## Out of Scope (v0.1)

- Local single-host explorer demo rate-limits (`tools/explorer/server.py`) when run intentionally without a trusted proxy.
- Features explicitly listed as unimplemented in the README's **Honest Scope Notice (v0.1 Core)** (e.g., KPI vesting, EIP-1559 fee market, 2-of-3 Blind Guardians, v0.2/v0.3 roadmap items).
