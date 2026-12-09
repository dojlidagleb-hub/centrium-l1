# Security Policy & Open Testnet Review

Centrium L1 (`v0.1.x-testnet`) is an open-source post-quantum Layer-1 core undergoing public community review and adversarial testing. It has **not yet undergone an external formal cryptographic audit** and is not intended for mainnet value custody.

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
