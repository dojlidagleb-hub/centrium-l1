#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use ed25519_zebra::{Signature as EdSignature, VerificationKey};

use crate::error::CryptoError;
use crate::keys::{ED25519_PK_LEN, KeyEntry};
use crate::slh::SlhPublicKey;

/// Canonical identity point `[1, 0, ..., 0]` used as `R = O, s = 0` to probe 8-torsion keys.
const PROBE_SIGNATURE_BYTES: [u8; 64] = {
    let mut bytes = [0u8; 64];
    bytes[0] = 1;
    bytes
};

const PROBE_MSG_A: &[u8] = b"CENTRIUM-SMALL-ORDER-PROBE-1";
const PROBE_MSG_B: &[u8] = b"CENTRIUM-SMALL-ORDER-PROBE-2";

/// Checks whether a 32-byte compressed Edwards Y coordinate encodes `y < 2^255 - 19`.
fn is_canonical_field_encoding(pk_ed: &[u8; ED25519_PK_LEN]) -> bool {
    let high_y_masked = pk_ed[31] & 0x7f;
    if high_y_masked != 0x7f {
        return true;
    }
    if pk_ed[1..31] != [0xff; 30] {
        return true;
    }
    pk_ed[0] < 0xed
}

/// Validates an Ed25519 public key strictly at registration (`CreateAccount`, `RotateKey`).
///
/// Per Wire Spec B.1:
/// - Verification itself uses ZIP-215 (`ed25519-zebra`) without rejecting non-canonical encodings.
/// - Registration rejects invalid curve points, non-canonical `y >= 2^255 - 19`, and all
///   small-order (torsion) points using `ed25519-zebra`'s ZIP-215 equation `[8][0]B = [8]O + [8][k]A`.
pub fn validate_ed25519_registration_key(pk_ed: &[u8; ED25519_PK_LEN]) -> Result<(), CryptoError> {
    if !is_canonical_field_encoding(pk_ed) {
        return Err(CryptoError::NonCanonicalEd25519Key);
    }

    let vk = VerificationKey::try_from(*pk_ed).map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
    let probe_sig = EdSignature::from(PROBE_SIGNATURE_BYTES);
    if vk.verify(&probe_sig, PROBE_MSG_A).is_ok() && vk.verify(&probe_sig, PROBE_MSG_B).is_ok() {
        return Err(CryptoError::SmallOrderEd25519Key);
    }

    Ok(())
}

impl KeyEntry {
    /// Validates a public key entry for account creation or key rotation (`CreateAccount`, `RotateKey`).
    pub fn validate_for_registration(&self) -> Result<(), CryptoError> {
        self.validate_lengths()?;
        match self {
            Self::Hybrid { pk_ed, .. } => validate_ed25519_registration_key(pk_ed),
            Self::SlhDsa { pk_slh } => {
                let _ = SlhPublicKey::from_bytes(pk_slh)?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::{HybridKeypair, HybridPublicKey, verify_chained};
    use crate::keys::ED25519_SIG_LEN;
    use crate::wire::{AlgId, DomainTag, prehash};
    use ed25519_zebra::SigningKey as EdSigningKey;

    /// All 8 canonical 8-torsion points on Curve25519 (RFC 8032 / ZIP-215).
    const CANONICAL_SMALL_ORDER_POINTS: [[u8; 32]; 8] = [
        // Order 1: identity (0, 1)
        [
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ],
        // Order 2: (0, -1)
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // Order 4 (positive x)
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ],
        // Order 4 (negative x)
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x80,
        ],
        // Order 8 (point 1)
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
        // Order 8 (point 2)
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        // Order 8 (point 3)
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        // Order 8 (point 4)
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x85,
        ],
    ];

    /// Non-canonical Curve25519 encodings (`y >= 2^255 - 19`, including small-order points).
    const NON_CANONICAL_POINTS: [[u8; 32]; 4] = [
        // y = p (2^255 - 19), sign = 0 -> (0, 0) order 4 non-canonical
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // y = p, sign = 1
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
        // y = p + 2 = 1 (mod p), identity non-canonical
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // y = 2^255 - 1 = 18 (mod p)
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];

    #[test]
    fn rejects_all_eight_small_order_and_non_canonical_keys_at_registration() {
        for (idx, pt) in CANONICAL_SMALL_ORDER_POINTS.iter().enumerate() {
            assert_eq!(
                validate_ed25519_registration_key(pt),
                Err(CryptoError::SmallOrderEd25519Key),
                "small-order point #{idx} was not rejected"
            );
        }

        // Non-canonical sign bit on identity `(0, 1)` with sign=1 is also small-order.
        let mut identity_neg_zero = CANONICAL_SMALL_ORDER_POINTS[0];
        identity_neg_zero[31] = 0x80;
        assert_eq!(
            validate_ed25519_registration_key(&identity_neg_zero),
            Err(CryptoError::SmallOrderEd25519Key)
        );

        for (idx, pt) in NON_CANONICAL_POINTS.iter().enumerate() {
            assert_eq!(
                validate_ed25519_registration_key(pt),
                Err(CryptoError::NonCanonicalEd25519Key),
                "non-canonical point #{idx} was not rejected"
            );
        }

        // y = 2 is not a valid Curve25519 Edwards point.
        let mut invalid_pt = [0u8; 32];
        invalid_pt[0] = 2;
        assert_eq!(
            validate_ed25519_registration_key(&invalid_pt),
            Err(CryptoError::InvalidEd25519PublicKey)
        );
    }

    #[test]
    fn genuine_keys_pass_registration_and_zip215_allows_small_order_verify() {
        for i in 1u8..=64 {
            let sk = EdSigningKey::from_bytes(&[i; 32]);
            let pk: [u8; 32] = sk.verification_key().into();
            assert_eq!(validate_ed25519_registration_key(&pk), Ok(()));
        }

        let kp = HybridKeypair::from_seeds([0x55u8; 32], [0x66u8; 32]).expect("from_seeds");
        assert_eq!(
            kp.public_key().to_key_entry().validate_for_registration(),
            Ok(())
        );

        // Verify ZIP-215 verification behavior for small-order points (per B.1: rejected only at
        // registration, while signature verification strictly follows ZIP-215).
        let pk_small = HybridPublicKey::new(
            CANONICAL_SMALL_ORDER_POINTS[0],
            kp.public_key().pk_mldsa().to_vec(),
        )
        .expect("pk");
        let pk_hash = pk_small.pk_hash().expect("pk_hash");
        let m_prime = prehash(
            DomainTag::Tx,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            b"zip215-check",
        )
        .expect("prehash");

        // `R = identity`, `s = 0` satisfies `[8][0]B = [8]R + [8][k]A` under ZIP-215,
        // so Ed25519 passes and verification proceeds to ML-DSA-65 (which rejects the dummy sig_pq).
        let mut sig_ed = [0u8; ED25519_SIG_LEN];
        sig_ed[0] = 1;
        let bad_pq_sig =
            crate::hybrid::ChainedSignature::new(sig_ed, vec![0u8; crate::MLDSA65_SIG_LEN])
                .expect("sig");
        assert_eq!(
            verify_chained(&pk_small, &m_prime, &bad_pq_sig),
            Err(CryptoError::InvalidMlDsaSignature)
        );
    }

    #[test]
    fn single_ed25519_zebra_version_in_cargo_lock() {
        let lock_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
        let lock_contents = std::fs::read_to_string(lock_path).expect("read Cargo.lock");
        let count = lock_contents
            .lines()
            .filter(|line| line.trim() == "name = \"ed25519-zebra\"")
            .count();
        assert_eq!(
            count, 1,
            "Rule A.3 requires exactly one ed25519-zebra version in Cargo.lock"
        );
    }
}
