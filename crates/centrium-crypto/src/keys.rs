#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use core::mem::size_of;

use ed25519_zebra::{Signature as EdSignature, VerificationKeyBytes};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::error::CryptoError;
use crate::wire::AlgId;

/// Length of an Ed25519 public key in bytes (`32`).
pub const ED25519_PK_LEN: usize = size_of::<VerificationKeyBytes>();

/// Length of an Ed25519 signature in bytes (`64`).
pub const ED25519_SIG_LEN: usize = size_of::<EdSignature>();

/// Length of an ML-DSA-65 seed in bytes (`32`).
pub const MLDSA65_SEED_LEN: usize = size_of::<Seed>();

/// Length of a serialized ML-DSA-65 public key in bytes (`1952`).
pub const MLDSA65_PK_LEN: usize = size_of::<EncodedVerifyingKey<MlDsa65>>();

/// Length of a serialized ML-DSA-65 signature in bytes (`3309`).
pub const MLDSA65_SIG_LEN: usize = size_of::<EncodedSignature<MlDsa65>>();

/// Length of a chained `Ed25519 + ML-DSA-65` signature in bytes (`64 + 3309 = 3373`).
pub const CHAINED_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Length of a serialized `SLH-DSA-SHA2-192s` public key in bytes (`48`).
pub const SLH_PK_LEN: usize = 48;

/// Length of a serialized `SLH-DSA-SHA2-192s` signature in bytes (`16224`).
pub const SLH_SIG_LEN: usize = 16_224;

/// Length of `pk_hash` in bytes (`32`).
pub const PK_HASH_LEN: usize = 32;

/// Length of `pk_hash_tag` in bytes (`4`).
pub const PK_HASH_TAG_LEN: usize = 4;

/// Computes `pk_hash = SHA-512(0x01 || pk_ed || pk_mldsa)[..32]`.
pub fn pk_hash_hybrid(
    pk_ed: &[u8; ED25519_PK_LEN],
    pk_mldsa: &[u8],
) -> Result<[u8; PK_HASH_LEN], CryptoError> {
    if pk_mldsa.len() != MLDSA65_PK_LEN {
        return Err(CryptoError::InvalidMlDsaPublicKey);
    }
    let full: [u8; 64] = Sha512::new()
        .chain_update([AlgId::HybridEd25519MlDsa65.as_u8()])
        .chain_update(pk_ed)
        .chain_update(pk_mldsa)
        .finalize()
        .into();
    let mut out = [0u8; PK_HASH_LEN];
    out.copy_from_slice(&full[..PK_HASH_LEN]);
    Ok(out)
}

/// Computes `pk_hash = SHA-512(0x02 || pk_slh)[..32]`.
pub fn pk_hash_slh(pk_slh: &[u8]) -> Result<[u8; PK_HASH_LEN], CryptoError> {
    if pk_slh.len() != SLH_PK_LEN {
        return Err(CryptoError::InvalidSlhPublicKey);
    }
    let full: [u8; 64] = Sha512::new()
        .chain_update([AlgId::SlhDsaSha2_192s.as_u8()])
        .chain_update(pk_slh)
        .finalize()
        .into();
    let mut out = [0u8; PK_HASH_LEN];
    out.copy_from_slice(&full[..PK_HASH_LEN]);
    Ok(out)
}

/// Public key entry stored in an account policy or used inline in transactions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyEntry {
    /// Hybrid chained hot key (`alg_id = 0x01`).
    Hybrid {
        /// Ed25519 public key bytes (32 bytes).
        pk_ed: [u8; ED25519_PK_LEN],
        /// ML-DSA-65 verifying key bytes (1952 bytes).
        pk_mldsa: Vec<u8>,
    },
    /// SLH-DSA-SHA2-192s cold/recovery/checkpoint key (`alg_id = 0x02`).
    SlhDsa {
        /// SLH-DSA-SHA2-192s verifying key bytes (48 bytes).
        pk_slh: Vec<u8>,
    },
}

impl KeyEntry {
    /// Returns the Wire v3.1.1 algorithm identifier for this entry.
    pub const fn alg_id(&self) -> AlgId {
        match self {
            Self::Hybrid { .. } => AlgId::HybridEd25519MlDsa65,
            Self::SlhDsa { .. } => AlgId::SlhDsaSha2_192s,
        }
    }

    /// Validates that key byte vectors match the exact algorithm sizes.
    pub fn validate_lengths(&self) -> Result<(), CryptoError> {
        match self {
            Self::Hybrid { pk_mldsa, .. } => {
                if pk_mldsa.len() == MLDSA65_PK_LEN {
                    Ok(())
                } else {
                    Err(CryptoError::InvalidMlDsaPublicKey)
                }
            }
            Self::SlhDsa { pk_slh } => {
                if pk_slh.len() == SLH_PK_LEN {
                    Ok(())
                } else {
                    Err(CryptoError::InvalidSlhPublicKey)
                }
            }
        }
    }

    /// Computes the 32-byte `pk_hash` commitment over `(alg_id, raw_pk_bytes)`.
    pub fn pk_hash(&self) -> Result<[u8; PK_HASH_LEN], CryptoError> {
        match self {
            Self::Hybrid { pk_ed, pk_mldsa } => pk_hash_hybrid(pk_ed, pk_mldsa),
            Self::SlhDsa { pk_slh } => pk_hash_slh(pk_slh),
        }
    }

    /// Computes the 4-byte `pk_hash_tag` prefix used by `KeyRef::Id`.
    pub fn pk_hash_tag(&self) -> Result<[u8; PK_HASH_TAG_LEN], CryptoError> {
        let hash = self.pk_hash()?;
        let mut tag = [0u8; PK_HASH_TAG_LEN];
        tag.copy_from_slice(&hash[..PK_HASH_TAG_LEN]);
        Ok(tag)
    }
}

/// Key reference carried inside signed payloads (`Inline` or registered `Id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyRef {
    /// Full inline public key entry.
    Inline(KeyEntry),
    /// Reference to a previously finalized registered key ID with reorg tag protection.
    Id {
        /// Registry key identifier.
        pk_id: u32,
        /// First 4 bytes of `pk_hash` to detect registry index shifts across reorgs.
        pk_hash_tag: [u8; PK_HASH_TAG_LEN],
    },
}
