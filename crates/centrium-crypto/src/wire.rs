#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use crate::error::CryptoError;
use crate::keys::PK_HASH_LEN;

/// Fixed Wire v3.1.1 prehash prefix (`"CENTRIUM-V3.1.1\0"`).
pub const PREHASH_PREFIX: &[u8; 16] = b"CENTRIUM-V3.1.1\0";

/// Fixed chained PQ digest prefix (`"CENTRIUM-CHAIN-PQ"`).
pub const CHAIN_PQ_PREFIX: &[u8; 17] = b"CENTRIUM-CHAIN-PQ";

/// Domain separation tags defined in Wire Spec v3.1.1 (Part B.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DomainTag {
    /// Transaction signature domain (`0x01`).
    Tx = 0x01,
    /// BFT consensus vote domain (`0x02`).
    BftVote = 0x02,
    /// SLH-DSA checkpoint domain (`0x03`).
    Checkpoint = 0x03,
    /// Block signature domain (`0x04`).
    Block = 0x04,
}

impl DomainTag {
    /// Returns the wire byte representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for DomainTag {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Tx),
            0x02 => Ok(Self::BftVote),
            0x03 => Ok(Self::Checkpoint),
            0x04 => Ok(Self::Block),
            other => Err(CryptoError::InvalidDomainTag(other)),
        }
    }
}

/// Signature algorithm identifiers defined in Wire Spec v3.1.1 (Part B.1).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlgId {
    /// Chained `Ed25519 (ZIP-215) + ML-DSA-65` (`0x01`).
    HybridEd25519MlDsa65 = 0x01,
    /// `SLH-DSA-SHA2-192s` (`0x02`).
    SlhDsaSha2_192s = 0x02,
}

impl AlgId {
    /// Returns the wire byte representation.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for AlgId {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::HybridEd25519MlDsa65),
            0x02 => Ok(Self::SlhDsaSha2_192s),
            other => Err(CryptoError::InvalidAlgId(other)),
        }
    }
}

/// Computes the Wire v3.1.1 64-byte prehash:
/// `SHA-512("CENTRIUM-V3.1.1\0" || domain_tag:u8 || chain_id:u64le || alg_id:u8 || pk_hash[32] || payload_len:u32le || payload)`.
pub fn prehash(
    domain: DomainTag,
    chain_id: u64,
    alg: AlgId,
    pk_hash: &[u8; PK_HASH_LEN],
    payload: &[u8],
) -> Result<[u8; 64], CryptoError> {
    let payload_len = u32::try_from(payload.len()).map_err(|_| CryptoError::PayloadTooLarge)?;
    let digest = Sha512::new()
        .chain_update(PREHASH_PREFIX)
        .chain_update([domain.as_u8()])
        .chain_update(chain_id.to_le_bytes())
        .chain_update([alg.as_u8()])
        .chain_update(pk_hash)
        .chain_update(payload_len.to_le_bytes())
        .chain_update(payload)
        .finalize();
    Ok(digest.into())
}

/// Computes the chained ML-DSA-65 message digest `M_pq`:
/// `SHA-512("CENTRIUM-CHAIN-PQ" || M' || sig_ed)`.
pub fn chain_pq_digest(m_prime: &[u8; 64], sig_ed: &[u8; 64]) -> [u8; 64] {
    Sha512::new()
        .chain_update(CHAIN_PQ_PREFIX)
        .chain_update(m_prime)
        .chain_update(sig_ed)
        .finalize()
        .into()
}
