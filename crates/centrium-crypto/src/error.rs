#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use core::fmt;

/// Errors returned by Centrium Wire v3.1.1 cryptographic primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Payload exceeds the `u32::MAX` byte limit in the Wire v3.1.1 prehash.
    PayloadTooLarge,
    /// Unrecognized Wire v3.1.1 domain separation tag byte.
    InvalidDomainTag(u8),
    /// Unrecognized Wire v3.1.1 algorithm identifier byte.
    InvalidAlgId(u8),
    /// Ed25519 public key bytes cannot be decoded as a valid Curve25519 point.
    InvalidEd25519PublicKey,
    /// Ed25519 public key is a small-order (torsion) point, rejected at registration.
    SmallOrderEd25519Key,
    /// Ed25519 public key encoding is non-canonical (`y >= p`), rejected at registration.
    NonCanonicalEd25519Key,
    /// ML-DSA-65 public key has an invalid length or encoding.
    InvalidMlDsaPublicKey,
    /// SLH-DSA-SHA2-192s public key has an invalid length or encoding.
    InvalidSlhPublicKey,
    /// Ed25519 signature failed strict ZIP-215 verification.
    InvalidEd25519Signature,
    /// ML-DSA-65 signature failed verification or could not be decoded.
    InvalidMlDsaSignature,
    /// SLH-DSA-SHA2-192s signature failed verification or could not be decoded.
    InvalidSlhSignature,
    /// Signing failed internal key/post-sign verification.
    SigningFailed,
    /// Operating system CSPRNG failed to supply entropy.
    RngFailure,
    /// Dedicated >=2 MiB PQ worker thread failed to execute the task.
    WorkerFailure,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge => write!(f, "payload length exceeds u32::MAX"),
            Self::InvalidDomainTag(tag) => write!(f, "invalid domain tag: 0x{tag:02x}"),
            Self::InvalidAlgId(alg) => write!(f, "invalid algorithm id: 0x{alg:02x}"),
            Self::InvalidEd25519PublicKey => write!(f, "invalid Ed25519 public key"),
            Self::SmallOrderEd25519Key => write!(f, "small-order Ed25519 key rejected"),
            Self::NonCanonicalEd25519Key => write!(f, "non-canonical Ed25519 key rejected"),
            Self::InvalidMlDsaPublicKey => write!(f, "invalid ML-DSA-65 public key"),
            Self::InvalidSlhPublicKey => write!(f, "invalid SLH-DSA-SHA2-192s public key"),
            Self::InvalidEd25519Signature => write!(f, "invalid Ed25519 signature"),
            Self::InvalidMlDsaSignature => write!(f, "invalid ML-DSA-65 signature"),
            Self::InvalidSlhSignature => write!(f, "invalid SLH-DSA-SHA2-192s signature"),
            Self::SigningFailed => write!(f, "signing failed"),
            Self::RngFailure => write!(f, "OS CSPRNG failure"),
            Self::WorkerFailure => write!(f, "PQ worker thread failure"),
        }
    }
}

impl std::error::Error for CryptoError {}
