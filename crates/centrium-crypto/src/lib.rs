#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Cryptographic primitives, Wire v3.1.1 prehash, hybrid keys, and KAT vectors for Centrium L1.

pub mod error;
pub mod hybrid;
pub mod keys;
pub mod registration;
pub mod slh;
pub mod stack;
pub mod wire;

pub use error::CryptoError;
pub use hybrid::{
    ChainedSignature, HybridKeypair, HybridPublicKey, PreparedHybridPublicKey, verify_chained,
};
pub use keys::{
    CHAINED_SIG_LEN, ED25519_PK_LEN, ED25519_SIG_LEN, KeyEntry, KeyRef, MLDSA65_PK_LEN,
    MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, PK_HASH_LEN, PK_HASH_TAG_LEN, SLH_PK_LEN, SLH_SIG_LEN,
    pk_hash_hybrid, pk_hash_slh,
};
pub use registration::validate_ed25519_registration_key;
pub use slh::{SLH_SEED_PART_LEN, SlhKeypair, SlhPublicKey, SlhSignature, verify_slh};
pub use stack::PQ_WORKER_STACK_SIZE;
pub use wire::{AlgId, CHAIN_PQ_PREFIX, DomainTag, PREHASH_PREFIX, chain_pq_digest, prehash};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_and_wire_constants_match_crate_sizes() {
        assert_eq!(ED25519_PK_LEN, 32);
        assert_eq!(ED25519_SIG_LEN, 64);
        assert_eq!(MLDSA65_SEED_LEN, 32);
        assert_eq!(MLDSA65_PK_LEN, 1952);
        assert_eq!(MLDSA65_SIG_LEN, 3309);
        assert_eq!(CHAINED_SIG_LEN, 3373);
        assert_eq!(SLH_PK_LEN, 48);
        assert_eq!(SLH_SIG_LEN, 16_224);
    }

    #[test]
    fn prehash_domain_chain_alg_separation() {
        let pk_hash = [0x42u8; PK_HASH_LEN];
        let payload = b"centrium-tx-payload";

        let base = prehash(
            DomainTag::Tx,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            payload,
        )
        .expect("valid prehash");
        let diff_domain = prehash(
            DomainTag::BftVote,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            payload,
        )
        .expect("valid prehash");
        let diff_chain = prehash(
            DomainTag::Tx,
            2,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            payload,
        )
        .expect("valid prehash");
        let diff_alg = prehash(DomainTag::Tx, 1, AlgId::SlhDsaSha2_192s, &pk_hash, payload)
            .expect("valid prehash");
        let diff_payload = prehash(
            DomainTag::Tx,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            b"centrium-tx-payloae",
        )
        .expect("valid prehash");

        assert_ne!(base, diff_domain);
        assert_ne!(base, diff_chain);
        assert_ne!(base, diff_alg);
        assert_ne!(base, diff_payload);
    }

    #[test]
    fn key_entry_pk_hash_and_tag() {
        let entry = KeyEntry::Hybrid {
            pk_ed: [1u8; ED25519_PK_LEN],
            pk_mldsa: vec![2u8; MLDSA65_PK_LEN],
        };
        let hash = entry.pk_hash().expect("hybrid pk_hash");
        let tag = entry.pk_hash_tag().expect("hybrid pk_hash_tag");
        assert_eq!(&hash[..4], &tag);

        let slh = KeyEntry::SlhDsa {
            pk_slh: vec![3u8; SLH_PK_LEN],
        };
        assert_eq!(slh.alg_id(), AlgId::SlhDsaSha2_192s);
        assert!(slh.pk_hash().is_ok());

        let bad = KeyEntry::Hybrid {
            pk_ed: [1u8; ED25519_PK_LEN],
            pk_mldsa: vec![2u8; MLDSA65_PK_LEN - 1],
        };
        assert_eq!(bad.pk_hash(), Err(CryptoError::InvalidMlDsaPublicKey));
    }
}
