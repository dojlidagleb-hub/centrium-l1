#![no_main]

use centrium_crypto::{
    AlgId, CHAINED_SIG_LEN, ChainedSignature, DomainTag, ED25519_PK_LEN, HybridPublicKey,
    MLDSA65_PK_LEN, PK_HASH_LEN, SLH_PK_LEN, SLH_SIG_LEN, SlhPublicKey, SlhSignature, prehash,
    validate_ed25519_registration_key, verify_chained, verify_slh,
};
use libfuzzer_sys::fuzz_target;

const HYBRID_PK_LEN: usize = ED25519_PK_LEN + MLDSA65_PK_LEN;

fuzz_target!(|data: &[u8]| {
    let _ = HybridPublicKey::from_bytes(data);
    let _ = ChainedSignature::from_bytes(data);
    let _ = SlhPublicKey::from_bytes(data);
    let _ = SlhSignature::from_bytes(data);

    if let Some((&tag_byte, rest)) = data.split_first() {
        let domain = DomainTag::try_from(tag_byte).unwrap_or(DomainTag::Tx);
        let alg = AlgId::try_from(tag_byte).unwrap_or(AlgId::HybridEd25519MlDsa65);
        let mut pk_hash = [0u8; PK_HASH_LEN];
        let copy_len = rest.len().min(PK_HASH_LEN);
        pk_hash[..copy_len].copy_from_slice(&rest[..copy_len]);
        let _ = prehash(domain, u64::from(tag_byte), alg, &pk_hash, rest);
    }

    if data.len() >= ED25519_PK_LEN {
        let mut pk_ed = [0u8; ED25519_PK_LEN];
        pk_ed.copy_from_slice(&data[..ED25519_PK_LEN]);
        let _ = validate_ed25519_registration_key(&pk_ed);
    }

    if data.len() >= HYBRID_PK_LEN + CHAINED_SIG_LEN + 64 {
        let (pk_bytes, rest) = data.split_at(HYBRID_PK_LEN);
        let (sig_bytes, rest) = rest.split_at(CHAINED_SIG_LEN);
        let mut m_prime = [0u8; 64];
        m_prime.copy_from_slice(&rest[..64]);

        if let (Ok(pk), Ok(sig)) = (
            HybridPublicKey::from_bytes(pk_bytes),
            ChainedSignature::from_bytes(sig_bytes),
        ) {
            let _ = verify_chained(&pk, &m_prime, &sig);
        }
    } else if data.len() >= 128 {
        let mut pk_bytes = vec![0u8; HYBRID_PK_LEN];
        let mut sig_bytes = vec![0u8; CHAINED_SIG_LEN];
        let mut m_prime = [0u8; 64];

        let pk_copy = data.len().min(HYBRID_PK_LEN);
        pk_bytes[..pk_copy].copy_from_slice(&data[..pk_copy]);
        let sig_copy = data.len().min(CHAINED_SIG_LEN);
        sig_bytes[..sig_copy].copy_from_slice(&data[..sig_copy]);
        m_prime.copy_from_slice(&data[..64]);

        if let (Ok(pk), Ok(sig)) = (
            HybridPublicKey::from_bytes(&pk_bytes),
            ChainedSignature::from_bytes(&sig_bytes),
        ) {
            let _ = verify_chained(&pk, &m_prime, &sig);
        }
    }

    if data.len() >= SLH_PK_LEN + SLH_SIG_LEN + 64 {
        let (pk_bytes, rest) = data.split_at(SLH_PK_LEN);
        let (sig_bytes, rest) = rest.split_at(SLH_SIG_LEN);
        let mut m_prime = [0u8; 64];
        m_prime.copy_from_slice(&rest[..64]);

        if let (Ok(pk), Ok(sig)) = (
            SlhPublicKey::from_bytes(pk_bytes),
            SlhSignature::from_bytes(sig_bytes),
        ) {
            let _ = verify_slh(&pk, &m_prime, &sig);
        }
    }
});
