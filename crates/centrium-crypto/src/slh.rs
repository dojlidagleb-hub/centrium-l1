#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use core::fmt;

use serde::{Deserialize, Serialize};
use slh_dsa::{
    Sha2_192s, Signature as SlhDsaSignature, SigningKey as SlhSigningKey,
    VerifyingKey as SlhVerifyingKey,
};
use zeroize::Zeroizing;

use crate::error::CryptoError;
use crate::keys::{KeyEntry, PK_HASH_LEN, SLH_PK_LEN, SLH_SIG_LEN, pk_hash_slh};
use crate::stack::run_on_pq_stack;

/// Seed component length in bytes (`24`) for `SLH-DSA-SHA2-192s` (`N = 24`).
pub const SLH_SEED_PART_LEN: usize = 24;

/// `SLH-DSA-SHA2-192s` public key (`alg_id = 0x02`, 48 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlhPublicKey(#[serde(with = "serde_slh_pk")] [u8; SLH_PK_LEN]);

mod serde_slh_pk {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::SLH_PK_LEN;

    pub(super) fn serialize<S>(bytes: &[u8; SLH_PK_LEN], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D>(d: D) -> Result<[u8; SLH_PK_LEN], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = Vec::<u8>::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"48 bytes"))
    }
}

impl SlhPublicKey {
    /// Parses a 48-byte `SLH-DSA-SHA2-192s` public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; SLH_PK_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSlhPublicKey)?;
        Ok(Self(arr))
    }

    /// Returns the raw 48-byte verifying key slice.
    pub const fn as_bytes(&self) -> &[u8; SLH_PK_LEN] {
        &self.0
    }

    /// Computes `SHA-512(0x02 || pk_slh)[..32]`.
    pub fn pk_hash(&self) -> Result<[u8; PK_HASH_LEN], CryptoError> {
        pk_hash_slh(&self.0)
    }

    /// Converts into a [`KeyEntry::SlhDsa`].
    pub fn to_key_entry(&self) -> KeyEntry {
        KeyEntry::SlhDsa {
            pk_slh: self.0.to_vec(),
        }
    }
}

impl TryFrom<&KeyEntry> for SlhPublicKey {
    type Error = CryptoError;

    fn try_from(entry: &KeyEntry) -> Result<Self, Self::Error> {
        match entry {
            KeyEntry::SlhDsa { pk_slh } => Self::from_bytes(pk_slh),
            KeyEntry::Hybrid { .. } => Err(CryptoError::InvalidAlgId(entry.alg_id().as_u8())),
        }
    }
}

/// Serialized `SLH-DSA-SHA2-192s` signature (16,224 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SlhSignature(Vec<u8>);

impl SlhSignature {
    /// Parses a 16,224-byte `SLH-DSA-SHA2-192s` signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != SLH_SIG_LEN {
            return Err(CryptoError::InvalidSlhSignature);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// Returns the serialized signature bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper and returns the underlying byte vector.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// `SLH-DSA-SHA2-192s` keypair used for recovery (`PQ-Savior`) and checkpoints (`alg_id = 0x02`).
pub struct SlhKeypair {
    sk_seed: Zeroizing<[u8; SLH_SEED_PART_LEN]>,
    sk_prf: Zeroizing<[u8; SLH_SEED_PART_LEN]>,
    pk_seed: Zeroizing<[u8; SLH_SEED_PART_LEN]>,
    public_key: SlhPublicKey,
}

impl fmt::Debug for SlhKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlhKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl SlhKeypair {
    /// Generates a fresh `SLH-DSA-SHA2-192s` keypair from OS entropy (`getrandom`).
    pub fn generate() -> Result<Self, CryptoError> {
        let mut sk_seed = Zeroizing::new([0u8; SLH_SEED_PART_LEN]);
        let mut sk_prf = Zeroizing::new([0u8; SLH_SEED_PART_LEN]);
        let mut pk_seed = Zeroizing::new([0u8; SLH_SEED_PART_LEN]);
        getrandom::fill(&mut *sk_seed).map_err(|_| CryptoError::RngFailure)?;
        getrandom::fill(&mut *sk_prf).map_err(|_| CryptoError::RngFailure)?;
        getrandom::fill(&mut *pk_seed).map_err(|_| CryptoError::RngFailure)?;
        Self::from_seeds(*sk_seed, *sk_prf, *pk_seed)
    }

    /// Deterministically constructs an `SLH-DSA-SHA2-192s` keypair from three 24-byte seeds.
    pub fn from_seeds(
        sk_seed: [u8; SLH_SEED_PART_LEN],
        sk_prf: [u8; SLH_SEED_PART_LEN],
        pk_seed: [u8; SLH_SEED_PART_LEN],
    ) -> Result<Self, CryptoError> {
        let sk_seed_z = Zeroizing::new(sk_seed);
        let sk_prf_z = Zeroizing::new(sk_prf);
        let pk_seed_z = Zeroizing::new(pk_seed);

        let sk_seed_worker = Zeroizing::new(sk_seed);
        let sk_prf_worker = Zeroizing::new(sk_prf);
        let pk_seed_worker = Zeroizing::new(pk_seed);

        let vk_bytes = run_on_pq_stack(move || {
            let sk = SlhSigningKey::<Sha2_192s>::slh_keygen_internal(
                &*sk_seed_worker,
                &*sk_prf_worker,
                &*pk_seed_worker,
            );
            let vk: &SlhVerifyingKey<Sha2_192s> = sk.as_ref();
            vk.to_vec()
        })?;

        let public_key = SlhPublicKey::from_bytes(&vk_bytes)?;
        Ok(Self {
            sk_seed: sk_seed_z,
            sk_prf: sk_prf_z,
            pk_seed: pk_seed_z,
            public_key,
        })
    }

    /// Returns the public key for this SLH-DSA keypair.
    pub const fn public_key(&self) -> &SlhPublicKey {
        &self.public_key
    }

    /// Produces a hedged `SLH-DSA-SHA2-192s` signature (`ctx = ""`) over `M'` with Verify-After-Sign.
    pub fn sign(&self, m_prime: &[u8; 64]) -> Result<SlhSignature, CryptoError> {
        let mut opt_rand = Zeroizing::new([0u8; SLH_SEED_PART_LEN]);
        getrandom::fill(&mut *opt_rand).map_err(|_| CryptoError::RngFailure)?;
        self.sign_inner(m_prime, Some(*opt_rand))
    }

    /// Produces a deterministic `SLH-DSA-SHA2-192s` signature (`ctx = ""`) for KAT generation.
    pub fn sign_deterministic(&self, m_prime: &[u8; 64]) -> Result<SlhSignature, CryptoError> {
        self.sign_inner(m_prime, None)
    }

    fn sign_inner(
        &self,
        m_prime: &[u8; 64],
        opt_rand: Option<[u8; SLH_SEED_PART_LEN]>,
    ) -> Result<SlhSignature, CryptoError> {
        let sk_seed = Zeroizing::new(*self.sk_seed);
        let sk_prf = Zeroizing::new(*self.sk_prf);
        let pk_seed = Zeroizing::new(*self.pk_seed);
        let opt_rand = opt_rand.map(Zeroizing::new);
        let msg = *m_prime;

        let sig_bytes = run_on_pq_stack(move || -> Result<Vec<u8>, CryptoError> {
            let sk =
                SlhSigningKey::<Sha2_192s>::slh_keygen_internal(&*sk_seed, &*sk_prf, &*pk_seed);
            let rand_slice = opt_rand.as_ref().map(|r| r.as_slice());
            let sig = sk
                .try_sign_with_context(&msg, &[], rand_slice)
                .map_err(|_| CryptoError::SigningFailed)?;
            Ok(sig.to_vec())
        })??;

        let sig = SlhSignature::from_bytes(&sig_bytes)?;
        verify_slh(&self.public_key, m_prime, &sig).map_err(|_| CryptoError::SigningFailed)?;
        Ok(sig)
    }
}

/// Verifies an `SLH-DSA-SHA2-192s` signature (`ctx = ""`) over `M'`.
pub fn verify_slh(
    pk: &SlhPublicKey,
    m_prime: &[u8; 64],
    sig: &SlhSignature,
) -> Result<(), CryptoError> {
    if sig.as_bytes().len() != SLH_SIG_LEN {
        return Err(CryptoError::InvalidSlhSignature);
    }
    let pk_bytes = *pk.as_bytes();
    let sig_bytes = sig.0.clone();
    let msg = *m_prime;

    run_on_pq_stack(move || -> Result<(), CryptoError> {
        let vk = SlhVerifyingKey::<Sha2_192s>::try_from(pk_bytes.as_slice())
            .map_err(|_| CryptoError::InvalidSlhPublicKey)?;
        let parsed = SlhDsaSignature::<Sha2_192s>::try_from(sig_bytes.as_slice())
            .map_err(|_| CryptoError::InvalidSlhSignature)?;
        vk.try_verify_with_context(&msg, &[], &parsed)
            .map_err(|_| CryptoError::InvalidSlhSignature)
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AlgId, DomainTag, prehash};

    #[test]
    fn slh_roundtrip_and_512_bit_flip() {
        let kp = SlhKeypair::from_seeds([0x10u8; 24], [0x20u8; 24], [0x30u8; 24])
            .expect("slh from_seeds");
        let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
        let m_prime = prehash(
            DomainTag::Checkpoint,
            1,
            AlgId::SlhDsaSha2_192s,
            &pk_hash,
            b"checkpoint-height-3600",
        )
        .expect("prehash");

        let sig_det = kp.sign_deterministic(&m_prime).expect("slh det sign");
        let sig_hedged = kp.sign(&m_prime).expect("slh hedged sign");
        assert_eq!(sig_det.as_bytes().len(), SLH_SIG_LEN);
        assert_eq!(sig_hedged.as_bytes().len(), SLH_SIG_LEN);
        assert!(verify_slh(kp.public_key(), &m_prime, &sig_det).is_ok());
        assert!(verify_slh(kp.public_key(), &m_prime, &sig_hedged).is_ok());

        for byte_idx in 0..m_prime.len() {
            for bit_idx in 0..8 {
                let mut mutated = m_prime;
                mutated[byte_idx] ^= 1u8 << bit_idx;
                assert!(
                    verify_slh(kp.public_key(), &mutated, &sig_det).is_err(),
                    "slh bit flip ({byte_idx}, {bit_idx}) unexpectedly passed"
                );
            }
        }

        let mut bad_sig = sig_det.into_bytes();
        bad_sig[0] ^= 0x80;
        let bad_sig = SlhSignature::from_bytes(&bad_sig).expect("valid len");
        assert_eq!(
            verify_slh(kp.public_key(), &m_prime, &bad_sig),
            Err(CryptoError::InvalidSlhSignature)
        );
    }

    #[test]
    fn slh_tiny_caller_stack_does_not_overflow() {
        let handle = std::thread::Builder::new()
            .name("slh-tiny-stack".to_string())
            .stack_size(128 * 1024)
            .spawn(|| {
                let kp = SlhKeypair::generate().expect("generate");
                let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
                let m_prime = prehash(
                    DomainTag::Checkpoint,
                    9,
                    AlgId::SlhDsaSha2_192s,
                    &pk_hash,
                    b"unfreeze-tx",
                )
                .expect("prehash");
                let sig = kp.sign_deterministic(&m_prime).expect("sign");
                verify_slh(kp.public_key(), &m_prime, &sig).expect("verify");
            })
            .expect("spawn tiny-stack");
        handle.join().expect("tiny-stack panicked");
    }
}
