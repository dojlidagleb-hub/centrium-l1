#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use core::fmt;
use std::sync::Arc;

use ed25519_zebra::{Signature as EdSignature, SigningKey as EdSigningKey, VerificationKey};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature as MlDsaSignature, SigningKey,
    VerifyingKey,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::error::CryptoError;
use crate::keys::{
    CHAINED_SIG_LEN, ED25519_PK_LEN, ED25519_SIG_LEN, KeyEntry, MLDSA65_PK_LEN, MLDSA65_SEED_LEN,
    MLDSA65_SIG_LEN, PK_HASH_LEN, pk_hash_hybrid,
};
use crate::stack::run_on_pq_stack;
use crate::wire::chain_pq_digest;

/// Hybrid `Ed25519 + ML-DSA-65` public key (`alg_id = 0x01`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HybridPublicKey {
    pk_ed: [u8; ED25519_PK_LEN],
    pk_mldsa: Vec<u8>,
}

impl HybridPublicKey {
    /// Constructs a [`HybridPublicKey`] after validating exact field lengths.
    pub fn new(pk_ed: [u8; ED25519_PK_LEN], pk_mldsa: Vec<u8>) -> Result<Self, CryptoError> {
        if pk_mldsa.len() != MLDSA65_PK_LEN {
            return Err(CryptoError::InvalidMlDsaPublicKey);
        }
        Ok(Self { pk_ed, pk_mldsa })
    }

    /// Parses a serialized `pk_ed[32] || pk_mldsa[1952]` buffer.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != ED25519_PK_LEN + MLDSA65_PK_LEN {
            return Err(CryptoError::InvalidMlDsaPublicKey);
        }
        let mut pk_ed = [0u8; ED25519_PK_LEN];
        pk_ed.copy_from_slice(&bytes[..ED25519_PK_LEN]);
        Self::new(pk_ed, bytes[ED25519_PK_LEN..].to_vec())
    }

    /// Serializes as `pk_ed[32] || pk_mldsa[1952]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ED25519_PK_LEN + MLDSA65_PK_LEN);
        out.extend_from_slice(&self.pk_ed);
        out.extend_from_slice(&self.pk_mldsa);
        out
    }

    /// Returns the 32-byte Ed25519 public key.
    pub const fn pk_ed(&self) -> &[u8; ED25519_PK_LEN] {
        &self.pk_ed
    }

    /// Returns the 1952-byte ML-DSA-65 public key.
    pub fn pk_mldsa(&self) -> &[u8] {
        &self.pk_mldsa
    }

    /// Computes `SHA-512(0x01 || pk_ed || pk_mldsa)[..32]`.
    pub fn pk_hash(&self) -> Result<[u8; PK_HASH_LEN], CryptoError> {
        pk_hash_hybrid(&self.pk_ed, &self.pk_mldsa)
    }

    /// Converts into a [`KeyEntry::Hybrid`].
    pub fn to_key_entry(&self) -> KeyEntry {
        KeyEntry::Hybrid {
            pk_ed: self.pk_ed,
            pk_mldsa: self.pk_mldsa.clone(),
        }
    }
}

impl TryFrom<&KeyEntry> for HybridPublicKey {
    type Error = CryptoError;

    fn try_from(entry: &KeyEntry) -> Result<Self, Self::Error> {
        match entry {
            KeyEntry::Hybrid { pk_ed, pk_mldsa } => Self::new(*pk_ed, pk_mldsa.clone()),
            KeyEntry::SlhDsa { .. } => Err(CryptoError::InvalidAlgId(entry.alg_id().as_u8())),
        }
    }
}

/// Wire v3.1.1 chained signature (`sig_ed[64] || sig_pq[3309] = 3373` bytes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChainedSignature {
    #[serde(with = "serde_ed_sig")]
    sig_ed: [u8; ED25519_SIG_LEN],
    sig_pq: Vec<u8>,
}

mod serde_ed_sig {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::ED25519_SIG_LEN;

    pub(super) fn serialize<S>(bytes: &[u8; ED25519_SIG_LEN], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D>(d: D) -> Result<[u8; ED25519_SIG_LEN], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = Vec::<u8>::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"64 bytes"))
    }
}

impl ChainedSignature {
    /// Constructs a [`ChainedSignature`] after validating exact ML-DSA-65 signature length.
    pub fn new(sig_ed: [u8; ED25519_SIG_LEN], sig_pq: Vec<u8>) -> Result<Self, CryptoError> {
        if sig_pq.len() != MLDSA65_SIG_LEN {
            return Err(CryptoError::InvalidMlDsaSignature);
        }
        Ok(Self { sig_ed, sig_pq })
    }

    /// Parses `sig_ed[64] || sig_pq[3309]`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != CHAINED_SIG_LEN {
            return Err(CryptoError::InvalidMlDsaSignature);
        }
        let mut sig_ed = [0u8; ED25519_SIG_LEN];
        sig_ed.copy_from_slice(&bytes[..ED25519_SIG_LEN]);
        Self::new(sig_ed, bytes[ED25519_SIG_LEN..].to_vec())
    }

    /// Serializes as `sig_ed[64] || sig_pq[3309]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHAINED_SIG_LEN);
        out.extend_from_slice(&self.sig_ed);
        out.extend_from_slice(&self.sig_pq);
        out
    }

    /// Returns the 64-byte Ed25519 signature.
    pub const fn sig_ed(&self) -> &[u8; ED25519_SIG_LEN] {
        &self.sig_ed
    }

    /// Returns the 3309-byte ML-DSA-65 signature.
    pub fn sig_pq(&self) -> &[u8] {
        &self.sig_pq
    }
}

/// Pre-expanded [`HybridPublicKey`] caching `pk_hash`, parsed Ed25519 VK, and expanded ML-DSA-65 VK.
#[derive(Clone)]
pub struct PreparedHybridPublicKey {
    public_key: HybridPublicKey,
    pk_hash: [u8; PK_HASH_LEN],
    ed_vk: VerificationKey,
    mldsa_vk: Arc<VerifyingKey<MlDsa65>>,
}

impl fmt::Debug for PreparedHybridPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHybridPublicKey")
            .field("public_key", &self.public_key)
            .field("pk_hash", &self.pk_hash)
            .finish_non_exhaustive()
    }
}

impl PreparedHybridPublicKey {
    /// Parses and pre-expands `public_key` on the dedicated `4 MiB` PQ worker stack.
    pub fn new(public_key: HybridPublicKey) -> Result<Self, CryptoError> {
        let ed_vk = VerificationKey::try_from(*public_key.pk_ed())
            .map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
        let pk_hash = public_key.pk_hash()?;
        let pk_mldsa = public_key.pk_mldsa().to_vec();

        let mldsa_vk =
            run_on_pq_stack(move || -> Result<Arc<VerifyingKey<MlDsa65>>, CryptoError> {
                let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk_mldsa.as_slice())
                    .map_err(|_| CryptoError::InvalidMlDsaPublicKey)?;
                Ok(Arc::new(VerifyingKey::<MlDsa65>::decode(&enc_vk)))
            })??;

        Ok(Self {
            public_key,
            pk_hash,
            ed_vk,
            mldsa_vk,
        })
    }

    /// Returns the underlying [`HybridPublicKey`].
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Returns the precomputed Wire v3.1.1 `pk_hash`.
    pub const fn pk_hash(&self) -> &[u8; PK_HASH_LEN] {
        &self.pk_hash
    }

    /// Verifies `sig` over `m_prime` checking ZIP-215 Ed25519 first, then cached ML-DSA-65 (`ctx = ""`).
    pub fn verify_chained(
        &self,
        m_prime: &[u8; 64],
        sig: &ChainedSignature,
    ) -> Result<(), CryptoError> {
        let ed_sig = EdSignature::from(*sig.sig_ed());
        self.ed_vk
            .verify(&ed_sig, m_prime)
            .map_err(|_| CryptoError::InvalidEd25519Signature)?;

        if sig.sig_pq().len() != MLDSA65_SIG_LEN {
            return Err(CryptoError::InvalidMlDsaSignature);
        }

        let m_pq = chain_pq_digest(m_prime, sig.sig_ed());
        let mldsa_vk = Arc::clone(&self.mldsa_vk);
        let sig_pq = sig.sig_pq().to_vec();

        run_on_pq_stack(move || -> Result<(), CryptoError> {
            let pq_sig = MlDsaSignature::<MlDsa65>::try_from(sig_pq.as_slice())
                .map_err(|_| CryptoError::InvalidMlDsaSignature)?;
            if mldsa_vk.verify_with_context(&m_pq, &[], &pq_sig) {
                Ok(())
            } else {
                Err(CryptoError::InvalidMlDsaSignature)
            }
        })?
    }

    /// Verifies a batch of `(key, m_prime, sig)`: all Ed25519 checks run first, then valid ML-DSA-65 items
    /// execute inside a single `4 MiB` PQ worker dispatch.
    pub fn verify_chained_batch(
        items: &[(&Self, [u8; 64], &ChainedSignature)],
    ) -> Result<Vec<Result<(), CryptoError>>, CryptoError> {
        type PqBatchJob = (usize, Arc<VerifyingKey<MlDsa65>>, [u8; 64], Vec<u8>);
        let mut results = Vec::with_capacity(items.len());
        let mut pq_jobs: Vec<PqBatchJob> = Vec::with_capacity(items.len());

        for (idx, &(pk, m_prime, sig)) in items.iter().enumerate() {
            let ed_sig = EdSignature::from(*sig.sig_ed());
            if pk.ed_vk.verify(&ed_sig, &m_prime).is_err() {
                results.push(Err(CryptoError::InvalidEd25519Signature));
                continue;
            }
            if sig.sig_pq().len() != MLDSA65_SIG_LEN {
                results.push(Err(CryptoError::InvalidMlDsaSignature));
                continue;
            }
            let m_pq = chain_pq_digest(&m_prime, sig.sig_ed());
            results.push(Ok(()));
            pq_jobs.push((idx, Arc::clone(&pk.mldsa_vk), m_pq, sig.sig_pq().to_vec()));
        }

        if pq_jobs.is_empty() {
            return Ok(results);
        }

        let pq_outcomes = run_on_pq_stack(move || {
            let mut checked = Vec::with_capacity(pq_jobs.len());
            for (idx, vk, m_pq, sig_pq) in pq_jobs {
                let ok = MlDsaSignature::<MlDsa65>::try_from(sig_pq.as_slice())
                    .is_ok_and(|pq_sig| vk.verify_with_context(&m_pq, &[], &pq_sig));
                checked.push((idx, ok));
            }
            checked
        })?;

        for (idx, ok) in pq_outcomes {
            if !ok {
                results[idx] = Err(CryptoError::InvalidMlDsaSignature);
            }
        }
        Ok(results)
    }
}

/// Hybrid `Ed25519 + ML-DSA-65` keypair (`alg_id = 0x01`).
pub struct HybridKeypair {
    ed_sk: EdSigningKey,
    mldsa_sk: Arc<SigningKey<MlDsa65>>,
    public_key: HybridPublicKey,
}

impl fmt::Debug for HybridKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl Drop for HybridKeypair {
    fn drop(&mut self) {
        self.ed_sk.zeroize();
    }
}

impl HybridKeypair {
    /// Generates a fresh keypair from OS entropy (`getrandom`).
    pub fn generate() -> Result<Self, CryptoError> {
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        let mut mldsa_seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        getrandom::fill(&mut *ed_seed).map_err(|_| CryptoError::RngFailure)?;
        getrandom::fill(&mut *mldsa_seed).map_err(|_| CryptoError::RngFailure)?;
        Self::from_seeds(*ed_seed, *mldsa_seed)
    }

    /// Deterministically constructs a keypair from 32-byte Ed25519 and ML-DSA-65 seeds.
    pub fn from_seeds(
        ed_seed: [u8; 32],
        mldsa_seed: [u8; MLDSA65_SEED_LEN],
    ) -> Result<Self, CryptoError> {
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let pk_ed: [u8; ED25519_PK_LEN] = ed_sk.verification_key().into();
        let mldsa_seed_copy = Zeroizing::new(mldsa_seed);

        let (pk_mldsa, mldsa_sk) = run_on_pq_stack(move || {
            let seed_arr = Seed::from(*mldsa_seed_copy);
            let sk = SigningKey::<MlDsa65>::from_seed(&seed_arr);
            let vk = sk.verifying_key().encode().as_slice().to_vec();
            (vk, Arc::new(sk))
        })?;

        let public_key = HybridPublicKey::new(pk_ed, pk_mldsa)?;
        Ok(Self {
            ed_sk,
            mldsa_sk,
            public_key,
        })
    }

    /// Returns the public key for this hybrid keypair.
    pub const fn public_key(&self) -> &HybridPublicKey {
        &self.public_key
    }

    /// Produces a hedged Wire v3.1.1 chained signature (`ctx = ""`) with Verify-After-Sign.
    pub fn sign_chained(&self, m_prime: &[u8; 64]) -> Result<ChainedSignature, CryptoError> {
        self.sign_chained_inner(m_prime, true)
    }

    /// Produces a deterministic Wire v3.1.1 chained signature (`ctx = ""`) for KAT generation.
    pub fn sign_chained_deterministic(
        &self,
        m_prime: &[u8; 64],
    ) -> Result<ChainedSignature, CryptoError> {
        self.sign_chained_inner(m_prime, false)
    }

    fn sign_chained_inner(
        &self,
        m_prime: &[u8; 64],
        randomized: bool,
    ) -> Result<ChainedSignature, CryptoError> {
        let sig_ed: [u8; ED25519_SIG_LEN] = self.ed_sk.sign(m_prime).into();
        let m_pq = chain_pq_digest(m_prime, &sig_ed);
        let sk = Arc::clone(&self.mldsa_sk);

        let sig_pq = run_on_pq_stack(move || -> Result<Vec<u8>, CryptoError> {
            let sig = if randomized {
                let mut rng = getrandom::SysRng;
                sk.expanded_key()
                    .sign_randomized(&m_pq, &[], &mut rng)
                    .map_err(|_| CryptoError::SigningFailed)?
            } else {
                sk.expanded_key()
                    .sign_deterministic(&m_pq, &[])
                    .map_err(|_| CryptoError::SigningFailed)?
            };
            if !sk.verifying_key().verify_with_context(&m_pq, &[], &sig) {
                return Err(CryptoError::SigningFailed);
            }
            Ok(sig.encode().as_slice().to_vec())
        })??;

        let ed_vk = VerificationKey::try_from(*self.public_key.pk_ed())
            .map_err(|_| CryptoError::SigningFailed)?;
        let ed_sig = EdSignature::from(sig_ed);
        ed_vk
            .verify(&ed_sig, m_prime)
            .map_err(|_| CryptoError::SigningFailed)?;

        ChainedSignature::new(sig_ed, sig_pq)
    }
}

/// Verifies a Wire v3.1.1 chained signature (`Ed25519` ZIP-215 first, `ML-DSA-65` second).
pub fn verify_chained(
    pk: &HybridPublicKey,
    m_prime: &[u8; 64],
    sig: &ChainedSignature,
) -> Result<(), CryptoError> {
    // Cheap-first gate: strict ZIP-215 Ed25519 verification before touching ML-DSA-65.
    let ed_vk =
        VerificationKey::try_from(pk.pk_ed).map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
    let ed_sig = EdSignature::from(sig.sig_ed);
    ed_vk
        .verify(&ed_sig, m_prime)
        .map_err(|_| CryptoError::InvalidEd25519Signature)?;

    if pk.pk_mldsa.len() != MLDSA65_PK_LEN {
        return Err(CryptoError::InvalidMlDsaPublicKey);
    }
    if sig.sig_pq.len() != MLDSA65_SIG_LEN {
        return Err(CryptoError::InvalidMlDsaSignature);
    }

    let m_pq = chain_pq_digest(m_prime, &sig.sig_ed);
    let pk_mldsa = pk.pk_mldsa.clone();
    let sig_pq = sig.sig_pq.clone();

    run_on_pq_stack(move || -> Result<(), CryptoError> {
        let enc_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk_mldsa.as_slice())
            .map_err(|_| CryptoError::InvalidMlDsaPublicKey)?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let pq_sig = MlDsaSignature::<MlDsa65>::try_from(sig_pq.as_slice())
            .map_err(|_| CryptoError::InvalidMlDsaSignature)?;
        if vk.verify_with_context(&m_pq, &[], &pq_sig) {
            Ok(())
        } else {
            Err(CryptoError::InvalidMlDsaSignature)
        }
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AlgId, DomainTag, prehash};

    #[test]
    fn chained_roundtrip_and_512_bit_flip() {
        let kp = HybridKeypair::from_seeds([0x11u8; 32], [0x22u8; 32]).expect("from_seeds");
        let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
        let m_prime = prehash(
            DomainTag::Tx,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            b"transfer:alice->bob:100",
        )
        .expect("prehash");

        let sig_hedged = kp.sign_chained(&m_prime).expect("hedged sign");
        let sig_det = kp.sign_chained_deterministic(&m_prime).expect("det sign");
        assert_eq!(sig_hedged.to_bytes().len(), CHAINED_SIG_LEN);
        assert!(verify_chained(kp.public_key(), &m_prime, &sig_hedged).is_ok());
        assert!(verify_chained(kp.public_key(), &m_prime, &sig_det).is_ok());

        // Flip every single bit across all 64 bytes (512 bits) of M'.
        for byte_idx in 0..m_prime.len() {
            for bit_idx in 0..8 {
                let mut mutated = m_prime;
                mutated[byte_idx] ^= 1u8 << bit_idx;
                assert!(
                    verify_chained(kp.public_key(), &mutated, &sig_det).is_err(),
                    "bit flip ({byte_idx}, {bit_idx}) unexpectedly passed"
                );
            }
        }
    }

    #[test]
    fn ed25519_checked_first_before_mldsa() {
        let kp = HybridKeypair::from_seeds([0x33u8; 32], [0x44u8; 32]).expect("from_seeds");
        let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
        let m_prime = prehash(
            DomainTag::BftVote,
            1,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            b"vote-view-42",
        )
        .expect("prehash");
        let sig = kp.sign_chained_deterministic(&m_prime).expect("sign");

        let mut bad_ed = sig.clone();
        bad_ed.sig_ed[0] ^= 0x01;
        bad_ed.sig_pq[0] ^= 0x01;
        assert_eq!(
            verify_chained(kp.public_key(), &m_prime, &bad_ed),
            Err(CryptoError::InvalidEd25519Signature)
        );

        let mut bad_pq = sig;
        bad_pq.sig_pq[0] ^= 0x01;
        assert_eq!(
            verify_chained(kp.public_key(), &m_prime, &bad_pq),
            Err(CryptoError::InvalidMlDsaSignature)
        );
    }

    #[test]
    fn tiny_caller_stack_does_not_overflow() {
        let handle = std::thread::Builder::new()
            .name("tiny-stack-test".to_string())
            .stack_size(128 * 1024)
            .spawn(|| {
                let kp = HybridKeypair::generate().expect("generate");
                let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
                let m_prime = prehash(
                    DomainTag::Block,
                    7,
                    AlgId::HybridEd25519MlDsa65,
                    &pk_hash,
                    b"block-header",
                )
                .expect("prehash");
                let sig = kp.sign_chained(&m_prime).expect("sign");
                verify_chained(kp.public_key(), &m_prime, &sig).expect("verify");
            })
            .expect("spawn tiny-stack caller");
        handle.join().expect("tiny-stack thread panicked");
    }
}
