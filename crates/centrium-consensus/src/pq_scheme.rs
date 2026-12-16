use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::BufMut;
use centrium_crypto::{
    AlgId, CHAINED_SIG_LEN, ChainedSignature, CryptoError, DomainTag, ED25519_SIG_LEN,
    HybridKeypair, HybridPublicKey, MLDSA65_SIG_LEN, PK_HASH_LEN, PreparedHybridPublicKey, prehash,
    validate_ed25519_registration_key,
};
use commonware_codec::{
    Buf, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, ReadRangeExt, Write,
    types::lazy::Lazy, util::max_items_size,
};
use commonware_consensus::simplex::{scheme::Namespace as SimplexNamespace, types::Subject};
use commonware_cryptography::Digest;
use commonware_cryptography::certificate::{
    AssemblyError, Attestation, Membership, Scheme, Signers, Subject as CertificateSubject,
    Verification, Verifier, verify_then_assemble,
};
use commonware_cryptography::ed25519 as cw_ed25519;
use commonware_parallel::Strategy;
use commonware_utils::bitmap::BitMap;
use commonware_utils::iter::NonEmpty;
use commonware_utils::ordered::{Quorum, Set};
use commonware_utils::{N3f1, Participant, Widen};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};

use crate::error::ConsensusError;

const MAX_VERIFIED_VOTE_CACHE: usize = 4_096;

#[derive(Debug, Default)]
struct VerifiedVoteCache {
    set: BTreeSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl VerifiedVoteCache {
    fn contains(&self, key: &[u8; 32]) -> bool {
        self.set.contains(key)
    }

    fn insert(&mut self, key: [u8; 32]) {
        if !self.set.insert(key) {
            return;
        }
        self.order.push_back(key);
        while self.order.len() > MAX_VERIFIED_VOTE_CACHE {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
    }
}

fn vote_cache_key(
    pk_hash: &[u8; PK_HASH_LEN],
    m_prime: &[u8; 64],
    sig: &ChainedSignature,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"CRX-VOTE-VERIFIED")
        .chain_update(pk_hash)
        .chain_update(m_prime)
        .chain_update(sig.sig_ed())
        .chain_update(sig.sig_pq())
        .finalize()
        .into()
}

/// Canonical Wire v3.1.1 BFT vote signature (`Ed25519[64] || ML-DSA-65[3309] = 3373` bytes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HybridVoteSignature(pub ChainedSignature);

impl HybridVoteSignature {
    /// Parses a fixed `3373`-byte chained vote signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(ChainedSignature::from_bytes(bytes)?))
    }

    /// Serializes as `sig_ed[64] || sig_pq[3309]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }
}

impl FixedSize for HybridVoteSignature {
    const SIZE: usize = CHAINED_SIG_LEN;
}

impl Write for HybridVoteSignature {
    fn write(&self, writer: &mut impl BufMut) {
        writer.put_slice(self.0.sig_ed());
        writer.put_slice(self.0.sig_pq());
    }
}

impl Read for HybridVoteSignature {
    type Cfg = ();

    fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let sig_ed = <[u8; ED25519_SIG_LEN]>::read(reader)?;
        if reader.remaining() < MLDSA65_SIG_LEN {
            return Err(CodecError::EndOfBuffer);
        }
        let mut sig_pq = vec![0u8; MLDSA65_SIG_LEN];
        reader.copy_to_slice(&mut sig_pq);
        let chained = ChainedSignature::new(sig_ed, sig_pq)
            .map_err(|_| CodecError::Invalid("centrium::HybridVoteSignature", "bad length"))?;
        Ok(Self(chained))
    }
}

/// Attributable multi-validator certificate holding signer bitmap and per-validator hybrid PQ signatures.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HybridCertificate {
    /// Bitmap of committee member indices that signed this certificate.
    pub signers: Signers,
    /// Ordered chained PQ signatures corresponding 1:1 with `signers`.
    pub signatures: Vec<Lazy<HybridVoteSignature>>,
}

impl Write for HybridCertificate {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
        self.signatures.write(writer);
    }
}

impl EncodeSize for HybridCertificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.encode_size()
    }
}

impl Read for HybridCertificate {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "centrium::HybridCertificate",
                "certificate contains no signers",
            ));
        }
        let signatures = Vec::<Lazy<HybridVoteSignature>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(CodecError::Invalid(
                "centrium::HybridCertificate",
                "signers and signatures counts differ",
            ));
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

/// Snapshot of signature verification counters proving cheap-first `Ed25519 -> ML-DSA-65` ordering.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VoteVerifySnapshot {
    /// Total Ed25519 checks performed.
    pub ed25519_checks: u64,
    /// Votes rejected by Ed25519 before reaching ML-DSA-65.
    pub ed25519_rejects: u64,
    /// Total ML-DSA-65 checks performed.
    pub mldsa_checks: u64,
    /// Votes that passed Ed25519 but failed ML-DSA-65.
    pub mldsa_rejects: u64,
}

#[derive(Debug, Default)]
struct VoteVerifyStats {
    ed25519_checks: AtomicU64,
    ed25519_rejects: AtomicU64,
    mldsa_checks: AtomicU64,
    mldsa_rejects: AtomicU64,
}

impl VoteVerifyStats {
    fn record(&self, res: &Result<(), CryptoError>) {
        self.ed25519_checks.fetch_add(1, Ordering::Relaxed);
        match res {
            Ok(()) => {
                self.mldsa_checks.fetch_add(1, Ordering::Relaxed);
            }
            Err(CryptoError::InvalidEd25519Signature | CryptoError::InvalidEd25519PublicKey) => {
                self.ed25519_rejects.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.mldsa_checks.fetch_add(1, Ordering::Relaxed);
                self.mldsa_rejects.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> VoteVerifySnapshot {
        VoteVerifySnapshot {
            ed25519_checks: self.ed25519_checks.load(Ordering::Relaxed),
            ed25519_rejects: self.ed25519_rejects.load(Ordering::Relaxed),
            mldsa_checks: self.mldsa_checks.load(Ordering::Relaxed),
            mldsa_rejects: self.mldsa_rejects.load(Ordering::Relaxed),
        }
    }
}

/// Computes the Wire v3.1.1 BFT vote prehash (`domain_tag = 0x02`, `alg_id = 0x01`).
pub fn vote_prehash(
    chain_id: u64,
    pk_hash: &[u8; PK_HASH_LEN],
    subject_ns: &[u8],
    subject_msg: &[u8],
) -> Result<[u8; 64], CryptoError> {
    let ns_len = u32::try_from(subject_ns.len()).map_err(|_| CryptoError::PayloadTooLarge)?;
    let mut payload = Vec::with_capacity(4 + subject_ns.len() + subject_msg.len());
    payload.extend_from_slice(&ns_len.to_le_bytes());
    payload.extend_from_slice(subject_ns);
    payload.extend_from_slice(subject_msg);

    prehash(
        DomainTag::BftVote,
        chain_id,
        AlgId::HybridEd25519MlDsa65,
        pk_hash,
        &payload,
    )
}

/// Attributable post-quantum Simplex signing scheme chaining `Ed25519 + ML-DSA-65` (`domain_tag = 0x02`).
#[derive(Clone, Debug)]
pub struct HybridVoteScheme {
    chain_id: u64,
    participants: Set<cw_ed25519::PublicKey>,
    hybrid_keys: Arc<Vec<PreparedHybridPublicKey>>,
    signer: Option<(Participant, Arc<HybridKeypair>)>,
    namespace: SimplexNamespace,
    stats: Arc<VoteVerifyStats>,
    verified_cache: Arc<Mutex<VerifiedVoteCache>>,
}

impl HybridVoteScheme {
    /// Builds a signing-capable [`HybridVoteScheme`] validating every participant key for registration.
    pub fn signer(
        chain_id: u64,
        namespace: &[u8],
        validators: Vec<(cw_ed25519::PublicKey, HybridPublicKey)>,
        local_id: cw_ed25519::PublicKey,
        local_hybrid: Arc<HybridKeypair>,
    ) -> Result<Self, ConsensusError> {
        let (participants, hybrid_keys) = prepare_committee(validators)?;
        let Some(idx) = participants.index(&local_id) else {
            return Err(ConsensusError::InvalidScheme(
                "local validator P2P public key is not in committee".to_owned(),
            ));
        };
        let expected_pk = hybrid_keys
            .get(usize::from(idx))
            .ok_or_else(|| ConsensusError::InvalidScheme("signer index out of range".to_owned()))?;
        if expected_pk.public_key() != local_hybrid.public_key() {
            return Err(ConsensusError::InvalidScheme(
                "local HybridKeypair public key does not match validator committee entry"
                    .to_owned(),
            ));
        }

        Ok(Self {
            chain_id,
            participants,
            hybrid_keys: Arc::new(hybrid_keys),
            signer: Some((idx, local_hybrid)),
            namespace: SimplexNamespace::new(namespace),
            stats: Arc::new(VoteVerifyStats::default()),
            verified_cache: Arc::new(Mutex::new(VerifiedVoteCache::default())),
        })
    }

    /// Builds a verification-only [`HybridVoteScheme`] without private signing material.
    pub fn verifier(
        chain_id: u64,
        namespace: &[u8],
        validators: Vec<(cw_ed25519::PublicKey, HybridPublicKey)>,
    ) -> Result<Self, ConsensusError> {
        let (participants, hybrid_keys) = prepare_committee(validators)?;
        Ok(Self {
            chain_id,
            participants,
            hybrid_keys: Arc::new(hybrid_keys),
            signer: None,
            namespace: SimplexNamespace::new(namespace),
            stats: Arc::new(VoteVerifyStats::default()),
            verified_cache: Arc::new(Mutex::new(VerifiedVoteCache::default())),
        })
    }

    /// Returns the chain ID bound into every Wire v3.1.1 vote prehash.
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Looks up a validator's registered [`HybridPublicKey`] by Simplex participant index.
    pub fn hybrid_key(&self, participant: Participant) -> Option<&HybridPublicKey> {
        self.hybrid_keys
            .get(usize::from(participant))
            .map(PreparedHybridPublicKey::public_key)
    }

    /// Public-only committee in Simplex order. No signing handle crosses the RPC boundary.
    pub fn proof_committee(&self) -> Option<crate::witness::ProofCommittee> {
        crate::witness::ProofCommittee::new(
            self.chain_id,
            self.hybrid_keys.clone(),
            &self.namespace.finalize,
        )
    }

    /// Returns a snapshot of Ed25519 / ML-DSA-65 verification telemetry.
    pub fn stats(&self) -> VoteVerifySnapshot {
        self.stats.snapshot()
    }

    /// Verifies a single attestation without requiring an unused external RNG.
    pub fn verify_attestation_direct<D: Digest>(
        &self,
        subject: Subject<'_, D>,
        attestation: &Attestation<Self>,
    ) -> bool {
        let Some(pk) = self.hybrid_keys.get(usize::from(attestation.signer)) else {
            return false;
        };
        let Some(sig) = attestation.signature.get() else {
            return false;
        };
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let Ok(m_prime) = vote_prehash(self.chain_id, pk.pk_hash(), ns, &msg) else {
            return false;
        };
        let key = vote_cache_key(pk.pk_hash(), &m_prime, &sig.0);
        if let Ok(cache) = self.verified_cache.lock()
            && cache.contains(&key)
        {
            return true;
        }
        let res = pk.verify_chained(&m_prime, &sig.0);
        self.stats.record(&res);
        if res.is_ok() {
            if let Ok(mut cache) = self.verified_cache.lock() {
                cache.insert(key);
            }
            true
        } else {
            false
        }
    }
}

fn prepare_committee(
    mut validators: Vec<(cw_ed25519::PublicKey, HybridPublicKey)>,
) -> Result<(Set<cw_ed25519::PublicKey>, Vec<PreparedHybridPublicKey>), ConsensusError> {
    if validators.is_empty() {
        return Err(ConsensusError::InvalidScheme(
            "validator committee cannot be empty".to_owned(),
        ));
    }
    validators.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut p2p_keys = Vec::with_capacity(validators.len());
    let mut prepared_keys = Vec::with_capacity(validators.len());

    for (p2p_pk, hybrid_pk) in validators {
        // Reject small-order and non-canonical Ed25519 keys at registration time (Part B.1).
        validate_ed25519_registration_key(hybrid_pk.pk_ed()).map_err(|e| {
            ConsensusError::InvalidScheme(format!("validator hybrid key rejected: {e}"))
        })?;
        let prepared = PreparedHybridPublicKey::new(hybrid_pk).map_err(|e| {
            ConsensusError::InvalidScheme(format!("invalid validator ML-DSA key: {e}"))
        })?;
        p2p_keys.push(p2p_pk);
        prepared_keys.push(prepared);
    }

    let participants = Set::try_from(p2p_keys)
        .map_err(|e| ConsensusError::InvalidScheme(format!("duplicate validator P2P key: {e}")))?;

    Ok((participants, prepared_keys))
}

impl Verifier for HybridVoteScheme {
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = cw_ed25519::PublicKey;
    type Certificate = HybridCertificate;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        if certificate.signers.len() != self.participants.len()
            || certificate.signers.count() != certificate.signatures.len()
            || certificate.signers.count() < Widen::widen(self.participants.quorum::<N3f1>())
        {
            return false;
        }

        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        let mut uncached_items = Vec::with_capacity(certificate.signatures.len());
        let mut uncached_keys = Vec::with_capacity(certificate.signatures.len());
        for (signer, sig_lazy) in certificate.signers.iter().zip(&certificate.signatures) {
            let Some(pk) = self.hybrid_keys.get(usize::from(signer)) else {
                return false;
            };
            let Some(sig) = sig_lazy.get() else {
                return false;
            };
            let Ok(m_prime) = vote_prehash(self.chain_id, pk.pk_hash(), ns, &msg) else {
                return false;
            };
            let key = vote_cache_key(pk.pk_hash(), &m_prime, &sig.0);
            let is_cached = self
                .verified_cache
                .lock()
                .map(|cache| cache.contains(&key))
                .unwrap_or(false);
            if !is_cached {
                uncached_keys.push(key);
                uncached_items.push((pk, m_prime, &sig.0));
            }
        }

        if uncached_items.is_empty() {
            return true;
        }

        let Ok(results) = PreparedHybridPublicKey::verify_chained_batch(&uncached_items) else {
            return false;
        };
        let mut all_ok = true;
        for (res, key) in results.into_iter().zip(uncached_keys) {
            self.stats.record(&res);
            if res.is_ok() {
                if let Ok(mut cache) = self.verified_cache.lock() {
                    cache.insert(key);
                }
            } else {
                all_ok = false;
            }
        }
        all_ok
    }

    fn is_batchable() -> bool {
        // Eager per-vote verification guarantees bad Ed25519 votes never wait or waste ML-DSA CPU.
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
            + max_items_size(Widen::widen(participants), HybridVoteSignature::SIZE)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl Scheme for HybridVoteScheme {
    type Signature = HybridVoteSignature;

    fn me(&self) -> Option<Membership> {
        self.signer
            .as_ref()
            .map(|(idx, _)| Membership::Signer(*idx))
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let (idx, keypair) = self.signer.as_ref()?;
        let pk = self.hybrid_keys.get(usize::from(*idx))?;
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();
        let m_prime = vote_prehash(self.chain_id, pk.pk_hash(), ns, &msg).ok()?;
        // Deterministic FIPS 204 ML-DSA-65 signing guarantees identical bytes on Simplex retries.
        let sig = keypair.sign_chained_deterministic(&m_prime).ok()?;
        let key = vote_cache_key(pk.pk_hash(), &m_prime, &sig);
        if let Ok(mut cache) = self.verified_cache.lock() {
            cache.insert(key);
        }
        Some(Attestation {
            signer: *idx,
            signature: HybridVoteSignature(sig).into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verify_attestation_direct(subject, attestation)
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        _strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        let ns = subject.namespace(&self.namespace);
        let msg = subject.message();

        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();
        let mut uncached_inputs = Vec::new();

        for att in attestations {
            let Some(pk) = self.hybrid_keys.get(usize::from(att.signer)) else {
                invalid.insert(att.signer);
                continue;
            };
            let Some(sig) = att.signature.get() else {
                invalid.insert(att.signer);
                continue;
            };
            let Ok(m_prime) = vote_prehash(self.chain_id, pk.pk_hash(), ns, &msg) else {
                invalid.insert(att.signer);
                continue;
            };
            let key = vote_cache_key(pk.pk_hash(), &m_prime, &sig.0);
            let is_cached = self
                .verified_cache
                .lock()
                .map(|cache| cache.contains(&key))
                .unwrap_or(false);
            if is_cached {
                verified.push(att);
            } else {
                uncached_inputs.push((att, pk, m_prime, key));
            }
        }

        if !uncached_inputs.is_empty() {
            let mut prepared_items = Vec::with_capacity(uncached_inputs.len());
            for (att, pk, m_prime, _) in &uncached_inputs {
                if let Some(sig) = att.signature.get() {
                    prepared_items.push((*pk, *m_prime, &sig.0));
                }
            }
            match PreparedHybridPublicKey::verify_chained_batch(&prepared_items) {
                Ok(results) => {
                    for ((att, _, _, key), res) in uncached_inputs.into_iter().zip(results) {
                        self.stats.record(&res);
                        if res.is_ok() {
                            if let Ok(mut cache) = self.verified_cache.lock() {
                                cache.insert(key);
                            }
                            verified.push(att);
                        } else {
                            invalid.insert(att.signer);
                        }
                    }
                }
                Err(_) => {
                    for (att, _, _, _) in uncached_inputs {
                        invalid.insert(att.signer);
                    }
                }
            }
        }

        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        verify_then_assemble::<Self, _, D, _, _>(self, rng, subject, pending, verified, strategy)
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut entries = Vec::new();
        for Attestation { signer, signature } in attestations {
            self.participants
                .key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            let sig = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, sig));
        }

        entries.sort_by_key(|(signer, _)| *signer);
        let (signers_vec, sigs): (Vec<Participant>, Vec<_>) = entries.into_iter().unzip();
        let signers = Signers::try_from((&self.participants, signers_vec))?;
        let quorum = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).unwrap_or(u32::MAX);
        if found < quorum {
            return Err(AssemblyError::InsufficientAttestations(quorum, found));
        }
        let signatures = sigs.into_iter().map(Lazy::from).collect();
        Ok(HybridCertificate {
            signers,
            signatures,
        })
    }

    fn is_attributable() -> bool {
        true
    }
}

/// Ordered vote admission verdict enforcing `view window -> (view, voter, kind) dedup -> Ed25519 -> ML-DSA-65`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteAdmission {
    /// Vote passed view window, deduplication, Ed25519, and ML-DSA-65 checks.
    Accepted,
    /// Vote view lies outside the configured admission window.
    RejectedOutOfWindow,
    /// Duplicate `(view, voter, kind)` suppressed before any cryptographic work.
    RejectedDuplicate,
    /// Failed Ed25519 or ML-DSA-65 verification.
    RejectedSignature,
}

/// Explicit ordered BFT vote admission gate enforcing Part C M6 order:
/// 1. View window check (`min_view..=max_view`),
/// 2. O(1) deduplication by `(view, voter, kind)`,
/// 3. Ed25519 verification first,
/// 4. ML-DSA-65 verification second.
#[derive(Debug, Clone)]
pub struct VoteGate {
    min_view: u64,
    max_view: u64,
    seen: BTreeSet<(u64, u32, u8)>,
}

impl VoteGate {
    /// Creates a new admission gate covering `[min_view, max_view]`.
    pub const fn new(min_view: u64, max_view: u64) -> Self {
        Self {
            min_view,
            max_view,
            seen: BTreeSet::new(),
        }
    }

    /// Advances the sliding view window and prunes seen keys strictly below `min_view`.
    pub fn set_window(&mut self, min_view: u64, max_view: u64) {
        self.min_view = min_view;
        self.max_view = max_view;
        self.seen.retain(|(v, _, _)| *v >= min_view);
    }

    /// Evaluates one incoming vote strictly in protocol order.
    pub fn admit<D: Digest>(
        &mut self,
        scheme: &HybridVoteScheme,
        view: u64,
        vote_kind: u8,
        subject: Subject<'_, D>,
        attestation: &Attestation<HybridVoteScheme>,
    ) -> VoteAdmission {
        if view < self.min_view || view > self.max_view {
            return VoteAdmission::RejectedOutOfWindow;
        }
        if !self
            .seen
            .insert((view, attestation.signer.get(), vote_kind))
        {
            return VoteAdmission::RejectedDuplicate;
        }
        if scheme.verify_attestation_direct(subject, attestation) {
            VoteAdmission::Accepted
        } else {
            VoteAdmission::RejectedSignature
        }
    }
}

#[cfg(test)]
mod tests {
    use centrium_crypto::validate_ed25519_registration_key;
    use commonware_codec::{Copying, DecodeExt, Encode};
    use commonware_consensus::simplex::types::Proposal;
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography::sha256::Digest as Sha256Digest;
    use commonware_parallel::Sequential;
    use rand_core::{TryCryptoRng, TryRng};

    use super::*;

    struct TestRng;

    impl TryRng for TestRng {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(0)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(0)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(0);
            Ok(())
        }
    }

    impl TryCryptoRng for TestRng {}

    fn mk_validator(idx: u8) -> (cw_ed25519::PublicKey, Arc<HybridKeypair>) {
        let p2p = cw_ed25519::PrivateKey::from_seed(idx as u64).public_key();
        let mut ed_seed = [0u8; 32];
        ed_seed[0] = idx + 1;
        let mut pq_seed = [0u8; 32];
        pq_seed[0] = idx + 51;
        let hybrid = Arc::new(HybridKeypair::from_seeds(ed_seed, pq_seed).expect("hybrid keygen"));
        (p2p, hybrid)
    }

    fn mk_committee(chain_id: u64) -> (Vec<HybridVoteScheme>, Vec<Arc<HybridKeypair>>) {
        let mut raw = Vec::new();
        for i in 0..4u8 {
            raw.push(mk_validator(i));
        }
        raw.sort_by(|(a, _), (b, _)| a.cmp(b));

        let table: Vec<(cw_ed25519::PublicKey, HybridPublicKey)> = raw
            .iter()
            .map(|(p2p, kp)| (p2p.clone(), kp.public_key().clone()))
            .collect();

        let schemes = raw
            .iter()
            .map(|(p2p, kp)| {
                HybridVoteScheme::signer(
                    chain_id,
                    b"CENTRIUM-M6-TEST",
                    table.clone(),
                    p2p.clone(),
                    Arc::clone(kp),
                )
                .expect("signer scheme")
            })
            .collect();
        let kps = raw.into_iter().map(|(_, kp)| kp).collect();
        (schemes, kps)
    }

    #[test]
    fn hybrid_vote_scheme_sign_assemble_verify_and_cross_domain_rejection() {
        let (schemes, _) = mk_committee(77);
        let round = Round::new(Epoch::zero(), View::new(5));
        let proposal = Proposal::new(round, View::new(4), Sha256Digest([0xaa; 32]));
        let subject = Subject::Notarize {
            proposal: &proposal,
        };

        let atts: Vec<Attestation<HybridVoteScheme>> = schemes
            .iter()
            .take(3)
            .filter_map(|s| s.sign(subject))
            .collect();
        assert_eq!(atts.len(), 3);

        let mut rng = TestRng;
        for att in &atts {
            assert!(schemes[3].verify_attestation(&mut rng, subject, att, &Sequential));
        }

        let cert = schemes[3]
            .optimistic_assemble(&mut rng, subject, atts.clone(), &[], &Sequential)
            .ok()
            .expect("quorum cert");
        assert!(schemes[0].verify_certificate(&mut rng, subject, &cert, &Sequential));

        // Encoded certificate bounded decode round-trip.
        let encoded = cert.encode();
        let decoded = HybridCertificate::read_cfg(
            &mut Copying(encoded.as_ref()),
            &schemes[0].certificate_codec_config(),
        )
        .expect("decode cert");
        assert_eq!(decoded, cert);

        // Wrong subject kind (Finalize vs Notarize) or wrong chain_id must fail.
        let finalize_sub = Subject::Finalize {
            proposal: &proposal,
        };
        assert!(!schemes[0].verify_certificate(&mut rng, finalize_sub, &cert, &Sequential));
        assert!(!schemes[0].verify_attestation(&mut rng, finalize_sub, &atts[0], &Sequential));

        let (other_chain_schemes, _) = mk_committee(78);
        assert!(!other_chain_schemes[0].verify_certificate(&mut rng, subject, &cert, &Sequential));

        // Insufficient (< 2f+1) attestations must fail assembly.
        let ne_two = NonEmpty::try_new(atts.clone().into_iter().take(2)).expect("2 items");
        assert!(matches!(
            schemes[0].assemble(ne_two, &Sequential),
            Err(AssemblyError::InsufficientAttestations(_, _))
        ));

        // 1-bit flip inside certificate signature must fail.
        let mut bad_cert = cert;
        let mut raw_sig = bad_cert.signatures[0].get().expect("sig").to_bytes();
        raw_sig[CHAINED_SIG_LEN - 1] ^= 0x01;
        bad_cert.signatures[0] = HybridVoteSignature::from_bytes(&raw_sig)
            .expect("sig")
            .into();
        assert!(!schemes[0].verify_certificate(&mut rng, subject, &bad_cert, &Sequential));

        // Retried Nullify votes over the same round must produce byte-identical signatures.
        let nullify_sub = Subject::<'_, Sha256Digest>::Nullify { round };
        let n1 = schemes[0].sign(nullify_sub).expect("nullify 1");
        let n2 = schemes[0].sign(nullify_sub).expect("nullify 2");
        assert_eq!(n1, n2);

        // Verified-vote cache hits on exact repeat, but bit-flip and cross-subject miss and fail.
        let before = schemes[2].stats();
        assert!(schemes[2].verify_attestation_direct(subject, &atts[0]));
        let after_first = schemes[2].stats();
        assert_eq!(after_first.ed25519_checks, before.ed25519_checks + 1);
        assert_eq!(after_first.mldsa_checks, before.mldsa_checks + 1);
        assert!(schemes[2].verify_attestation_direct(subject, &atts[0]));
        assert_eq!(schemes[2].stats(), after_first);

        let mut flipped_bytes = atts[0].signature.get().expect("sig").to_bytes();
        flipped_bytes[ED25519_SIG_LEN + 5] ^= 0x01;
        let flipped_att = Attestation {
            signer: atts[0].signer,
            signature: HybridVoteSignature::from_bytes(&flipped_bytes)
                .expect("bytes")
                .into(),
        };
        assert!(!schemes[2].verify_attestation_direct(subject, &flipped_att));
        assert!(!schemes[2].verify_attestation_direct(finalize_sub, &atts[0]));
    }

    #[test]
    fn rejects_small_order_ed25519_validator_key_at_registration() {
        let mut validators = Vec::new();
        for i in 0..4u8 {
            let (p2p, kp) = mk_validator(i);
            validators.push((p2p, kp.public_key().clone()));
        }
        // Replace validator 0 Ed25519 key with identity point (small-order torsion point).
        let small_order_ed = [0u8; 32];
        assert!(validate_ed25519_registration_key(&small_order_ed).is_err());
        let bad_hybrid =
            HybridPublicKey::new(small_order_ed, validators[0].1.pk_mldsa().to_vec()).expect("len");
        validators[0].1 = bad_hybrid;

        assert!(matches!(
            HybridVoteScheme::verifier(1, b"NS", validators),
            Err(ConsensusError::InvalidScheme(_))
        ));
    }

    #[test]
    fn vote_gate_enforces_view_window_dedup_ed25519_then_mldsa_order() {
        let (schemes, _) = mk_committee(9);
        let mut gate = VoteGate::new(10, 20);
        let r12 = Round::new(Epoch::zero(), View::new(12));
        let prop12 = Proposal::new(r12, View::new(11), Sha256Digest([0x55; 32]));
        let sub12 = Subject::Notarize { proposal: &prop12 };
        let att12 = schemes[0].sign(sub12).expect("sign 12");

        // 1. Out of window -> ZERO Ed25519 or ML-DSA checks.
        let r5 = Round::new(Epoch::zero(), View::new(5));
        let prop5 = Proposal::new(r5, View::new(4), Sha256Digest([0x55; 32]));
        let att5 = schemes[0]
            .sign(Subject::Notarize { proposal: &prop5 })
            .expect("sign 5");
        assert_eq!(
            gate.admit(
                &schemes[1],
                5,
                1,
                Subject::Notarize { proposal: &prop5 },
                &att5,
            ),
            VoteAdmission::RejectedOutOfWindow
        );
        assert_eq!(schemes[1].stats().ed25519_checks, 0);

        // 2. Valid admission runs 1 Ed25519 + 1 ML-DSA check.
        assert_eq!(
            gate.admit(&schemes[1], 12, 1, sub12, &att12),
            VoteAdmission::Accepted
        );
        let s = schemes[1].stats();
        assert_eq!(s.ed25519_checks, 1);
        assert_eq!(s.mldsa_checks, 1);

        // 3. Duplicate (view=12, voter=0, kind=1) -> ZERO additional crypto checks.
        assert_eq!(
            gate.admit(&schemes[1], 12, 1, sub12, &att12),
            VoteAdmission::RejectedDuplicate
        );
        assert_eq!(schemes[1].stats(), s);

        // 4. Corrupt Ed25519 signature -> rejected BEFORE touching ML-DSA-65!
        let mut bad_ed_bytes = att12.signature.get().expect("sig").to_bytes();
        bad_ed_bytes[0] ^= 0xff;
        let bad_ed_att = Attestation {
            signer: att12.signer,
            signature: HybridVoteSignature::from_bytes(&bad_ed_bytes)
                .expect("bytes")
                .into(),
        };
        assert_eq!(
            gate.admit(
                &schemes[1],
                12,
                3,
                Subject::Finalize { proposal: &prop12 },
                &bad_ed_att
            ),
            VoteAdmission::RejectedSignature
        );
        let s_after_bad_ed = schemes[1].stats();
        assert_eq!(s_after_bad_ed.ed25519_checks, 2);
        assert_eq!(s_after_bad_ed.ed25519_rejects, 1);
        assert_eq!(s_after_bad_ed.mldsa_checks, 1);

        // 5. Corrupt only ML-DSA signature -> passes Ed25519, fails ML-DSA-65.
        let mut bad_pq_bytes = att12.signature.get().expect("sig").to_bytes();
        bad_pq_bytes[ED25519_SIG_LEN + 10] ^= 0x01;
        let bad_pq_att = Attestation {
            signer: att12.signer,
            signature: HybridVoteSignature::from_bytes(&bad_pq_bytes)
                .expect("bytes")
                .into(),
        };
        assert_eq!(
            gate.admit(&schemes[1], 13, 1, sub12, &bad_pq_att),
            VoteAdmission::RejectedSignature
        );
        let s_after_bad_pq = schemes[1].stats();
        assert_eq!(s_after_bad_pq.ed25519_checks, 3);
        assert_eq!(s_after_bad_pq.ed25519_rejects, 1);
        assert_eq!(s_after_bad_pq.mldsa_checks, 2);
        assert_eq!(s_after_bad_pq.mldsa_rejects, 1);

        // Codec sanity on HybridVoteSignature.
        let enc_sig = att12.signature.get().expect("sig").encode();
        assert_eq!(enc_sig.len(), CHAINED_SIG_LEN);
        assert_eq!(
            HybridVoteSignature::decode(Copying(enc_sig.as_ref())).expect("dec"),
            *att12.signature.get().expect("sig")
        );
    }
}
