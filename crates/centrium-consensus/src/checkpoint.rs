use std::collections::BTreeSet;

use bytes::BufMut;
use centrium_crypto::{
    AlgId, CryptoError, DomainTag, SLH_SIG_LEN, SlhKeypair, SlhPublicKey, SlhSignature, prehash,
    verify_slh,
};
use centrium_types::Hash32;
use commonware_codec::{
    Buf, Copying, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write,
};
use commonware_utils::{Faults, N3f1};

use crate::error::ConsensusError;

/// Canonical interval in blocks between periodic `SLH-DSA-SHA2-192s` finality checkpoints.
pub const SLH_CHECKPOINT_INTERVAL: u64 = 3_600;

/// Maximum validator signatures accepted in a single encoded [`SlhCheckpoint`].
pub const MAX_CHECKPOINT_SIGNERS: usize = 1_024;

/// Returns `true` when height `h` requires a `2f+1` `SLH-DSA` checkpoint (every `3,600` blocks or epoch change).
pub const fn should_checkpoint(height: u64, interval: u64, is_epoch_boundary: bool) -> bool {
    is_epoch_boundary || (height > 0 && interval > 0 && height.is_multiple_of(interval))
}

/// Canonical checkpoint commitment signed with validator cold/recovery `SLH-DSA-SHA2-192s` keys (`domain_tag = 0x03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlhCheckpointBody {
    /// Network chain identifier.
    pub chain_id: u64,
    /// Epoch index at this checkpoint.
    pub epoch: u64,
    /// Block height being checkpointed (`> 0`).
    pub height: u64,
    /// Canonical finalized block header hash at `height`.
    pub block_hash: Hash32,
    /// Canonical `$CRX v3` Merkle `state_root` at `height`.
    pub state_root: Hash32,
    /// Whether this checkpoint also marks an epoch boundary.
    pub is_epoch_boundary: bool,
}

impl SlhCheckpointBody {
    /// Computes the Wire v3.1.1 checkpoint prehash (`domain_tag = 0x03`, `alg_id = 0x02`).
    pub fn signing_prehash(&self, pk: &SlhPublicKey) -> Result<[u8; 64], CryptoError> {
        let pk_hash = pk.pk_hash()?;
        let encoded = self.encode();
        prehash(
            DomainTag::Checkpoint,
            self.chain_id,
            AlgId::SlhDsaSha2_192s,
            &pk_hash,
            encoded.as_ref(),
        )
    }

    /// Decodes a [`SlhCheckpointBody`] from canonical bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl FixedSize for SlhCheckpointBody {
    const SIZE: usize = u64::SIZE + u64::SIZE + u64::SIZE + Hash32::SIZE + Hash32::SIZE + u8::SIZE;
}

impl Write for SlhCheckpointBody {
    fn write(&self, buf: &mut impl BufMut) {
        self.chain_id.write(buf);
        self.epoch.write(buf);
        self.height.write(buf);
        self.block_hash.write(buf);
        self.state_root.write(buf);
        u8::from(self.is_epoch_boundary).write(buf);
    }
}

impl Read for SlhCheckpointBody {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let chain_id = u64::read(buf)?;
        let epoch = u64::read(buf)?;
        let height = u64::read(buf)?;
        let block_hash = Hash32::read(buf)?;
        let state_root = Hash32::read(buf)?;
        let boundary_byte = u8::read(buf)?;
        let is_epoch_boundary = match boundary_byte {
            0 => false,
            1 => true,
            other => return Err(CodecError::InvalidEnum(other)),
        };
        Ok(Self {
            chain_id,
            epoch,
            height,
            block_hash,
            state_root,
            is_epoch_boundary,
        })
    }
}

/// One validator's `SLH-DSA-SHA2-192s` signature contribution over a [`SlhCheckpointBody`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhCheckpointSignature {
    /// Validator index in the committee SLH-DSA public key list.
    pub signer: u32,
    /// Detached `SLH-DSA-SHA2-192s` signature (`16,224` bytes) over `body.signing_prehash(pk)`.
    pub signature: SlhSignature,
}

impl SlhCheckpointSignature {
    /// Decodes a [`SlhCheckpointSignature`] from canonical bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl FixedSize for SlhCheckpointSignature {
    const SIZE: usize = u32::SIZE + SLH_SIG_LEN;
}

impl Write for SlhCheckpointSignature {
    fn write(&self, buf: &mut impl BufMut) {
        self.signer.write(buf);
        buf.put_slice(self.signature.as_bytes());
    }
}

impl Read for SlhCheckpointSignature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let signer = u32::read(buf)?;
        if buf.remaining() < SLH_SIG_LEN {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw_sig = vec![0u8; SLH_SIG_LEN];
        buf.copy_to_slice(&mut raw_sig);
        let signature = SlhSignature::from_bytes(&raw_sig)
            .map_err(|_| CodecError::Invalid("centrium::SlhCheckpointSignature", "bad length"))?;
        Ok(Self { signer, signature })
    }
}

/// Complete post-quantum `2f+1` `SLH-DSA-SHA2-192s` finality checkpoint certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlhCheckpoint {
    /// Signed height, block hash, and state root commitment.
    pub body: SlhCheckpointBody,
    /// Sorted, deduplicated validator `SLH-DSA` signatures (`>= N3f1::quorum`).
    pub signatures: Vec<SlhCheckpointSignature>,
}

impl SlhCheckpoint {
    /// Produces an authenticated partial SLH-DSA signature contribution for `body`.
    pub fn sign_partial(
        body: &SlhCheckpointBody,
        signer: u32,
        keypair: &SlhKeypair,
    ) -> Result<SlhCheckpointSignature, ConsensusError> {
        let m_prime = body
            .signing_prehash(keypair.public_key())
            .map_err(|e| ConsensusError::InvalidCheckpoint(format!("checkpoint prehash: {e}")))?;
        let signature = keypair
            .sign(&m_prime)
            .map_err(|e| ConsensusError::InvalidCheckpoint(format!("SLH signing failed: {e}")))?;
        Ok(SlhCheckpointSignature { signer, signature })
    }

    /// Verifies and assembles a `2f+1` [`SlhCheckpoint`] from partial contributions.
    pub fn assemble(
        body: SlhCheckpointBody,
        partials: &[SlhCheckpointSignature],
        validator_slh_keys: &[SlhPublicKey],
    ) -> Result<Self, ConsensusError> {
        if body.height == 0 {
            return Err(ConsensusError::InvalidCheckpoint(
                "checkpoint height must be > 0".to_owned(),
            ));
        }
        if validator_slh_keys.is_empty() || validator_slh_keys.len() > MAX_CHECKPOINT_SIGNERS {
            return Err(ConsensusError::InvalidCheckpoint(
                "invalid validator SLH key set size".to_owned(),
            ));
        }
        let quorum = N3f1::quorum(validator_slh_keys.len() as u32) as usize;
        let mut seen = BTreeSet::new();
        let mut accepted = Vec::with_capacity(partials.len());

        for part in partials {
            let idx = usize::try_from(part.signer).unwrap_or(usize::MAX);
            let Some(pk) = validator_slh_keys.get(idx) else {
                return Err(ConsensusError::InvalidCheckpoint(format!(
                    "unknown checkpoint signer {}",
                    part.signer
                )));
            };
            if !seen.insert(part.signer) {
                return Err(ConsensusError::InvalidCheckpoint(format!(
                    "duplicate checkpoint signer {}",
                    part.signer
                )));
            }
            let m_prime = body
                .signing_prehash(pk)
                .map_err(|e| ConsensusError::InvalidCheckpoint(format!("prehash: {e}")))?;
            verify_slh(pk, &m_prime, &part.signature).map_err(|e| {
                ConsensusError::InvalidCheckpoint(format!(
                    "invalid SLH signature from signer {}: {e}",
                    part.signer
                ))
            })?;
            accepted.push(part.clone());
        }

        if accepted.len() < quorum {
            return Err(ConsensusError::InvalidCheckpoint(format!(
                "insufficient checkpoint signatures: need {quorum}, got {}",
                accepted.len()
            )));
        }
        accepted.sort_by_key(|s| s.signer);
        Ok(Self {
            body,
            signatures: accepted,
        })
    }

    /// Verifies quorum (`2f+1`), uniqueness, and every `SLH-DSA-SHA2-192s` signature in this checkpoint.
    pub fn verify(&self, validator_slh_keys: &[SlhPublicKey]) -> bool {
        if self.body.height == 0 || validator_slh_keys.is_empty() {
            return false;
        }
        let quorum = N3f1::quorum(validator_slh_keys.len() as u32) as usize;
        if self.signatures.len() < quorum {
            return false;
        }
        let mut seen = BTreeSet::new();
        for sig in &self.signatures {
            let Ok(idx) = usize::try_from(sig.signer) else {
                return false;
            };
            let Some(pk) = validator_slh_keys.get(idx) else {
                return false;
            };
            if !seen.insert(sig.signer) {
                return false;
            }
            let Ok(m_prime) = self.body.signing_prehash(pk) else {
                return false;
            };
            if verify_slh(pk, &m_prime, &sig.signature).is_err() {
                return false;
            }
        }
        true
    }

    /// Decodes an [`SlhCheckpoint`] under bounded validator count `max_signers`.
    pub fn decode_bytes(bytes: &[u8], max_signers: usize) -> Result<Self, CodecError> {
        Self::read_cfg(&mut Copying(bytes), &max_signers)
    }
}

impl EncodeSize for SlhCheckpoint {
    fn encode_size(&self) -> usize {
        self.body.encode_size() + self.signatures.encode_size()
    }
}

impl Write for SlhCheckpoint {
    fn write(&self, buf: &mut impl BufMut) {
        self.body.write(buf);
        self.signatures.write(buf);
    }
}

impl Read for SlhCheckpoint {
    type Cfg = usize;

    fn read_cfg(buf: &mut impl Buf, max_signers: &Self::Cfg) -> Result<Self, CodecError> {
        let cap = (*max_signers).min(MAX_CHECKPOINT_SIGNERS);
        let body = SlhCheckpointBody::read(buf)?;
        let signatures =
            Vec::<SlhCheckpointSignature>::read_cfg(buf, &(RangeCfg::new(1..=cap), ()))?;
        Ok(Self { body, signatures })
    }
}

#[cfg(test)]
mod tests {
    use centrium_crypto::SLH_SEED_PART_LEN;

    use super::*;

    fn mk_slh_keypair(seed: u8) -> SlhKeypair {
        SlhKeypair::from_seeds(
            [seed; SLH_SEED_PART_LEN],
            [seed.wrapping_add(1); SLH_SEED_PART_LEN],
            [seed.wrapping_add(2); SLH_SEED_PART_LEN],
        )
        .expect("slh keypair")
    }

    #[test]
    fn slh_checkpoint_trigger_and_quorum_verification() {
        assert!(!should_checkpoint(0, SLH_CHECKPOINT_INTERVAL, false));
        assert!(!should_checkpoint(3599, SLH_CHECKPOINT_INTERVAL, false));
        assert!(should_checkpoint(3600, SLH_CHECKPOINT_INTERVAL, false));
        assert!(should_checkpoint(7200, SLH_CHECKPOINT_INTERVAL, false));
        assert!(should_checkpoint(17, SLH_CHECKPOINT_INTERVAL, true));

        let kps: Vec<SlhKeypair> = (1..=4u8).map(mk_slh_keypair).collect();
        let pks: Vec<SlhPublicKey> = kps.iter().map(|k| *k.public_key()).collect();

        let body = SlhCheckpointBody {
            chain_id: 9,
            epoch: 2,
            height: 3_600,
            block_hash: Hash32([0xde; 32]),
            state_root: Hash32([0xad; 32]),
            is_epoch_boundary: false,
        };

        let p0 = SlhCheckpoint::sign_partial(&body, 0, &kps[0]).expect("p0");
        let p2 = SlhCheckpoint::sign_partial(&body, 2, &kps[2]).expect("p2");
        let p3 = SlhCheckpoint::sign_partial(&body, 3, &kps[3]).expect("p3");

        // 2-of-4 (< 2f+1 = 3) must fail assembly.
        assert!(matches!(
            SlhCheckpoint::assemble(body, &[p0.clone(), p2.clone()], &pks),
            Err(ConsensusError::InvalidCheckpoint(_))
        ));

        // Duplicate signer must fail.
        assert!(matches!(
            SlhCheckpoint::assemble(body, &[p0.clone(), p0.clone(), p2.clone()], &pks),
            Err(ConsensusError::InvalidCheckpoint(_))
        ));

        // 3-of-4 succeeds, preserves ascending signer order, and survives codec round-trip.
        let cp = SlhCheckpoint::assemble(body, &[p3, p0, p2], &pks).expect("assemble");
        assert_eq!(
            cp.signatures.iter().map(|s| s.signer).collect::<Vec<_>>(),
            vec![0, 2, 3]
        );
        assert!(cp.verify(&pks));

        let encoded = cp.encode();
        let decoded = SlhCheckpoint::decode_bytes(encoded.as_ref(), 4).expect("decode");
        assert_eq!(decoded, cp);
        assert!(decoded.verify(&pks));

        // Mutating body fails verification.
        let mut tampered = cp;
        tampered.body.height = 3_601;
        assert!(!tampered.verify(&pks));
    }
}
