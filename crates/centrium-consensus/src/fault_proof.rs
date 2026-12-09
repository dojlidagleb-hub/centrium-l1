use bytes::BufMut;
use centrium_crypto::HybridPublicKey;
use commonware_codec::{
    Buf, Copying, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write,
};
use commonware_consensus::simplex::types::{
    Activity, Attributable as _, ConflictingFinalize, ConflictingNotarize, NullifyFinalize,
};
use commonware_consensus::{Epochable as _, Viewable as _};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_parallel::Sequential;
use commonware_utils::Participant;
use rand_core::{TryCryptoRng, TryRng};

use crate::pq_scheme::HybridVoteScheme;

const MAX_EVIDENCE_BYTES: usize = 32 * 1024;

/// Type of attributable Byzantine double-voting fault detected in Simplex consensus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FaultKind {
    /// Validator signed two conflicting `Notarize` votes in the same `(epoch, view)`.
    ConflictingNotarize = 1,
    /// Validator signed two conflicting `Finalize` votes in the same `(epoch, view)`.
    ConflictingFinalize = 2,
    /// Validator signed both `Nullify` and `Finalize` in the same `(epoch, view)`.
    NullifyFinalize = 3,
}

impl FaultKind {
    /// Returns the wire tag byte for this [`FaultKind`].
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses a wire tag byte into [`FaultKind`].
    pub fn try_from_u8(raw: u8) -> Result<Self, CodecError> {
        match raw {
            1 => Ok(Self::ConflictingNotarize),
            2 => Ok(Self::ConflictingFinalize),
            3 => Ok(Self::NullifyFinalize),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// Attributable double-voting proof carrying the offender's hybrid PQ public key and raw Simplex evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultProof {
    /// Consensus epoch where the fault occurred.
    pub epoch: u64,
    /// View number where the equivocation occurred.
    pub view: u64,
    /// Committee index of the offending validator.
    pub offender: u32,
    /// Validator's registered Wire v3.1.1 hybrid PQ public key (`Ed25519 + ML-DSA-65`).
    pub offender_pubkey: HybridPublicKey,
    /// Equivocation category.
    pub kind: FaultKind,
    /// Canonical `commonware-codec` encoding of the underlying Simplex conflict struct.
    pub evidence_bytes: Vec<u8>,
}

impl FaultProof {
    /// Extracts and authenticates a [`FaultProof`] from a Simplex [`Activity`] conflict event.
    pub fn from_activity(
        activity: &Activity<HybridVoteScheme, Sha256Digest>,
        scheme: &HybridVoteScheme,
    ) -> Option<Self> {
        match activity {
            Activity::ConflictingNotarize(ev) => Self::build_checked(
                ev.epoch().get(),
                ev.view().get(),
                ev.signer(),
                FaultKind::ConflictingNotarize,
                ev.encode().to_vec(),
                scheme,
            ),
            Activity::ConflictingFinalize(ev) => Self::build_checked(
                ev.epoch().get(),
                ev.view().get(),
                ev.signer(),
                FaultKind::ConflictingFinalize,
                ev.encode().to_vec(),
                scheme,
            ),
            Activity::NullifyFinalize(ev) => Self::build_checked(
                ev.epoch().get(),
                ev.view().get(),
                ev.signer(),
                FaultKind::NullifyFinalize,
                ev.encode().to_vec(),
                scheme,
            ),
            _ => None,
        }
    }

    fn build_checked(
        epoch: u64,
        view: u64,
        signer: Participant,
        kind: FaultKind,
        evidence_bytes: Vec<u8>,
        scheme: &HybridVoteScheme,
    ) -> Option<Self> {
        if evidence_bytes.len() > MAX_EVIDENCE_BYTES {
            return None;
        }
        let offender_pubkey = scheme.hybrid_key(signer)?.clone();
        let proof = Self {
            epoch,
            view,
            offender: signer.get(),
            offender_pubkey,
            kind,
            evidence_bytes,
        };
        if proof.verify(scheme) {
            Some(proof)
        } else {
            None
        }
    }

    /// Cryptographically verifies both conflicting chained `Ed25519 + ML-DSA-65` votes against `scheme`.
    pub fn verify(&self, scheme: &HybridVoteScheme) -> bool {
        if self.evidence_bytes.len() > MAX_EVIDENCE_BYTES {
            return false;
        }
        let participant = Participant::new(self.offender);
        let Some(registered_pk) = scheme.hybrid_key(participant) else {
            return false;
        };
        if registered_pk != &self.offender_pubkey {
            return false;
        }

        let mut rng = DeterministicVerifyRng;
        match self.kind {
            FaultKind::ConflictingNotarize => {
                let Ok(ev) = ConflictingNotarize::<HybridVoteScheme, Sha256Digest>::decode(
                    Copying(self.evidence_bytes.as_slice()),
                ) else {
                    return false;
                };
                ev.epoch().get() == self.epoch
                    && ev.view().get() == self.view
                    && ev.signer().get() == self.offender
                    && ev.verify(&mut rng, scheme, &Sequential)
            }
            FaultKind::ConflictingFinalize => {
                let Ok(ev) = ConflictingFinalize::<HybridVoteScheme, Sha256Digest>::decode(
                    Copying(self.evidence_bytes.as_slice()),
                ) else {
                    return false;
                };
                ev.epoch().get() == self.epoch
                    && ev.view().get() == self.view
                    && ev.signer().get() == self.offender
                    && ev.verify(&mut rng, scheme, &Sequential)
            }
            FaultKind::NullifyFinalize => {
                let Ok(ev) = NullifyFinalize::<HybridVoteScheme, Sha256Digest>::decode(Copying(
                    self.evidence_bytes.as_slice(),
                )) else {
                    return false;
                };
                ev.epoch().get() == self.epoch
                    && ev.view().get() == self.view
                    && ev.signer().get() == self.offender
                    && ev.verify(&mut rng, scheme, &Sequential)
            }
        }
    }

    /// Decodes a [`FaultProof`] from canonical bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl EncodeSize for FaultProof {
    fn encode_size(&self) -> usize {
        let pk_bytes = self.offender_pubkey.to_bytes();
        u64::SIZE
            + u64::SIZE
            + u32::SIZE
            + pk_bytes.encode_size()
            + u8::SIZE
            + self.evidence_bytes.encode_size()
    }
}

impl Write for FaultProof {
    fn write(&self, buf: &mut impl BufMut) {
        let pk_bytes = self.offender_pubkey.to_bytes();
        self.epoch.write(buf);
        self.view.write(buf);
        self.offender.write(buf);
        pk_bytes.write(buf);
        self.kind.as_u8().write(buf);
        self.evidence_bytes.write(buf);
    }
}

impl Read for FaultProof {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let epoch = u64::read(buf)?;
        let view = u64::read(buf)?;
        let offender = u32::read(buf)?;
        let pk_bytes = Vec::<u8>::read_cfg(
            buf,
            &(
                RangeCfg::new(
                    centrium_crypto::ED25519_PK_LEN + centrium_crypto::MLDSA65_PK_LEN
                        ..=centrium_crypto::ED25519_PK_LEN + centrium_crypto::MLDSA65_PK_LEN,
                ),
                (),
            ),
        )?;
        let offender_pubkey = HybridPublicKey::from_bytes(&pk_bytes)
            .map_err(|_| CodecError::Invalid("centrium::FaultProof", "invalid hybrid pubkey"))?;
        let kind = FaultKind::try_from_u8(u8::read(buf)?)?;
        let evidence_bytes =
            Vec::<u8>::read_cfg(buf, &(RangeCfg::new(1..=MAX_EVIDENCE_BYTES), ()))?;

        Ok(Self {
            epoch,
            view,
            offender,
            offender_pubkey,
            kind,
            evidence_bytes,
        })
    }
}

/// Zero-allocation deterministic RNG used strictly to satisfy [`Scheme`] verification signatures
/// where `HybridVoteScheme` performs deterministic signature checking without consuming randomness.
struct DeterministicVerifyRng;

impl TryRng for DeterministicVerifyRng {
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

impl TryCryptoRng for DeterministicVerifyRng {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use centrium_crypto::HybridKeypair;
    use commonware_consensus::simplex::types::{Finalize, Notarize, Nullify, Proposal, Subject};
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography::ed25519 as cw_ed25519;

    use super::*;

    fn mk_committee() -> Vec<HybridVoteScheme> {
        let mut raw = Vec::new();
        for i in 0..4u8 {
            let p2p = cw_ed25519::PrivateKey::from_seed(i as u64).public_key();
            let mut ed_seed = [0u8; 32];
            ed_seed[0] = i + 1;
            let mut pq_seed = [0u8; 32];
            pq_seed[0] = i + 41;
            let kp = Arc::new(HybridKeypair::from_seeds(ed_seed, pq_seed).expect("hybrid"));
            raw.push((p2p, kp));
        }
        raw.sort_by(|(a, _), (b, _)| a.cmp(b));
        let table: Vec<(cw_ed25519::PublicKey, HybridPublicKey)> = raw
            .iter()
            .map(|(p, kp)| (p.clone(), kp.public_key().clone()))
            .collect();
        raw.into_iter()
            .map(|(p, kp)| {
                HybridVoteScheme::signer(5, b"CENTRIUM-FAULT-TEST", table.clone(), p, kp)
                    .expect("scheme")
            })
            .collect()
    }

    #[test]
    fn fault_proof_captures_and_verifies_all_three_equivocation_types() {
        let schemes = mk_committee();
        let round = Round::new(Epoch::new(1), View::new(7));
        let p_a = Proposal::new(round, View::new(6), Sha256Digest([0x01; 32]));
        let p_b = Proposal::new(round, View::new(6), Sha256Digest([0x02; 32]));

        // 1. ConflictingNotarize
        let n1 = Notarize::sign(&schemes[2], p_a.clone()).expect("n1");
        let n2 = Notarize::sign(&schemes[2], p_b.clone()).expect("n2");
        let act_n = Activity::ConflictingNotarize(ConflictingNotarize::new(n1, n2));
        let fp_n = FaultProof::from_activity(&act_n, &schemes[0]).expect("fp_n");
        assert_eq!(fp_n.kind, FaultKind::ConflictingNotarize);
        assert_eq!(fp_n.offender, 2);
        let decoded_n = FaultProof::decode_bytes(fp_n.encode().as_ref()).expect("decode");
        assert_eq!(decoded_n, fp_n);
        assert!(decoded_n.verify(&schemes[1]));

        // 2. ConflictingFinalize
        let f1 = Finalize::sign(&schemes[1], p_a.clone()).expect("f1");
        let f2 = Finalize::sign(&schemes[1], p_b).expect("f2");
        let act_f = Activity::ConflictingFinalize(ConflictingFinalize::new(f1, f2));
        let fp_f = FaultProof::from_activity(&act_f, &schemes[0]).expect("fp_f");
        assert_eq!(fp_f.kind, FaultKind::ConflictingFinalize);
        assert!(fp_f.verify(&schemes[3]));

        // 3. NullifyFinalize
        let nu = Nullify::sign::<Sha256Digest>(&schemes[3], round).expect("nu");
        let fi = Finalize::sign(&schemes[3], p_a.clone()).expect("fi");
        let act_nf = Activity::NullifyFinalize(NullifyFinalize::new(nu, fi));
        let fp_nf = FaultProof::from_activity(&act_nf, &schemes[0]).expect("fp_nf");
        assert_eq!(fp_nf.kind, FaultKind::NullifyFinalize);
        assert!(fp_nf.verify(&schemes[0]));

        // Non-fault activity produces None.
        let benign = Activity::Notarize(Notarize::sign(&schemes[0], p_a).expect("benign"));
        assert!(FaultProof::from_activity(&benign, &schemes[0]).is_none());

        // Tampering offender, view, or 1 bit of evidence invalidates proof.
        let mut bad_offender = fp_n.clone();
        bad_offender.offender = 0;
        assert!(!bad_offender.verify(&schemes[0]));

        let mut bad_view = fp_n.clone();
        bad_view.view += 1;
        assert!(!bad_view.verify(&schemes[0]));

        let mut bad_bit = fp_n;
        let last = bad_bit.evidence_bytes.len() - 1;
        bad_bit.evidence_bytes[last] ^= 0x01;
        assert!(!bad_bit.verify(&schemes[0]));

        let _ = Subject::Notarize {
            proposal: &Proposal::new(round, View::new(6), Sha256Digest([0x01; 32])),
        };
    }
}
