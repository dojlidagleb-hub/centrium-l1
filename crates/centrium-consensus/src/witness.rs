//! Portable CFW1 proofs for epoch zero, in the default Centrium Simplex namespace.
use crate::{HybridVoteScheme, vote_prehash};
use centrium_crypto::PreparedHybridPublicKey;
use centrium_state::witness::PlanWitness;
use centrium_types::BlockHeader;
use commonware_codec::{Copying, Decode, Encode};
use commonware_consensus::simplex::types::Finalization;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_utils::{Faults, N3f1};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, sync::Arc};

const NS: &[u8] = b"CENTRIUM-SIMPLEX-V01_FINALIZE";

/// Never holds the validator's private signer, transport key or raw seeds.
#[derive(Clone)]
pub struct ProofCommittee {
    keys: Arc<Vec<PreparedHybridPublicKey>>,
    chain: u64,
    public: Arc<Vec<u8>>,
}

impl ProofCommittee {
    pub(crate) fn new(
        chain: u64,
        keys: Arc<Vec<PreparedHybridPublicKey>>,
        namespace: &[u8],
    ) -> Option<Self> {
        if !(4..=128).contains(&keys.len()) || namespace != NS {
            return None;
        }
        let mut public = chain.to_be_bytes().to_vec();
        public.push(keys.len() as u8);
        let mut ed = BTreeSet::new();
        let mut pq = BTreeSet::new();
        for key in keys.iter() {
            let raw = key.public_key().to_bytes();
            if !ed.insert(raw[..32].to_vec()) || !pq.insert(raw[32..].to_vec()) {
                return None;
            }
            public.extend(raw);
        }
        Some(Self {
            keys,
            chain,
            public: Arc::new(public),
        })
    }

    /// Authenticated out of band, independently of both receipt and RPC endpoint.
    pub fn fingerprint(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"CRX-COMMITTEE-1")
            .chain_update(self.public.as_slice())
            .finalize()
            .into()
    }

    /// Check exact header, proposal, roster and hybrid votes before exporting.
    /// The receiver still checks all these bindings and the Merkle path itself.
    pub fn export(
        &self,
        header: &BlockHeader,
        raw: &[u8],
        proof: PlanWitness,
    ) -> Result<Vec<u8>, &'static str> {
        let n = self.keys.len();
        let fin = Finalization::<HybridVoteScheme, Sha256Digest>::decode_cfg(Copying(raw), &n)
            .map_err(|_| "invalid Simplex certificate")?;
        let p = &fin.proposal;
        let cert = &fin.certificate;
        let count = cert.signers.count();
        if p.round.epoch().get() != 0
            || p.parent >= p.round.view()
            || p.payload.0 != header.block_hash().0
            || proof.root != header.state_root
            || header.height != proof.height
            || header.height == 0
            || cert.signers.len() != n
            || count != cert.signatures.len()
            || count < N3f1::quorum(n) as usize
            || proof.path.len() > 64
            || proof.value.len() > 4708
        {
            return Err("inconsistent finality proof");
        }
        let mut out = b"CFW1".to_vec();
        out.extend_from_slice(&self.public);
        out.extend(header.encode());
        out.extend(p.round.view().get().to_be_bytes());
        out.extend(p.parent.get().to_be_bytes());
        out.push(count as u8);
        let message = p.encode();
        for (signer, lazy) in cert.signers.iter().zip(&cert.signatures) {
            let i = usize::from(signer);
            let key = self.keys.get(i).ok_or("unknown signer")?;
            let sig = lazy.get().ok_or("malformed validator signature")?;
            let m =
                vote_prehash(self.chain, key.pk_hash(), NS, &message).map_err(|_| "vote digest")?;
            key.verify_chained(&m, &sig.0)
                .map_err(|_| "invalid finality signature")?;
            out.push(i as u8);
            out.extend(sig.to_bytes());
        }
        out.extend((proof.value.len() as u16).to_be_bytes());
        out.extend(proof.value);
        out.push(proof.path.len() as u8);
        for (left, sibling) in proof.path {
            out.push(u8::from(left));
            out.extend(sibling);
        }
        Ok(out)
    }
}
