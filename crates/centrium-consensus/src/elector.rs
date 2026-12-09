use core::marker::PhantomData;

use centrium_types::Hash32;
use commonware_consensus::simplex::elector::{Config, Elector, Scheduled, Terms};
use commonware_consensus::types::Round;
use commonware_cryptography::certificate::Scheme;
use commonware_utils::Participant;
use commonware_utils::ordered::Set;
use sha2::{Digest as _, Sha256};

/// Computes a deterministic, unbiased Fisher-Yates permutation of `0..n` seeded by
/// `(epoch, prev_epoch_finalized_hash)` using `SHA-256` rejection sampling.
pub fn compute_fisher_yates_permutation(
    n: usize,
    epoch: u64,
    prev_epoch_finalized_hash: Hash32,
) -> Vec<Participant> {
    let mut perm: Vec<Participant> = (0..n).map(Participant::from_usize).collect();
    if n <= 1 {
        return perm;
    }

    for i in (1..n).rev() {
        let range = (i + 1) as u64;
        // Rejection threshold eliminates modulo bias across u64::MAX + 1 range.
        let limit = u64::MAX - (u64::MAX % range);
        let mut counter = 0u32;
        let j = loop {
            let digest: [u8; 32] = Sha256::new()
                .chain_update(b"CRX-LEADER-FY")
                .chain_update(epoch.to_le_bytes())
                .chain_update(prev_epoch_finalized_hash.as_bytes())
                .chain_update((i as u64).to_le_bytes())
                .chain_update(counter.to_le_bytes())
                .finalize()
                .into();
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&digest[..8]);
            let sample = u64::from_le_bytes(buf);
            if sample < limit {
                break usize::try_from(sample % range).unwrap_or(0);
            }
            counter = counter.wrapping_add(1);
        };
        perm.swap(i, j);
    }

    perm
}

/// Simplex leader elector configuration implementing round-robin shuffled via Fisher-Yates
/// from the previous epoch's finalized hash with `optimistic_views = 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FisherYatesRoundRobin {
    /// Epoch identifier mixed into the Fisher-Yates seed.
    pub epoch: u64,
    /// Finalized block hash from the end of the previous epoch (or genesis hash in epoch 0).
    pub prev_epoch_finalized_hash: Hash32,
}

impl FisherYatesRoundRobin {
    /// Creates a Fisher-Yates round-robin configuration for `(epoch, prev_epoch_finalized_hash)`.
    pub const fn new(epoch: u64, prev_epoch_finalized_hash: Hash32) -> Self {
        Self {
            epoch,
            prev_epoch_finalized_hash,
        }
    }
}

impl<S: Scheme> Config<S> for FisherYatesRoundRobin {
    type Elector = FisherYatesElector<S>;

    fn build(self, participants: &Set<S::PublicKey>) -> Self::Elector {
        assert!(!participants.is_empty(), "validator set cannot be empty");
        let permutation = compute_fisher_yates_permutation(
            participants.len(),
            self.epoch,
            self.prev_epoch_finalized_hash,
        );
        FisherYatesElector {
            permutation,
            _scheme: PhantomData,
        }
    }
}

/// Initialized Fisher-Yates shuffled round-robin [`Elector`] (`optimistic_views = 0`).
#[derive(Clone, Debug)]
pub struct FisherYatesElector<S: Scheme> {
    permutation: Vec<Participant>,
    _scheme: PhantomData<fn() -> S>,
}

impl<S: Scheme> FisherYatesElector<S> {
    /// Returns the shuffled participant index schedule for this epoch.
    pub fn schedule(&self) -> &[Participant] {
        &self.permutation
    }
}

impl<S: Scheme> Elector<S> for FisherYatesElector<S> {
    type Mode = Scheduled;

    fn terms(&self) -> Terms {
        // Rotating single-view terms enforce TermLength::ONE and optimistic_views == 0.
        Terms::rotating()
    }

    fn elect(&self, round: Round, _: ()) -> Participant {
        let n = self.permutation.len() as u64;
        let idx = usize::try_from(round.view().get() % n).unwrap_or(0);
        self.permutation[idx]
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use commonware_consensus::types::{Epoch, View, ViewDelta};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography::ed25519 as cw_ed25519;

    use super::*;

    #[test]
    fn fisher_yates_permutation_is_bijection_deterministic_and_seed_sensitive() {
        let h1 = Hash32([0x11; 32]);
        let h2 = Hash32([0x12; 32]);

        let p1 = compute_fisher_yates_permutation(11, 0, h1);
        let p1_again = compute_fisher_yates_permutation(11, 0, h1);
        assert_eq!(p1, p1_again);
        assert_eq!(p1.len(), 11);

        let unique: BTreeSet<u32> = p1.iter().map(|p| p.get()).collect();
        assert_eq!(unique.len(), 11);
        assert_eq!(*unique.iter().next().expect("min"), 0);
        assert_eq!(*unique.iter().next_back().expect("max"), 10);

        let p_diff_hash = compute_fisher_yates_permutation(11, 0, h2);
        let p_diff_epoch = compute_fisher_yates_permutation(11, 1, h1);
        assert_ne!(p1, p_diff_hash);
        assert_ne!(p1, p_diff_epoch);
    }

    #[test]
    fn fisher_yates_elector_sets_zero_optimistic_views_and_rotates_full_schedule() {
        let pks: Vec<cw_ed25519::PublicKey> = (0..4u64)
            .map(|i| cw_ed25519::PrivateKey::from_seed(i).public_key())
            .collect();
        let set = Set::try_from(pks).expect("set");

        let cfg = FisherYatesRoundRobin::new(3, Hash32([0xaa; 32]));
        let elector: FisherYatesElector<commonware_consensus::simplex::scheme::ed25519::Scheme> =
            <FisherYatesRoundRobin as Config<
                commonware_consensus::simplex::scheme::ed25519::Scheme,
            >>::build(cfg, &set);

        assert_eq!(elector.terms().optimistic_views(), ViewDelta::zero());
        assert_eq!(elector.terms().length().get(), 1);

        let mut seen = BTreeSet::new();
        for view in 1..=4u64 {
            let leader = elector.elect(Round::new(Epoch::new(3), View::new(view)), ());
            seen.insert(leader.get());
        }
        assert_eq!(seen.len(), 4);
    }
}
