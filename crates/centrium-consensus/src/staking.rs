use std::collections::{BTreeMap, BTreeSet};

use centrium_crypto::{HybridPublicKey, SlhPublicKey, validate_ed25519_registration_key};
use centrium_types::AccountId;

use crate::error::ConsensusError;
use crate::fault_proof::{FaultKind, FaultProof};
use crate::pq_scheme::HybridVoteScheme;

/// Minimum validator stake unbonding delay (`14` days in seconds, Part C M6).
pub const VALIDATOR_MIN_UNBOND_SECS: u64 = 14 * 24 * 60 * 60;

/// Minimum validator stake unbonding delay in milliseconds (`1_209_600_000` ms).
pub const VALIDATOR_MIN_UNBOND_MS: u64 = VALIDATOR_MIN_UNBOND_SECS * 1_000;

/// Active unbonding request locked until consensus `block_timestamp_ms >= unlock_at_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnbondingEntry {
    /// Remaining unbonding stake amount (may be reduced by slashing while locked).
    pub amount: u64,
    /// Block timestamp (Unix ms) when unbonding was initiated.
    pub requested_at_ms: u64,
    /// Earliest block timestamp (Unix ms) at which funds may be withdrawn.
    pub unlock_at_ms: u64,
}

/// Tracked stake and key registration state for a single consensus validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorStake {
    /// Sovereign on-chain account identifier.
    pub account: AccountId,
    /// Committee hybrid PQ vote public key (`Ed25519 + ML-DSA-65`).
    pub consensus_pubkey: HybridPublicKey,
    /// Cold `SLH-DSA-SHA2-192s` checkpoint/recovery public key.
    pub slh_pubkey: SlhPublicKey,
    /// Currently active bonded stake.
    pub bonded_stake: u64,
    /// Pending unbonding entries ordered by creation.
    pub unbonding: Vec<UnbondingEntry>,
    /// Cumulative slashed balance across all proven faults.
    pub slashed_total: u64,
    /// Whether the validator has been jailed by a valid [`FaultProof`].
    pub jailed: bool,
}

/// Deterministic accounting summary returned when applying an attributable [`FaultProof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlashOutcome {
    /// Offender's account identifier.
    pub offender: AccountId,
    /// Amount slashed from active `bonded_stake`.
    pub slashed_bonded: u64,
    /// Amount slashed from locked `unbonding` entries inside the 14-day window.
    pub slashed_unbonding: u64,
}

/// Deterministic validator stake, unbonding lock, and equivocation slashing registry.
///
/// Uses only `BTreeMap` / `BTreeSet` and consensus block timestamps (Part E).
#[derive(Debug, Clone)]
pub struct ValidatorStakeRegistry {
    min_unbond_secs: u64,
    validators: BTreeMap<AccountId, ValidatorStake>,
    by_consensus_pk: BTreeMap<Vec<u8>, AccountId>,
    applied_faults: BTreeSet<(u64, u64, u32, u8)>,
}

impl Default for ValidatorStakeRegistry {
    fn default() -> Self {
        Self {
            min_unbond_secs: VALIDATOR_MIN_UNBOND_SECS,
            validators: BTreeMap::new(),
            by_consensus_pk: BTreeMap::new(),
            applied_faults: BTreeSet::new(),
        }
    }
}

impl ValidatorStakeRegistry {
    /// Creates a registry enforcing `min_unbond_secs >= VALIDATOR_MIN_UNBOND_SECS`.
    pub fn new(min_unbond_secs: u64) -> Result<Self, ConsensusError> {
        if min_unbond_secs < VALIDATOR_MIN_UNBOND_SECS {
            return Err(ConsensusError::InvalidRegistry(format!(
                "min_unbond_secs {min_unbond_secs} is below protocol minimum {VALIDATOR_MIN_UNBOND_SECS}"
            )));
        }
        Ok(Self {
            min_unbond_secs,
            ..Self::default()
        })
    }

    /// Configured minimum unbonding period in milliseconds.
    pub const fn min_unbond_ms(&self) -> u64 {
        self.min_unbond_secs.saturating_mul(1_000)
    }

    /// Registers a validator after checking Ed25519 registration rules (`ZIP-215` small-order rejection).
    pub fn register_validator(
        &mut self,
        account: AccountId,
        consensus_pubkey: HybridPublicKey,
        slh_pubkey: SlhPublicKey,
        initial_stake: u64,
    ) -> Result<(), ConsensusError> {
        validate_ed25519_registration_key(consensus_pubkey.pk_ed())
            .map_err(|e| ConsensusError::InvalidScheme(format!("validator key rejected: {e}")))?;
        if self.validators.contains_key(&account) {
            return Err(ConsensusError::InvalidRegistry(format!(
                "validator {account} already registered"
            )));
        }
        let pk_bytes = consensus_pubkey.to_bytes();
        if self.by_consensus_pk.contains_key(&pk_bytes) {
            return Err(ConsensusError::InvalidRegistry(
                "duplicate consensus public key".to_owned(),
            ));
        }

        self.by_consensus_pk.insert(pk_bytes, account);
        self.validators.insert(
            account,
            ValidatorStake {
                account,
                consensus_pubkey,
                slh_pubkey,
                bonded_stake: initial_stake,
                unbonding: Vec::new(),
                slashed_total: 0,
                jailed: false,
            },
        );
        Ok(())
    }

    /// Reads a validator's current stake state.
    pub fn validator(&self, account: &AccountId) -> Option<&ValidatorStake> {
        self.validators.get(account)
    }

    /// Adds bonded stake to a non-jailed validator.
    pub fn bond(&mut self, account: &AccountId, amount: u64) -> Result<u64, ConsensusError> {
        if amount == 0 {
            return Err(ConsensusError::InvalidRegistry(
                "bond amount must be > 0".to_owned(),
            ));
        }
        let entry = self.validators.get_mut(account).ok_or_else(|| {
            ConsensusError::InvalidRegistry(format!("unknown validator {account}"))
        })?;
        if entry.jailed {
            return Err(ConsensusError::InvalidRegistry(format!(
                "validator {account} is jailed"
            )));
        }
        entry.bonded_stake = entry
            .bonded_stake
            .checked_add(amount)
            .ok_or_else(|| ConsensusError::InvalidRegistry("stake overflow".to_owned()))?;
        Ok(entry.bonded_stake)
    }

    /// Initiates unbonding of `amount`, locking withdrawal until `block_timestamp_ms + min_unbond_ms()`.
    pub fn request_unbond(
        &mut self,
        account: &AccountId,
        amount: u64,
        block_timestamp_ms: u64,
    ) -> Result<UnbondingEntry, ConsensusError> {
        if amount == 0 {
            return Err(ConsensusError::InvalidRegistry(
                "unbond amount must be > 0".to_owned(),
            ));
        }
        let min_ms = self.min_unbond_ms();
        let entry = self.validators.get_mut(account).ok_or_else(|| {
            ConsensusError::InvalidRegistry(format!("unknown validator {account}"))
        })?;
        if entry.bonded_stake < amount {
            return Err(ConsensusError::InvalidRegistry(format!(
                "insufficient bonded stake: available {}, requested {amount}",
                entry.bonded_stake
            )));
        }
        let unlock_at_ms = block_timestamp_ms.checked_add(min_ms).ok_or_else(|| {
            ConsensusError::InvalidRegistry("unlock timestamp overflow".to_owned())
        })?;

        entry.bonded_stake -= amount;
        let item = UnbondingEntry {
            amount,
            requested_at_ms: block_timestamp_ms,
            unlock_at_ms,
        };
        entry.unbonding.push(item);
        Ok(item)
    }

    /// Withdraws all unbonding entries whose `14`-day lock has expired (`block_timestamp_ms >= unlock_at_ms`).
    pub fn withdraw_unbonded(
        &mut self,
        account: &AccountId,
        block_timestamp_ms: u64,
    ) -> Result<u64, ConsensusError> {
        let entry = self.validators.get_mut(account).ok_or_else(|| {
            ConsensusError::InvalidRegistry(format!("unknown validator {account}"))
        })?;
        if entry.unbonding.is_empty() {
            return Ok(0);
        }

        let mut withdrawn: u64 = 0;
        let mut earliest_locked: Option<u64> = None;
        let mut retained = Vec::with_capacity(entry.unbonding.len());

        for item in entry.unbonding.drain(..) {
            if block_timestamp_ms >= item.unlock_at_ms {
                withdrawn = withdrawn.checked_add(item.amount).ok_or_else(|| {
                    ConsensusError::InvalidRegistry("withdraw overflow".to_owned())
                })?;
            } else {
                earliest_locked = Some(match earliest_locked {
                    Some(prev) => prev.min(item.unlock_at_ms),
                    None => item.unlock_at_ms,
                });
                retained.push(item);
            }
        }
        entry.unbonding = retained;

        if withdrawn == 0
            && let Some(available_at_ms) = earliest_locked
        {
            return Err(ConsensusError::UnbondingLockActive {
                available_at_ms,
                current_ms: block_timestamp_ms,
            });
        }
        Ok(withdrawn)
    }

    /// Verifies an attributable double-vote [`FaultProof`], prevents replay, and slashes bonded + unbonding stake.
    pub fn apply_fault_proof(
        &mut self,
        proof: &FaultProof,
        scheme: &HybridVoteScheme,
        slash_bps: u16,
    ) -> Result<SlashOutcome, ConsensusError> {
        if slash_bps == 0 || slash_bps > 10_000 {
            return Err(ConsensusError::InvalidRegistry(format!(
                "slash_bps {slash_bps} out of range 1..=10000"
            )));
        }
        if !proof.verify(scheme) {
            return Err(ConsensusError::InvalidFaultProof(
                "fault proof cryptographic verification failed".to_owned(),
            ));
        }

        let pk_bytes = proof.offender_pubkey.to_bytes();
        let offender = *self.by_consensus_pk.get(&pk_bytes).ok_or_else(|| {
            ConsensusError::InvalidFaultProof(
                "fault proof offender is not a registered validator".to_owned(),
            )
        })?;

        let dedup_key = (proof.epoch, proof.view, proof.offender, proof.kind.as_u8());
        if !self.applied_faults.insert(dedup_key) {
            return Err(ConsensusError::InvalidFaultProof(format!(
                "fault proof already applied for (epoch={}, view={}, offender={})",
                proof.epoch, proof.view, proof.offender
            )));
        }

        let entry = self
            .validators
            .get_mut(&offender)
            .ok_or_else(|| ConsensusError::InvalidRegistry("missing validator state".to_owned()))?;

        let slashed_bonded = bps_amount(entry.bonded_stake, slash_bps);
        entry.bonded_stake -= slashed_bonded;

        let mut slashed_unbonding: u64 = 0;
        for item in &mut entry.unbonding {
            let cut = bps_amount(item.amount, slash_bps);
            item.amount -= cut;
            slashed_unbonding = slashed_unbonding
                .checked_add(cut)
                .ok_or_else(|| ConsensusError::InvalidRegistry("slash overflow".to_owned()))?;
        }

        let total_cut = slashed_bonded
            .checked_add(slashed_unbonding)
            .ok_or_else(|| ConsensusError::InvalidRegistry("slash total overflow".to_owned()))?;
        entry.slashed_total = entry
            .slashed_total
            .checked_add(total_cut)
            .ok_or_else(|| ConsensusError::InvalidRegistry("slashed_total overflow".to_owned()))?;
        entry.jailed = true;

        let _ = FaultKind::ConflictingNotarize;
        Ok(SlashOutcome {
            offender,
            slashed_bonded,
            slashed_unbonding,
        })
    }
}

fn bps_amount(value: u64, slash_bps: u16) -> u64 {
    let prod = u128::from(value) * u128::from(slash_bps) / 10_000;
    u64::try_from(prod).unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use centrium_crypto::{HybridKeypair, SLH_SEED_PART_LEN, SlhKeypair};
    use commonware_consensus::simplex::types::{Activity, ConflictingNotarize, Notarize, Proposal};
    use commonware_consensus::types::{Epoch, Round, View};
    use commonware_cryptography::Signer as _;
    use commonware_cryptography::ed25519 as cw_ed25519;
    use commonware_cryptography::sha256::Digest as Sha256Digest;

    use super::*;

    fn mk_hybrid(seed: u8) -> HybridKeypair {
        let mut ed = [0u8; 32];
        ed[0] = seed;
        let mut pq = [0u8; 32];
        pq[0] = seed + 50;
        HybridKeypair::from_seeds(ed, pq).expect("hybrid")
    }

    fn mk_slh(seed: u8) -> SlhKeypair {
        SlhKeypair::from_seeds(
            [seed; SLH_SEED_PART_LEN],
            [seed + 1; SLH_SEED_PART_LEN],
            [seed + 2; SLH_SEED_PART_LEN],
        )
        .expect("slh")
    }

    #[test]
    fn unbond_lock_14_days_and_double_vote_slashing() {
        assert!(matches!(
            ValidatorStakeRegistry::new(VALIDATOR_MIN_UNBOND_SECS - 1),
            Err(ConsensusError::InvalidRegistry(_))
        ));

        let mut raw = Vec::new();
        for i in 0..4u8 {
            let p2p = cw_ed25519::PrivateKey::from_seed(i as u64).public_key();
            let hybrid = Arc::new(mk_hybrid(i + 1));
            let slh = mk_slh(i + 10);
            let acc = AccountId([i + 1; 32]);
            raw.push((p2p, hybrid, slh, acc));
        }
        raw.sort_by(|a, b| a.0.cmp(&b.0));

        let table: Vec<(cw_ed25519::PublicKey, HybridPublicKey)> = raw
            .iter()
            .map(|(p, kp, _, _)| (p.clone(), kp.public_key().clone()))
            .collect();
        let schemes: Vec<HybridVoteScheme> = raw
            .iter()
            .map(|(p, kp, _, _)| {
                HybridVoteScheme::signer(
                    11,
                    b"STAKING-TEST",
                    table.clone(),
                    p.clone(),
                    Arc::clone(kp),
                )
                .expect("scheme")
            })
            .collect();

        let mut reg = ValidatorStakeRegistry::new(VALIDATOR_MIN_UNBOND_SECS).expect("registry");
        for (_, kp, slh, acc) in &raw {
            reg.register_validator(*acc, kp.public_key().clone(), *slh.public_key(), 100_000)
                .expect("register");
        }

        let offender_acc = raw[2].3;
        let t0 = 1_765_000_000_000u64;
        let entry = reg
            .request_unbond(&offender_acc, 60_000, t0)
            .expect("request unbond");
        assert_eq!(entry.unlock_at_ms, t0 + VALIDATOR_MIN_UNBOND_MS);

        // 1 millisecond before 14 days MUST fail!
        assert_eq!(
            reg.withdraw_unbonded(&offender_acc, t0 + VALIDATOR_MIN_UNBOND_MS - 1),
            Err(ConsensusError::UnbondingLockActive {
                available_at_ms: t0 + VALIDATOR_MIN_UNBOND_MS,
                current_ms: t0 + VALIDATOR_MIN_UNBOND_MS - 1,
            })
        );

        // Equivocation detected while stake is in unbonding -> 50% slash hits BOTH bonded and unbonding!
        let round = Round::new(Epoch::new(0), View::new(9));
        let p_a = Proposal::new(round, View::new(8), Sha256Digest([0xaa; 32]));
        let p_b = Proposal::new(round, View::new(8), Sha256Digest([0xbb; 32]));
        let n1 = Notarize::sign(&schemes[2], p_a).expect("n1");
        let n2 = Notarize::sign(&schemes[2], p_b).expect("n2");
        let proof = FaultProof::from_activity(
            &Activity::ConflictingNotarize(ConflictingNotarize::new(n1, n2)),
            &schemes[0],
        )
        .expect("fault proof");

        let slash = reg
            .apply_fault_proof(&proof, &schemes[0], 5_000)
            .expect("slash");
        assert_eq!(slash.offender, offender_acc);
        assert_eq!(slash.slashed_bonded, 20_000);
        assert_eq!(slash.slashed_unbonding, 30_000);

        let st = reg.validator(&offender_acc).expect("state");
        assert!(st.jailed);
        assert_eq!(st.bonded_stake, 20_000);
        assert_eq!(st.slashed_total, 50_000);

        // Replaying same fault proof is rejected.
        assert!(matches!(
            reg.apply_fault_proof(&proof, &schemes[0], 5_000),
            Err(ConsensusError::InvalidFaultProof(_))
        ));

        // After full 14 days elapse, only post-slash unbonding balance (30,000) can be withdrawn.
        let withdrawn = reg
            .withdraw_unbonded(&offender_acc, t0 + VALIDATOR_MIN_UNBOND_MS)
            .expect("withdraw after 14d");
        assert_eq!(withdrawn, 30_000);
    }
}
