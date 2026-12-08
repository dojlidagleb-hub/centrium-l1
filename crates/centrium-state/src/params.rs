use std::collections::BTreeSet;

use centrium_crypto::AlgId;
use centrium_types::{
    Account, AccountId, AccountPolicy, CREATE_ACCOUNT_DEPOSIT, MAX_GUARDIANS, ONE_CRX,
    TOTAL_SUPPLY, UNDO_BLOCKS, UNFREEZE_COOLDOWN_BLOCKS,
};
use serde::{Deserialize, Serialize};

use crate::error::StateError;

/// Minimum non-contact transfer threshold before entering `Pending` (`1000 CRX`).
pub const PENDING_MIN_THRESHOLD: u64 = 1_000 * ONE_CRX;

/// Default minimum base fee in base units (`1000` = `0.000001 CRX`), burned on every tx.
pub const DEFAULT_MIN_BASE_FEE: u64 = 1_000;

/// Consensus-governed `$CRX v3` chain parameters loaded from `genesis.json` and `meta`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainParams {
    /// Network chain identifier used in Wire v3.1.1 prehash.
    pub chain_id: u64,
    /// Fixed minimum base fee burned per transaction (tips above this go to proposer).
    pub min_base_fee: u64,
    /// Undo window duration in blocks (`43_200` on mainnet/testnet).
    pub undo_blocks: u64,
    /// Refundable deposit held when creating an account (`0.5 CRX`).
    pub create_account_deposit: u64,
    /// Number of blocks after `Unfreeze` during which `Freeze` is rejected (`60`).
    pub unfreeze_cooldown_blocks: u64,
    /// Algorithms marked sunset: accounts using them may only submit `MigrateToSelf`.
    pub sunset_algs: Vec<AlgId>,
}

impl ChainParams {
    /// Returns default protocol parameters (Part B.3) for `chain_id`.
    pub fn default_for_chain(chain_id: u64) -> Self {
        Self {
            chain_id,
            min_base_fee: DEFAULT_MIN_BASE_FEE,
            undo_blocks: UNDO_BLOCKS,
            create_account_deposit: CREATE_ACCOUNT_DEPOSIT,
            unfreeze_cooldown_blocks: UNFREEZE_COOLDOWN_BLOCKS,
            sunset_algs: Vec::new(),
        }
    }

    /// Returns `true` if `alg` is listed in `sunset_algs`.
    pub fn is_sunset(&self, alg: AlgId) -> bool {
        self.sunset_algs.contains(&alg)
    }

    /// Validates parameter sanity for genesis initialization.
    pub fn validate(&self) -> Result<(), StateError> {
        if self.min_base_fee == 0 {
            return Err(StateError::InvalidGenesis(
                "min_base_fee must be non-zero".to_owned(),
            ));
        }
        if self.undo_blocks == 0 {
            return Err(StateError::InvalidGenesis(
                "undo_blocks must be non-zero".to_owned(),
            ));
        }
        if self.create_account_deposit == 0 {
            return Err(StateError::InvalidGenesis(
                "create_account_deposit must be non-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Named genesis allocation bucket (`35% / 20% / 15% / 15% / 10% / 5%` in v0.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisBucket {
    /// Human-readable bucket label (`pop`, `security`, `team`, `ecosystem`, `liquidity`, `insurance`).
    pub name: String,
    /// Initial account policy deriving the immutable `AccountId`.
    pub policy: AccountPolicy,
    /// Initial genesis allocation in base units.
    pub balance: u64,
}

/// Complete genesis configuration for Centrium L1 v0.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisConfig {
    /// Chain parameters persisted into `meta`.
    pub params: ChainParams,
    /// Genesis block timestamp in Unix milliseconds (`height = 0`).
    pub genesis_timestamp_ms: u64,
    /// Genesis accounts whose balances must sum exactly to `TOTAL_SUPPLY`.
    pub buckets: Vec<GenesisBucket>,
}

impl GenesisConfig {
    /// Builds the canonical v0.1 six-bucket genesis configuration (Part B.4).
    ///
    /// Bucket percentages:
    /// - `pop`: 35% (`350_000_000 CRX`)
    /// - `security`: 20% (`200_000_000 CRX`)
    /// - `team`: 15% (`150_000_000 CRX`)
    /// - `ecosystem`: 15% (`150_000_000 CRX`)
    /// - `liquidity`: 10% (`100_000_000 CRX`)
    /// - `insurance`: 5% (`50_000_000 CRX`)
    pub fn v01_six_buckets(
        params: ChainParams,
        genesis_timestamp_ms: u64,
        policies: [AccountPolicy; 6],
    ) -> Self {
        let [pop, security, team, ecosystem, liquidity, insurance] = policies;
        Self {
            params,
            genesis_timestamp_ms,
            buckets: vec![
                GenesisBucket {
                    name: "pop".to_owned(),
                    policy: pop,
                    balance: 350_000_000 * ONE_CRX,
                },
                GenesisBucket {
                    name: "security".to_owned(),
                    policy: security,
                    balance: 200_000_000 * ONE_CRX,
                },
                GenesisBucket {
                    name: "team".to_owned(),
                    policy: team,
                    balance: 150_000_000 * ONE_CRX,
                },
                GenesisBucket {
                    name: "ecosystem".to_owned(),
                    policy: ecosystem,
                    balance: 150_000_000 * ONE_CRX,
                },
                GenesisBucket {
                    name: "liquidity".to_owned(),
                    policy: liquidity,
                    balance: 100_000_000 * ONE_CRX,
                },
                GenesisBucket {
                    name: "insurance".to_owned(),
                    policy: insurance,
                    balance: 50_000_000 * ONE_CRX,
                },
            ],
        }
    }

    /// Validates genesis parameters, account policies, uniqueness, and exact `TOTAL_SUPPLY`.
    pub fn validate(&self) -> Result<Vec<(AccountId, Account)>, StateError> {
        self.params.validate()?;
        if self.buckets.is_empty() {
            return Err(StateError::InvalidGenesis(
                "genesis must contain at least one bucket".to_owned(),
            ));
        }

        let mut seen_ids = BTreeSet::new();
        let mut accounts = Vec::with_capacity(self.buckets.len());
        let mut total: u128 = 0;

        for bucket in &self.buckets {
            if self.params.is_sunset(bucket.policy.hot.alg_id()) {
                return Err(StateError::TargetAlgorithmSunset(
                    bucket.policy.hot.alg_id(),
                ));
            }
            bucket
                .policy
                .hot
                .validate_for_registration()
                .map_err(StateError::InvalidKeyRegistration)?;

            if bucket.policy.guardians.len() > MAX_GUARDIANS {
                return Err(StateError::InvalidPolicy(format!(
                    "bucket {} has too many guardians",
                    bucket.name
                )));
            }
            if usize::from(bucket.policy.guardian_threshold) > bucket.policy.guardians.len() {
                return Err(StateError::InvalidPolicy(format!(
                    "bucket {} guardian_threshold exceeds guardians count",
                    bucket.name
                )));
            }

            let id = AccountId::from_policy(&bucket.policy);
            let mut seen_guardians = BTreeSet::new();
            for g in &bucket.policy.guardians {
                if *g == id {
                    return Err(StateError::InvalidPolicy(format!(
                        "bucket {} cannot list itself as a guardian",
                        bucket.name
                    )));
                }
                if !seen_guardians.insert(*g) {
                    return Err(StateError::DuplicateGuardian(*g));
                }
            }

            if !seen_ids.insert(id) {
                return Err(StateError::AccountAlreadyExists(id));
            }

            total = total
                .checked_add(u128::from(bucket.balance))
                .ok_or(StateError::ArithmeticOverflow)?;
            accounts.push((
                id,
                Account::new_genesis(bucket.policy.clone(), bucket.balance),
            ));
        }

        let expected = u128::from(TOTAL_SUPPLY);
        if total != expected {
            return Err(StateError::SupplyInvariantViolated {
                expected,
                actual: total,
            });
        }

        Ok(accounts)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use centrium_crypto::{HybridKeypair, SlhKeypair};

    use super::*;

    pub(crate) fn test_policy(seed: u8) -> AccountPolicy {
        let mut s_ed = [0u8; 32];
        s_ed[0] = seed;
        let mut s_pq = [0u8; 32];
        s_pq[0] = seed.wrapping_add(100);
        let hot = HybridKeypair::from_seeds(s_ed, s_pq)
            .expect("hybrid")
            .public_key()
            .to_key_entry();
        let recovery = *SlhKeypair::from_seeds(
            [seed; 24],
            [seed.wrapping_add(1); 24],
            [seed.wrapping_add(2); 24],
        )
        .expect("slh")
        .public_key();
        AccountPolicy::new(hot, recovery, Vec::new(), 0).expect("policy")
    }

    #[test]
    fn six_bucket_genesis_matches_total_supply_and_validates() {
        let policies = [
            test_policy(1),
            test_policy(2),
            test_policy(3),
            test_policy(4),
            test_policy(5),
            test_policy(6),
        ];
        let genesis = GenesisConfig::v01_six_buckets(
            ChainParams::default_for_chain(1),
            1_700_000_000_000,
            policies,
        );
        let accounts = genesis.validate().expect("valid genesis");
        assert_eq!(accounts.len(), 6);
        let sum: u128 = accounts.iter().map(|(_, a)| u128::from(a.balance)).sum();
        assert_eq!(sum, u128::from(TOTAL_SUPPLY));
    }

    #[test]
    fn genesis_rejects_wrong_supply_and_duplicate_buckets() {
        let policies = [
            test_policy(1),
            test_policy(2),
            test_policy(3),
            test_policy(4),
            test_policy(5),
            test_policy(6),
        ];
        let mut wrong_supply =
            GenesisConfig::v01_six_buckets(ChainParams::default_for_chain(1), 0, policies.clone());
        wrong_supply.buckets[0].balance -= 1;
        assert!(matches!(
            wrong_supply.validate(),
            Err(StateError::SupplyInvariantViolated { .. })
        ));

        let dup_policies = [
            policies[0].clone(),
            policies[0].clone(),
            policies[2].clone(),
            policies[3].clone(),
            policies[4].clone(),
            policies[5].clone(),
        ];
        let dup_genesis =
            GenesisConfig::v01_six_buckets(ChainParams::default_for_chain(1), 0, dup_policies);
        assert!(matches!(
            dup_genesis.validate(),
            Err(StateError::AccountAlreadyExists(_))
        ));
    }
}
