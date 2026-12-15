#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use bytes::BufMut;
use centrium_crypto::{KeyEntry, SlhPublicKey};
use commonware_codec::{
    Buf, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::codec_helpers::{
    encode_size_key_entry, encode_size_slh_pk, read_key_entry, read_slh_pk, write_key_entry,
    write_slh_pk,
};
use crate::ids::{AccountId, Hash32, MAX_GUARDIANS};

/// Key and guardian policy controlling an account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountPolicy {
    /// Active hot signing key (`alg_id = 0x01`, or rotated/migrated).
    pub hot: KeyEntry,
    /// Cold SLH-DSA recovery key (`PQ-Savior`, `alg_id = 0x02`).
    pub recovery: SlhPublicKey,
    /// Optional guardian accounts (`0..=3`).
    pub guardians: Vec<AccountId>,
    /// Number of guardian approvals required (`<= guardians.len()`).
    pub guardian_threshold: u8,
}

impl AccountPolicy {
    /// Constructs a validated [`AccountPolicy`].
    pub fn new(
        hot: KeyEntry,
        recovery: SlhPublicKey,
        guardians: Vec<AccountId>,
        guardian_threshold: u8,
    ) -> Result<Self, CodecError> {
        hot.validate_lengths()
            .map_err(|_| CodecError::Invalid("AccountPolicy", "invalid hot key length"))?;
        if guardians.len() > MAX_GUARDIANS {
            return Err(CodecError::InvalidLength(guardians.len()));
        }
        if usize::from(guardian_threshold) > guardians.len() {
            return Err(CodecError::Invalid(
                "AccountPolicy",
                "guardian_threshold exceeds guardians length",
            ));
        }
        Ok(Self {
            hot,
            recovery,
            guardians,
            guardian_threshold,
        })
    }

    /// Computes the canonical immutable [`AccountId`] for an initial policy (`SHA-256("CRX-ACC" || encode(policy))`).
    pub fn account_id(&self) -> AccountId {
        let encoded = self.encode();
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"CRX-ACC")
            .chain_update(encoded.as_ref())
            .finalize()
            .into();
        AccountId(digest)
    }
}

impl AccountId {
    /// Derives the immutable [`AccountId`] from an initial [`AccountPolicy`].
    pub fn from_policy(policy: &AccountPolicy) -> Self {
        policy.account_id()
    }
}

impl EncodeSize for AccountPolicy {
    fn encode_size(&self) -> usize {
        encode_size_key_entry(&self.hot)
            + encode_size_slh_pk()
            + self.guardians.encode_size()
            + self.guardian_threshold.encode_size()
    }
}

impl Write for AccountPolicy {
    fn write(&self, buf: &mut impl BufMut) {
        write_key_entry(&self.hot, buf);
        write_slh_pk(&self.recovery, buf);
        self.guardians.write(buf);
        self.guardian_threshold.write(buf);
    }
}

impl Read for AccountPolicy {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let hot = read_key_entry(buf)?;
        let recovery = read_slh_pk(buf)?;
        let guardians = Vec::<AccountId>::read_cfg(buf, &(RangeCfg::new(0..=MAX_GUARDIANS), ()))?;
        let guardian_threshold = u8::read(buf)?;
        if usize::from(guardian_threshold) > guardians.len() {
            return Err(CodecError::Invalid(
                "AccountPolicy",
                "guardian_threshold exceeds guardians length",
            ));
        }
        Ok(Self {
            hot,
            recovery,
            guardians,
            guardian_threshold,
        })
    }
}

/// On-chain `$CRX v3` account state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Active key & guardian policy (immutable `AccountId` comes from initial policy).
    pub policy: AccountPolicy,
    /// Spendable balance in base units (`1 CRX = 10^9`).
    pub balance: u64,
    /// Balance locked by unmatured `Pending` transfers and Frontier escrows.
    pub locked: u64,
    /// Refundable anti-spam deposit held for account creation (`0.5 CRX` or `0` for genesis).
    pub deposit: u64,
    /// Next expected transaction nonce.
    pub nonce: u64,
    /// Whether transfers from this account are currently frozen.
    pub frozen: bool,
    /// Block height at which the account was frozen (or `0`).
    pub frozen_at: u64,
    /// Block height of last `Unfreeze` (used for 60-block freeze cooldown).
    pub unfrozen_at: Option<u64>,
}

impl Account {
    /// Creates a genesis bucket account with an initial `balance`.
    pub const fn new_genesis(policy: AccountPolicy, balance: u64) -> Self {
        Self {
            policy,
            balance,
            locked: 0,
            deposit: 0,
            nonce: 0,
            frozen: false,
            frozen_at: 0,
            unfrozen_at: None,
        }
    }

    /// Creates a newly registered account holding a refundable `deposit`.
    pub const fn new_created(policy: AccountPolicy, deposit: u64) -> Self {
        Self {
            policy,
            balance: 0,
            locked: 0,
            deposit,
            nonce: 0,
            frozen: false,
            frozen_at: 0,
            unfrozen_at: None,
        }
    }
}

impl EncodeSize for Account {
    fn encode_size(&self) -> usize {
        self.policy.encode_size()
            + self.balance.encode_size()
            + self.locked.encode_size()
            + self.deposit.encode_size()
            + self.nonce.encode_size()
            + self.frozen.encode_size()
            + self.frozen_at.encode_size()
            + self.unfrozen_at.encode_size()
    }
}

impl Write for Account {
    fn write(&self, buf: &mut impl BufMut) {
        self.policy.write(buf);
        self.balance.write(buf);
        self.locked.write(buf);
        self.deposit.write(buf);
        self.nonce.write(buf);
        self.frozen.write(buf);
        self.frozen_at.write(buf);
        self.unfrozen_at.write(buf);
    }
}

impl Read for Account {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            policy: AccountPolicy::read(buf)?,
            balance: u64::read(buf)?,
            locked: u64::read(buf)?,
            deposit: u64::read(buf)?,
            nonce: u64::read(buf)?,
            frozen: bool::read(buf)?,
            frozen_at: u64::read(buf)?,
            unfrozen_at: Option::<u64>::read(buf)?,
        })
    }
}

/// Pending large transfer to a non-contact recipient, held during the undo window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Pending {
    /// Deterministic identifier (`SHA-256("CRX-PEND" || tx_hash)`).
    pub id: Hash32,
    /// Sender account identifier.
    pub from: AccountId,
    /// Recipient account identifier.
    pub to: AccountId,
    /// Amount locked for release at `release_h`.
    pub amount: u64,
    /// Block height at which the transfer matures and executes in `begin_block`.
    pub release_h: u64,
}

impl Pending {
    /// Computes the deterministic pending transfer ID from the originating `tx_hash`.
    pub fn compute_id(tx_hash: &Hash32) -> Hash32 {
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"CRX-PEND")
            .chain_update(tx_hash.as_bytes())
            .finalize()
            .into();
        Hash32(digest)
    }
}

impl FixedSize for Pending {
    const SIZE: usize = Hash32::SIZE + AccountId::SIZE + AccountId::SIZE + u64::SIZE + u64::SIZE;
}

impl Write for Pending {
    fn write(&self, buf: &mut impl BufMut) {
        self.id.write(buf);
        self.from.write(buf);
        self.to.write(buf);
        self.amount.write(buf);
        self.release_h.write(buf);
    }
}

impl Read for Pending {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            id: Hash32::read(buf)?,
            from: AccountId::read(buf)?,
            to: AccountId::read(buf)?,
            amount: u64::read(buf)?,
            release_h: u64::read(buf)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use centrium_crypto::{HybridKeypair, MLDSA65_PK_LEN, SlhKeypair};
    use commonware_codec::{Copying, DecodeExt};

    fn sample_policy() -> AccountPolicy {
        let hot = HybridKeypair::from_seeds([1u8; 32], [2u8; 32])
            .expect("hybrid")
            .public_key()
            .to_key_entry();
        let recovery = *SlhKeypair::from_seeds([3u8; 24], [4u8; 24], [5u8; 24])
            .expect("slh")
            .public_key();
        AccountPolicy::new(hot, recovery, vec![AccountId([9u8; 32])], 1).expect("policy")
    }

    #[test]
    fn account_policy_account_and_pending_roundtrip() {
        let policy = sample_policy();
        let enc_p = policy.encode();
        assert_eq!(enc_p.len(), policy.encode_size());
        assert_eq!(
            AccountPolicy::decode(Copying(enc_p.as_ref())).expect("decode policy"),
            policy
        );

        let id = AccountId::from_policy(&policy);
        let mut rotated = policy.clone();
        rotated.hot = HybridKeypair::from_seeds([6u8; 32], [7u8; 32])
            .expect("hybrid")
            .public_key()
            .to_key_entry();
        assert_ne!(id, AccountId::from_policy(&rotated));
        assert_eq!(id, policy.account_id());

        let mut acc = Account::new_created(policy, 500_000_000);
        acc.unfrozen_at = Some(120);
        let enc_a = acc.encode();
        assert_eq!(enc_a.len(), acc.encode_size());
        assert_eq!(
            Account::decode(Copying(enc_a.as_ref())).expect("decode account"),
            acc
        );

        let pending = Pending {
            id: Pending::compute_id(&Hash32([0x55; 32])),
            from: id,
            to: AccountId([0x66; 32]),
            amount: 2_000_000_000_000,
            release_h: 43_300,
        };
        let enc_pend = pending.encode();
        assert_eq!(enc_pend.len(), Pending::SIZE);
        assert_eq!(
            Pending::decode(Copying(enc_pend.as_ref())).expect("decode pending"),
            pending
        );
    }

    #[test]
    fn rejects_invalid_policies_and_trailing_or_truncated_bytes() {
        let valid = sample_policy();
        let bad_hot = KeyEntry::Hybrid {
            pk_ed: [1u8; 32],
            pk_mldsa: vec![0u8; MLDSA65_PK_LEN - 1],
        };
        assert!(AccountPolicy::new(bad_hot, valid.recovery, vec![], 0).is_err());
        assert!(AccountPolicy::new(valid.hot.clone(), valid.recovery, vec![], 1).is_err());
        assert!(
            AccountPolicy::new(
                valid.hot.clone(),
                valid.recovery,
                vec![AccountId::ZERO; 4],
                1
            )
            .is_err()
        );

        let enc = valid.encode();
        assert!(AccountPolicy::decode(Copying(&enc[..enc.len() - 1])).is_err());
        let mut extra = enc.to_vec();
        extra.push(0x00);
        assert!(AccountPolicy::decode(Copying(extra.as_slice())).is_err());
    }
}
