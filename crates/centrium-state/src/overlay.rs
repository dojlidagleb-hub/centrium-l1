use std::collections::BTreeMap;

use centrium_types::{Account, AccountId, Hash32, Pending, TOTAL_SUPPLY, merkle_root};
use commonware_codec::{Copying, DecodeExt, Encode};
use redb::{ReadTransaction, ReadableTable, TableDefinition};

use crate::error::StateError;
use crate::params::ChainParams;
use crate::storage::{
    ACCOUNTS_TABLE, CONTACTS_TABLE, META_BURNED, META_CHAIN_ID, META_CREATE_DEPOSIT,
    META_MIN_BASE_FEE, META_SUNSET_ALGS, META_TABLE, META_UNDO_BLOCKS, META_UNFREEZE_COOLDOWN,
    PENDING_TABLE, StateStore, SupplyAudit, contact_key, decode_sunset_algs, decode_u64_meta,
    read_meta_u64, state_leaf_hash,
};

/// Deterministic in-memory state delta batch applied atomically to `redb`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateBatch {
    /// Deltas for `accounts` (`Some(bytes)` = upsert, `None` = delete).
    pub accounts: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Deltas for `contacts` (`Some([1])` = insert, `None` = delete).
    pub contacts: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Deltas for `pending` (`Some(bytes)` = insert, `None` = remove).
    pub pending: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Deltas for `meta` (`Some(bytes)` = insert/update, `None` = delete).
    pub meta: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl StateBatch {
    /// Returns `true` when this batch stages no table modifications.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.contacts.is_empty()
            && self.pending.is_empty()
            && self.meta.is_empty()
    }

    /// Merges all staged deltas from `other` on top of `self`.
    pub fn apply_batch(&mut self, other: &Self) {
        for (k, v) in &other.accounts {
            self.accounts.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.contacts {
            self.contacts.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.pending {
            self.pending.insert(k.clone(), v.clone());
        }
        for (k, v) in &other.meta {
            self.meta.insert(k.clone(), v.clone());
        }
    }

    /// Reads an account through `self`, then `base`, falling back to `read_txn`.
    pub fn get_account_with_base(
        &self,
        base: &Self,
        read_txn: &ReadTransaction,
        id: &AccountId,
    ) -> Result<Option<Account>, StateError> {
        let key = id.as_bytes().as_slice();
        if let Some(entry) = resolve_overlay_bytes(&self.accounts, &base.accounts, key) {
            return match entry {
                Some(bytes) => Ok(Some(Account::decode(Copying(bytes))?)),
                None => Ok(None),
            };
        }
        let table = read_txn.open_table(ACCOUNTS_TABLE)?;
        match table.get(key)? {
            Some(guard) => Ok(Some(Account::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Reads an account through the overlay first, falling back to `read_txn`.
    pub fn get_account(
        &self,
        read_txn: &ReadTransaction,
        id: &AccountId,
    ) -> Result<Option<Account>, StateError> {
        let key = id.as_bytes().as_slice();
        if let Some(entry) = self.accounts.get(key) {
            return match entry {
                Some(bytes) => Ok(Some(Account::decode(Copying(bytes.as_slice()))?)),
                None => Ok(None),
            };
        }
        let table = read_txn.open_table(ACCOUNTS_TABLE)?;
        match table.get(key)? {
            Some(guard) => Ok(Some(Account::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Stages an account upsert into the overlay.
    pub fn put_account(&mut self, id: &AccountId, account: &Account) {
        self.accounts
            .insert(id.as_bytes().to_vec(), Some(account.encode().to_vec()));
    }

    /// Checks directed contact `(from, to)` through `self`, then `base`, then `read_txn`.
    pub fn has_contact_with_base(
        &self,
        base: &Self,
        read_txn: &ReadTransaction,
        from: &AccountId,
        to: &AccountId,
    ) -> Result<bool, StateError> {
        let key = contact_key(from, to);
        if let Some(entry) = resolve_overlay_bytes(&self.contacts, &base.contacts, key.as_slice()) {
            return Ok(entry.is_some());
        }
        let table = read_txn.open_table(CONTACTS_TABLE)?;
        Ok(table.get(key.as_slice())?.is_some())
    }

    /// Checks directed contact `(from, to)` through the overlay first, then `read_txn`.
    pub fn has_contact(
        &self,
        read_txn: &ReadTransaction,
        from: &AccountId,
        to: &AccountId,
    ) -> Result<bool, StateError> {
        let key = contact_key(from, to);
        if let Some(entry) = self.contacts.get(key.as_slice()) {
            return Ok(entry.is_some());
        }
        let table = read_txn.open_table(CONTACTS_TABLE)?;
        Ok(table.get(key.as_slice())?.is_some())
    }

    /// Stages a directed contact `(from, to)` into the overlay.
    pub fn insert_contact(&mut self, from: &AccountId, to: &AccountId) {
        let key = contact_key(from, to);
        self.contacts.insert(key.to_vec(), Some(vec![1u8]));
    }

    /// Reads a pending transfer through `self`, then `base`, then `read_txn`.
    pub fn get_pending_with_base(
        &self,
        base: &Self,
        read_txn: &ReadTransaction,
        id: &Hash32,
    ) -> Result<Option<Pending>, StateError> {
        let key = id.as_bytes().as_slice();
        if let Some(entry) = resolve_overlay_bytes(&self.pending, &base.pending, key) {
            return match entry {
                Some(bytes) => Ok(Some(Pending::decode(Copying(bytes))?)),
                None => Ok(None),
            };
        }
        let table = read_txn.open_table(PENDING_TABLE)?;
        match table.get(key)? {
            Some(guard) => Ok(Some(Pending::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Reads a pending transfer through the overlay first, then `read_txn`.
    pub fn get_pending(
        &self,
        read_txn: &ReadTransaction,
        id: &Hash32,
    ) -> Result<Option<Pending>, StateError> {
        let key = id.as_bytes().as_slice();
        if let Some(entry) = self.pending.get(key) {
            return match entry {
                Some(bytes) => Ok(Some(Pending::decode(Copying(bytes.as_slice()))?)),
                None => Ok(None),
            };
        }
        let table = read_txn.open_table(PENDING_TABLE)?;
        match table.get(key)? {
            Some(guard) => Ok(Some(Pending::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Stages a pending transfer insert into the overlay.
    pub fn put_pending(&mut self, pending: &Pending) {
        self.pending.insert(
            pending.id.as_bytes().to_vec(),
            Some(pending.encode().to_vec()),
        );
    }

    /// Stages removal of a pending transfer from the overlay.
    pub fn remove_pending(&mut self, id: &Hash32) {
        self.pending.insert(id.as_bytes().to_vec(), None);
    }

    /// Stages an 8-byte little-endian `u64` metadata update into the overlay.
    pub fn set_meta_u64(&mut self, key: &[u8], value: u64) {
        self.meta
            .insert(key.to_vec(), Some(value.to_le_bytes().to_vec()));
    }

    /// Computes the merged canonical `state_root` over `read_txn` plus this batch.
    pub fn compute_state_root(&self, read_txn: &ReadTransaction) -> Result<Hash32, StateError> {
        let mut leaves = Vec::new();
        collect_merged_leaves(
            read_txn,
            ACCOUNTS_TABLE,
            "accounts",
            &self.accounts,
            &mut leaves,
        )?;
        collect_merged_leaves(
            read_txn,
            CONTACTS_TABLE,
            "contacts",
            &self.contacts,
            &mut leaves,
        )?;
        collect_merged_leaves(
            read_txn,
            PENDING_TABLE,
            "pending",
            &self.pending,
            &mut leaves,
        )?;
        collect_merged_leaves(read_txn, META_TABLE, "meta", &self.meta, &mut leaves)?;
        Ok(merkle_root(&leaves))
    }

    /// Verifies the `$CRX` supply invariant over `read_txn` merged with this batch.
    pub fn verify_supply_invariant(
        &self,
        read_txn: &ReadTransaction,
    ) -> Result<SupplyAudit, StateError> {
        let burned = u128::from(read_overlay_meta_u64(read_txn, &self.meta, META_BURNED)?);

        let merged_accounts = merge_table(read_txn, ACCOUNTS_TABLE, &self.accounts)?;
        let mut locked_by_owner = BTreeMap::<AccountId, u128>::new();
        let mut sum_balance: u128 = 0;
        let mut sum_locked: u128 = 0;
        let mut sum_deposits: u128 = 0;
        for (address, val) in &merged_accounts {
            let acc = Account::decode(Copying(val.as_slice()))?;
            if acc.locked != 0 {
                let owner = AccountId(
                    address
                        .as_slice()
                        .try_into()
                        .map_err(|_| StateError::Codec("account id length".into()))?,
                );
                locked_by_owner.insert(owner, u128::from(acc.locked));
            }
            sum_balance = sum_balance
                .checked_add(u128::from(acc.balance))
                .ok_or(StateError::ArithmeticOverflow)?;
            sum_locked = sum_locked
                .checked_add(u128::from(acc.locked))
                .ok_or(StateError::ArithmeticOverflow)?;
            sum_deposits = sum_deposits
                .checked_add(u128::from(acc.deposit))
                .ok_or(StateError::ArithmeticOverflow)?;
        }

        let merged_pending = merge_table(read_txn, PENDING_TABLE, &self.pending)?;
        let mut obligations = BTreeMap::<AccountId, u128>::new();
        let mut sum_pending: u128 = 0;
        for val in merged_pending.values() {
            let pending = Pending::decode(Copying(val.as_slice()))?;
            *obligations.entry(pending.from).or_default() += u128::from(pending.amount);
            sum_pending = sum_pending
                .checked_add(u128::from(pending.amount))
                .ok_or(StateError::ArithmeticOverflow)?;
        }

        let mut sum_frontier = 0u128;
        for (key, value) in merge_table(read_txn, META_TABLE, &self.meta)? {
            if key.starts_with(crate::engine::frontier::LIVE) {
                let (owner, amount) = centrium_frontier::Book::stored_liability(&value)?;
                if amount != 0 {
                    sum_frontier += u128::from(amount);
                    *obligations.entry(AccountId(owner)).or_default() += u128::from(amount);
                }
            }
        }
        if sum_locked != sum_pending + sum_frontier || locked_by_owner != obligations {
            return Err(StateError::LockedPendingMismatch {
                sum_locked,
                sum_pending,
                sum_frontier,
            });
        }

        let audit = SupplyAudit {
            sum_balance,
            sum_locked,
            sum_deposits,
            burned,
            sum_pending,
            sum_frontier,
        };
        let expected = u128::from(TOTAL_SUPPLY);
        let actual = audit.total();
        if actual != expected {
            return Err(StateError::SupplyInvariantViolated { expected, actual });
        }

        Ok(audit)
    }
}

fn resolve_overlay_bytes<'a>(
    top: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    base: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    key: &[u8],
) -> Option<Option<&'a [u8]>> {
    if let Some(entry) = top.get(key) {
        return Some(entry.as_deref());
    }
    base.get(key).map(|entry| entry.as_deref())
}

pub(crate) fn read_overlay_meta_u64(
    read_txn: &ReadTransaction,
    delta: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    key: &[u8],
) -> Result<u64, StateError> {
    if let Some(entry) = delta.get(key) {
        let bytes = entry.as_ref().ok_or(StateError::NotInitialized)?;
        return decode_u64_meta(bytes.as_slice());
    }
    let meta = read_txn.open_table(META_TABLE)?;
    read_meta_u64(&meta, key)
}

pub(crate) fn read_overlay_chain_params(
    read_txn: &ReadTransaction,
    base: &StateBatch,
) -> Result<ChainParams, StateError> {
    let chain_id = read_overlay_meta_u64(read_txn, &base.meta, META_CHAIN_ID)?;
    let min_base_fee = read_overlay_meta_u64(read_txn, &base.meta, META_MIN_BASE_FEE)?;
    let undo_blocks = read_overlay_meta_u64(read_txn, &base.meta, META_UNDO_BLOCKS)?;
    let create_account_deposit = read_overlay_meta_u64(read_txn, &base.meta, META_CREATE_DEPOSIT)?;
    let unfreeze_cooldown_blocks =
        read_overlay_meta_u64(read_txn, &base.meta, META_UNFREEZE_COOLDOWN)?;
    let sunset_bytes = if let Some(entry) = base.meta.get(META_SUNSET_ALGS) {
        entry.clone().ok_or(StateError::NotInitialized)?
    } else {
        let meta = read_txn.open_table(META_TABLE)?;
        meta.get(META_SUNSET_ALGS)?
            .ok_or(StateError::NotInitialized)?
            .value()
            .to_vec()
    };
    let sunset_algs = decode_sunset_algs(&sunset_bytes)?;
    Ok(ChainParams {
        chain_id,
        min_base_fee,
        undo_blocks,
        create_account_deposit,
        unfreeze_cooldown_blocks,
        sunset_algs,
    })
}

pub(crate) fn list_merged_pendings(
    read_txn: &ReadTransaction,
    base: &StateBatch,
) -> Result<Vec<Pending>, StateError> {
    let merged = merge_table(read_txn, PENDING_TABLE, &base.pending)?;
    let mut out = Vec::with_capacity(merged.len());
    for val in merged.values() {
        out.push(Pending::decode(Copying(val.as_slice()))?);
    }
    Ok(out)
}

fn merge_table(
    read_txn: &ReadTransaction,
    def: TableDefinition<&'static [u8], &'static [u8]>,
    delta: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, StateError> {
    let table = read_txn.open_table(def)?;
    let mut merged = BTreeMap::new();
    for entry in table.iter()? {
        let (k, v) = entry?;
        merged.insert(k.value().to_vec(), v.value().to_vec());
    }
    for (k, v_opt) in delta {
        match v_opt {
            Some(v) => {
                merged.insert(k.clone(), v.clone());
            }
            None => {
                merged.remove(k);
            }
        }
    }
    Ok(merged)
}

fn collect_merged_leaves(
    read_txn: &ReadTransaction,
    def: TableDefinition<&'static [u8], &'static [u8]>,
    table_name: &str,
    delta: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    out: &mut Vec<Hash32>,
) -> Result<(), StateError> {
    let merged = merge_table(read_txn, def, delta)?;
    for (k, v) in merged {
        out.push(state_leaf_hash(table_name, &k, &v));
    }
    Ok(())
}

fn apply_table_delta(
    write_txn: &redb::WriteTransaction,
    def: TableDefinition<&'static [u8], &'static [u8]>,
    delta: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<(), StateError> {
    if delta.is_empty() {
        return Ok(());
    }
    let mut table = write_txn.open_table(def)?;
    for (k, v_opt) in delta {
        match v_opt {
            Some(v) => {
                table.insert(k.as_slice(), v.as_slice())?;
            }
            None => {
                let _ = table.remove(k.as_slice())?;
            }
        }
    }
    Ok(())
}

impl StateStore {
    /// Atomically commits a [`StateBatch`] in one `redb` write transaction and returns the new `state_root`.
    pub fn commit(&self, batch: &StateBatch) -> Result<Hash32, StateError> {
        let write_txn = self.db.begin_write()?;
        apply_table_delta(&write_txn, ACCOUNTS_TABLE, &batch.accounts)?;
        apply_table_delta(&write_txn, CONTACTS_TABLE, &batch.contacts)?;
        apply_table_delta(&write_txn, PENDING_TABLE, &batch.pending)?;
        apply_table_delta(&write_txn, META_TABLE, &batch.meta)?;
        write_txn.commit()?;
        self.state_root()
    }
}

#[cfg(test)]
mod tests {
    use redb::ReadableDatabase;

    use super::*;
    use crate::params::ChainParams;
    use crate::params::GenesisConfig;
    use crate::params::tests::test_policy;

    #[test]
    fn overlay_state_root_matches_committed_state_root() {
        let policies = [
            test_policy(1),
            test_policy(2),
            test_policy(3),
            test_policy(4),
            test_policy(5),
            test_policy(6),
        ];
        let genesis =
            GenesisConfig::v01_six_buckets(ChainParams::default_for_chain(1), 100, policies);
        let store = StateStore::in_memory().expect("store");
        store.init_genesis(&genesis).expect("genesis");

        let from = AccountId::from_policy(&genesis.buckets[0].policy);
        let to = AccountId::from_policy(&genesis.buckets[1].policy);

        let mut batch = StateBatch::default();
        let read_txn = store.db.begin_read().expect("read_txn");
        let mut from_acc = batch
            .get_account(&read_txn, &from)
            .expect("get")
            .expect("exists");
        let mut to_acc = batch
            .get_account(&read_txn, &to)
            .expect("get")
            .expect("exists");
        from_acc.balance -= 1_000_000;
        to_acc.balance += 999_000;
        batch.put_account(&from, &from_acc);
        batch.put_account(&to, &to_acc);
        batch.insert_contact(&from, &to);
        batch.set_meta_u64(META_BURNED, 1_000);

        let preview_root = batch.compute_state_root(&read_txn).expect("preview root");
        batch
            .verify_supply_invariant(&read_txn)
            .expect("overlay invariant");
        drop(read_txn);

        let committed_root = store.commit(&batch).expect("commit");
        assert_eq!(preview_root, committed_root);
        store.verify_supply_invariant().expect("store invariant");
    }
}
