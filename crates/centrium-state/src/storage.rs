use std::path::Path;

use centrium_crypto::AlgId;
use centrium_types::{Account, AccountId, Hash32, Pending, TOTAL_SUPPLY, merkle_root};
use commonware_codec::{Copying, DecodeExt, Encode};
use redb::backends::InMemoryBackend;
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};

use crate::error::StateError;
use crate::params::{ChainParams, GenesisConfig};

pub(crate) const ACCOUNTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("accounts");
pub(crate) const CONTACTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("contacts");
pub(crate) const PENDING_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("pending");
pub(crate) const META_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("meta");

pub(crate) const TABLE_ORDER: [&str; 4] = ["accounts", "contacts", "pending", "meta"];

pub(crate) const META_BURNED: &[u8] = b"burned";
pub(crate) const META_CHAIN_ID: &[u8] = b"chain_id";
pub(crate) const META_CREATE_DEPOSIT: &[u8] = b"create_account_deposit";
pub(crate) const META_HEIGHT: &[u8] = b"height";
pub(crate) const META_LAST_TIMESTAMP_MS: &[u8] = b"last_timestamp_ms";
pub(crate) const META_MIN_BASE_FEE: &[u8] = b"min_base_fee";
pub(crate) const META_SUNSET_ALGS: &[u8] = b"sunset_algs";
pub(crate) const META_UNDO_BLOCKS: &[u8] = b"undo_blocks";
pub(crate) const META_UNFREEZE_COOLDOWN: &[u8] = b"unfreeze_cooldown_blocks";

/// Builds the 64-byte key `(from[32] || to[32])` for the `contacts` table.
pub(crate) fn contact_key(from: &AccountId, to: &AccountId) -> [u8; 64] {
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(from.as_bytes());
    key[32..].copy_from_slice(to.as_bytes());
    key
}

/// Computes the domain-separated Merkle leaf hash for a `(table_name, key, value)` entry.
pub(crate) fn state_leaf_hash(table_name: &str, key: &[u8], value: &[u8]) -> Hash32 {
    let table_len = (table_name.len() as u32).to_le_bytes();
    let key_len = (key.len() as u32).to_le_bytes();
    let val_len = (value.len() as u32).to_le_bytes();
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"CRX-STATE-LEAF")
        .chain_update(table_len)
        .chain_update(table_name.as_bytes())
        .chain_update(key_len)
        .chain_update(key)
        .chain_update(val_len)
        .chain_update(value)
        .finalize()
        .into();
    Hash32(digest)
}

pub(crate) fn decode_u64_meta(bytes: &[u8]) -> Result<u64, StateError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StateError::Codec("expected 8-byte little-endian u64 meta".to_owned()))?;
    Ok(u64::from_le_bytes(arr))
}

pub(crate) fn encode_sunset_algs(algs: &[AlgId]) -> Vec<u8> {
    let mut raw: Vec<u8> = algs.iter().map(|a| a.as_u8()).collect();
    raw.sort_unstable();
    raw.dedup();
    raw
}

pub(crate) fn decode_sunset_algs(bytes: &[u8]) -> Result<Vec<AlgId>, StateError> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        out.push(AlgId::try_from(b)?);
    }
    Ok(out)
}

pub(crate) fn read_meta_u64(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<u64, StateError> {
    let guard = table.get(key)?.ok_or(StateError::NotInitialized)?;
    decode_u64_meta(guard.value())
}

pub(crate) fn read_chain_params_from_txn(
    read_txn: &ReadTransaction,
) -> Result<ChainParams, StateError> {
    let meta = read_txn.open_table(META_TABLE)?;
    let chain_id = read_meta_u64(&meta, META_CHAIN_ID)?;
    let min_base_fee = read_meta_u64(&meta, META_MIN_BASE_FEE)?;
    let undo_blocks = read_meta_u64(&meta, META_UNDO_BLOCKS)?;
    let create_account_deposit = read_meta_u64(&meta, META_CREATE_DEPOSIT)?;
    let unfreeze_cooldown_blocks = read_meta_u64(&meta, META_UNFREEZE_COOLDOWN)?;
    let sunset_bytes = meta
        .get(META_SUNSET_ALGS)?
        .ok_or(StateError::NotInitialized)?;
    let sunset_algs = decode_sunset_algs(sunset_bytes.value())?;

    Ok(ChainParams {
        chain_id,
        min_base_fee,
        undo_blocks,
        create_account_deposit,
        unfreeze_cooldown_blocks,
        sunset_algs,
    })
}

/// Summary of the `$CRX v3` token supply accounting across all persisted state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupplyAudit {
    /// Sum of spendable `account.balance`.
    pub sum_balance: u128,
    /// Sum of `account.locked`.
    pub sum_locked: u128,
    /// Sum of refundable `account.deposit`.
    pub sum_deposits: u128,
    /// Cumulative burned base fees in `meta`.
    pub burned: u128,
    /// Sum of active `pending.amount` across all `pending` rows.
    pub sum_pending: u128,
}

impl SupplyAudit {
    /// Total accounted `$CRX` base units (`sum_balance + sum_locked + burned + sum_deposits`).
    pub const fn total(&self) -> u128 {
        self.sum_balance + self.sum_locked + self.burned + self.sum_deposits
    }
}

/// Persistent `redb`-backed `$CRX v3` ledger state store.
pub struct StateStore {
    pub(crate) db: Database,
}

impl StateStore {
    /// Opens an existing `redb` database at `path` or initializes a new empty store.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, StateError> {
        let db = Database::create(path)?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Creates an ephemeral in-memory `redb` store using [`InMemoryBackend`].
    pub fn in_memory() -> Result<Self, StateError> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    fn ensure_tables(&self) -> Result<(), StateError> {
        let write_txn = self.db.begin_write()?;
        {
            let _ = write_txn.open_table(ACCOUNTS_TABLE)?;
            let _ = write_txn.open_table(CONTACTS_TABLE)?;
            let _ = write_txn.open_table(PENDING_TABLE)?;
            let _ = write_txn.open_table(META_TABLE)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Initializes genesis buckets and metadata atomically in one `redb` write transaction.
    pub fn init_genesis(&self, genesis: &GenesisConfig) -> Result<Hash32, StateError> {
        if self.is_initialized()? {
            return Err(StateError::AlreadyInitialized);
        }
        let accounts = genesis.validate()?;
        let encoded_sunset = encode_sunset_algs(&genesis.params.sunset_algs);

        let write_txn = self.db.begin_write()?;
        {
            let mut accounts_tbl = write_txn.open_table(ACCOUNTS_TABLE)?;
            let mut meta_tbl = write_txn.open_table(META_TABLE)?;
            if meta_tbl.get(META_CHAIN_ID)?.is_some() {
                return Err(StateError::AlreadyInitialized);
            }

            for (id, acc) in accounts {
                let enc = acc.encode();
                accounts_tbl.insert(id.as_bytes().as_slice(), enc.as_ref())?;
            }

            meta_tbl.insert(META_CHAIN_ID, &genesis.params.chain_id.to_le_bytes()[..])?;
            meta_tbl.insert(META_HEIGHT, &0u64.to_le_bytes()[..])?;
            meta_tbl.insert(
                META_LAST_TIMESTAMP_MS,
                &genesis.genesis_timestamp_ms.to_le_bytes()[..],
            )?;
            meta_tbl.insert(META_BURNED, &0u64.to_le_bytes()[..])?;
            meta_tbl.insert(
                META_MIN_BASE_FEE,
                &genesis.params.min_base_fee.to_le_bytes()[..],
            )?;
            meta_tbl.insert(
                META_UNDO_BLOCKS,
                &genesis.params.undo_blocks.to_le_bytes()[..],
            )?;
            meta_tbl.insert(
                META_CREATE_DEPOSIT,
                &genesis.params.create_account_deposit.to_le_bytes()[..],
            )?;
            meta_tbl.insert(
                META_UNFREEZE_COOLDOWN,
                &genesis.params.unfreeze_cooldown_blocks.to_le_bytes()[..],
            )?;
            meta_tbl.insert(META_SUNSET_ALGS, encoded_sunset.as_slice())?;
        }
        write_txn.commit()?;
        self.state_root()
    }

    /// Returns `true` if genesis metadata has been committed.
    pub fn is_initialized(&self) -> Result<bool, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        Ok(meta.get(META_CHAIN_ID)?.is_some())
    }

    /// Returns the last committed block height (`0` immediately after genesis).
    pub fn height(&self) -> Result<u64, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        read_meta_u64(&meta, META_HEIGHT)
    }

    /// Returns cumulative burned base fees across all committed blocks.
    pub fn burned(&self) -> Result<u64, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        read_meta_u64(&meta, META_BURNED)
    }

    /// Returns the last committed block timestamp in Unix milliseconds.
    pub fn last_timestamp_ms(&self) -> Result<u64, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        read_meta_u64(&meta, META_LAST_TIMESTAMP_MS)
    }

    /// Reads the active [`ChainParams`] from `meta`.
    pub fn chain_params(&self) -> Result<ChainParams, StateError> {
        let read_txn = self.db.begin_read()?;
        read_chain_params_from_txn(&read_txn)
    }

    /// Updates `meta.sunset_algs` atomically (governance/testing) and returns the new `state_root`.
    pub fn set_sunset_algs(&self, algs: &[AlgId]) -> Result<Hash32, StateError> {
        if !self.is_initialized()? {
            return Err(StateError::NotInitialized);
        }
        let encoded = encode_sunset_algs(algs);
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(META_TABLE)?;
            meta.insert(META_SUNSET_ALGS, encoded.as_slice())?;
        }
        write_txn.commit()?;
        self.state_root()
    }

    /// Looks up an account by [`AccountId`].
    pub fn get_account(&self, id: &AccountId) -> Result<Option<Account>, StateError> {
        let read_txn = self.db.begin_read()?;
        let accounts = read_txn.open_table(ACCOUNTS_TABLE)?;
        match accounts.get(id.as_bytes().as_slice())? {
            Some(guard) => Ok(Some(Account::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Checks whether directed contact `(from, to)` is recorded in `contacts`.
    pub fn has_contact(&self, from: &AccountId, to: &AccountId) -> Result<bool, StateError> {
        let read_txn = self.db.begin_read()?;
        let contacts = read_txn.open_table(CONTACTS_TABLE)?;
        let key = contact_key(from, to);
        Ok(contacts.get(key.as_slice())?.is_some())
    }

    /// Looks up a pending transfer by [`Hash32`] identifier.
    pub fn get_pending(&self, id: &Hash32) -> Result<Option<Pending>, StateError> {
        let read_txn = self.db.begin_read()?;
        let pending = read_txn.open_table(PENDING_TABLE)?;
        match pending.get(id.as_bytes().as_slice())? {
            Some(guard) => Ok(Some(Pending::decode(Copying(guard.value()))?)),
            None => Ok(None),
        }
    }

    /// Returns all active [`Pending`] entries ordered deterministically by `Pending::id`.
    pub fn list_pendings(&self) -> Result<Vec<Pending>, StateError> {
        let read_txn = self.db.begin_read()?;
        let pending_tbl = read_txn.open_table(PENDING_TABLE)?;
        let mut out = Vec::new();
        for entry in pending_tbl.iter()? {
            let (_, val) = entry?;
            out.push(Pending::decode(Copying(val.value()))?);
        }
        Ok(out)
    }

    /// Computes the canonical binary SHA-256 Merkle root over all sorted `(table, key, value)` entries.
    pub fn state_root(&self) -> Result<Hash32, StateError> {
        let read_txn = self.db.begin_read()?;
        let tables = [ACCOUNTS_TABLE, CONTACTS_TABLE, PENDING_TABLE, META_TABLE];
        let mut leaves = Vec::new();
        for (name, def) in TABLE_ORDER.iter().zip(tables.iter()) {
            let table = read_txn.open_table(*def)?;
            for entry in table.iter()? {
                let (k, v) = entry?;
                leaves.push(state_leaf_hash(name, k.value(), v.value()));
            }
        }
        Ok(merkle_root(&leaves))
    }

    /// Verifies `sum(balance) + sum(locked) + burned + sum(deposits) == TOTAL_SUPPLY` and `sum(locked) == sum(pending)`.
    pub fn verify_supply_invariant(&self) -> Result<SupplyAudit, StateError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(META_TABLE)?;
        let burned = u128::from(read_meta_u64(&meta, META_BURNED)?);

        let accounts_tbl = read_txn.open_table(ACCOUNTS_TABLE)?;
        let mut sum_balance: u128 = 0;
        let mut sum_locked: u128 = 0;
        let mut sum_deposits: u128 = 0;
        for entry in accounts_tbl.iter()? {
            let (_, val) = entry?;
            let acc = Account::decode(Copying(val.value()))?;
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

        let pending_tbl = read_txn.open_table(PENDING_TABLE)?;
        let mut sum_pending: u128 = 0;
        for entry in pending_tbl.iter()? {
            let (_, val) = entry?;
            let pending = Pending::decode(Copying(val.value()))?;
            sum_pending = sum_pending
                .checked_add(u128::from(pending.amount))
                .ok_or(StateError::ArithmeticOverflow)?;
        }

        if sum_locked != sum_pending {
            return Err(StateError::LockedPendingMismatch {
                sum_locked,
                sum_pending,
            });
        }

        let audit = SupplyAudit {
            sum_balance,
            sum_locked,
            sum_deposits,
            burned,
            sum_pending,
        };
        let expected = u128::from(TOTAL_SUPPLY);
        let actual = audit.total();
        if actual != expected {
            return Err(StateError::SupplyInvariantViolated { expected, actual });
        }

        Ok(audit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::tests::test_policy;

    fn sample_genesis() -> GenesisConfig {
        let policies = [
            test_policy(1),
            test_policy(2),
            test_policy(3),
            test_policy(4),
            test_policy(5),
            test_policy(6),
        ];
        GenesisConfig::v01_six_buckets(
            ChainParams::default_for_chain(77),
            1_700_000_000_000,
            policies,
        )
    }

    #[test]
    fn genesis_init_populates_six_buckets_and_verifies_supply_invariant() {
        let store = StateStore::in_memory().expect("in-memory store");
        assert!(!store.is_initialized().expect("init check"));

        let genesis = sample_genesis();
        let root = store.init_genesis(&genesis).expect("init genesis");
        assert_ne!(root, Hash32::ZERO);
        assert!(store.is_initialized().expect("init check"));
        assert_eq!(store.height().expect("height"), 0);
        assert_eq!(store.burned().expect("burned"), 0);
        assert_eq!(store.last_timestamp_ms().expect("ts"), 1_700_000_000_000);
        assert_eq!(store.chain_params().expect("params"), genesis.params);

        let audit = store.verify_supply_invariant().expect("supply invariant");
        assert_eq!(audit.total(), u128::from(TOTAL_SUPPLY));
        assert_eq!(audit.sum_locked, 0);
        assert_eq!(audit.burned, 0);

        let pop_id = AccountId::from_policy(&genesis.buckets[0].policy);
        let pop_acc = store
            .get_account(&pop_id)
            .expect("get_account")
            .expect("pop exists");
        assert_eq!(pop_acc.balance, genesis.buckets[0].balance);
    }

    #[test]
    fn disk_persistence_preserves_state_root_across_reopen() {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "centrium_state_test_{}_{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        path.push(unique);

        let genesis = sample_genesis();
        let root1 = {
            let store = StateStore::open_or_create(&path).expect("open disk store");
            store.init_genesis(&genesis).expect("init genesis")
        };

        let store2 = StateStore::open_or_create(&path).expect("reopen disk store");
        assert_eq!(store2.state_root().expect("state root"), root1);
        assert_eq!(store2.height().expect("height"), 0);
        store2.verify_supply_invariant().expect("supply audit");

        drop(store2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_bad_genesis_supply_and_double_init() {
        let store = StateStore::in_memory().expect("in-memory store");
        let mut bad = sample_genesis();
        bad.buckets[5].balance = 0;
        assert!(matches!(
            store.init_genesis(&bad),
            Err(StateError::SupplyInvariantViolated { .. })
        ));
        assert!(!store.is_initialized().expect("not initialized after fail"));

        let good = sample_genesis();
        store.init_genesis(&good).expect("init genesis");
        assert_eq!(
            store.init_genesis(&good),
            Err(StateError::AlreadyInitialized)
        );
    }
}
