use std::path::Path;

use centrium_types::{AccountId, Block, BlockHeader, Hash32, merkle_root};
use commonware_codec::Encode;
use redb::backends::InMemoryBackend;
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition};

use crate::error::ConsensusError;

const BLOCKS_BY_HASH: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks_by_hash");
const BLOCKS_BY_HEIGHT: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks_by_height");
const FINALIZATIONS_BY_HEIGHT: TableDefinition<u64, &[u8]> =
    TableDefinition::new("finalizations_by_height");
const CHAIN_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("chain_meta");

const META_TIP_HEIGHT: &[u8] = b"tip_height";
const META_TIP_HASH: &[u8] = b"tip_hash";
const META_GENESIS_HASH: &[u8] = b"genesis_hash";

/// Persistent `redb`-backed finalized block and certificate store.
pub struct BlockStore {
    db: Database,
}

impl BlockStore {
    /// Opens an existing `redb` block store at `path` or initializes a new one.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, ConsensusError> {
        let db = Database::create(path)?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Creates an ephemeral in-memory `redb` block store for deterministic simulations and tests.
    pub fn in_memory() -> Result<Self, ConsensusError> {
        let db = Database::builder().create_with_backend(InMemoryBackend::new())?;
        let store = Self { db };
        store.ensure_tables()?;
        Ok(store)
    }

    /// Builds the canonical genesis block at height `0` from genesis state metadata.
    pub fn genesis_block_for(
        genesis_timestamp_ms: u64,
        genesis_state_root: Hash32,
        proposer: AccountId,
    ) -> Block {
        Block {
            header: BlockHeader {
                height: 0,
                parent: Hash32::ZERO,
                timestamp_ms: genesis_timestamp_ms,
                state_root: genesis_state_root,
                tx_root: merkle_root(&[]),
                proposer,
            },
            txs: Vec::new(),
        }
    }

    fn ensure_tables(&self) -> Result<(), ConsensusError> {
        let write_txn = self.db.begin_write()?;
        {
            let _ = write_txn.open_table(BLOCKS_BY_HASH)?;
            let _ = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let _ = write_txn.open_table(FINALIZATIONS_BY_HEIGHT)?;
            let _ = write_txn.open_table(CHAIN_META)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Returns `true` when genesis (`height = 0`) has been persisted.
    pub fn is_initialized(&self) -> Result<bool, ConsensusError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        Ok(meta.get(META_GENESIS_HASH)?.is_some())
    }

    /// Persists the genesis block (`height = 0`) atomically, or verifies idempotent equality.
    pub fn init_genesis(&self, genesis_block: &Block) -> Result<Hash32, ConsensusError> {
        if genesis_block.header.height != 0 || genesis_block.header.parent != Hash32::ZERO {
            return Err(ConsensusError::InvalidBlockStore(
                "genesis block must have height 0 and zero parent".to_owned(),
            ));
        }
        let genesis_hash = genesis_block.header.block_hash();
        if self.is_initialized()? {
            let existing = self.genesis_hash()?;
            if existing != genesis_hash {
                return Err(ConsensusError::InvalidBlockStore(format!(
                    "genesis mismatch: existing {existing}, provided {genesis_hash}"
                )));
            }
            return Ok(genesis_hash);
        }

        let encoded = genesis_block.encode();
        let write_txn = self.db.begin_write()?;
        {
            let mut by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
            let mut by_height = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut meta = write_txn.open_table(CHAIN_META)?;

            by_hash.insert(genesis_hash.as_bytes().as_slice(), encoded.as_ref())?;
            by_height.insert(0u64, genesis_hash.as_bytes().as_slice())?;
            meta.insert(META_GENESIS_HASH, genesis_hash.as_bytes().as_slice())?;
            meta.insert(META_TIP_HASH, genesis_hash.as_bytes().as_slice())?;
            meta.insert(META_TIP_HEIGHT, &0u64.to_le_bytes()[..])?;
        }
        write_txn.commit()?;
        Ok(genesis_hash)
    }

    /// Returns the stored genesis block hash.
    pub fn genesis_hash(&self) -> Result<Hash32, ConsensusError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        read_hash_meta(&meta, META_GENESIS_HASH)
    }

    /// Returns `(tip_height, tip_hash)`.
    pub fn tip(&self) -> Result<(u64, Hash32), ConsensusError> {
        let read_txn = self.db.begin_read()?;
        read_tip_from_txn(&read_txn)
    }

    /// Atomically persists a finalized block and optional encoded finalization certificate.
    pub fn put_finalized_block(
        &self,
        block: &Block,
        finalization_cert: Option<&[u8]>,
    ) -> Result<Hash32, ConsensusError> {
        let block_hash = block.header.block_hash();
        let encoded_block = block.encode();

        let write_txn = self.db.begin_write()?;
        {
            let mut by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
            let mut by_height = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut certs = write_txn.open_table(FINALIZATIONS_BY_HEIGHT)?;
            let mut meta = write_txn.open_table(CHAIN_META)?;

            let tip_height = read_u64_meta(&meta, META_TIP_HEIGHT)?;
            let tip_hash = read_hash_meta(&meta, META_TIP_HASH)?;

            let expected_height = tip_height
                .checked_add(1)
                .ok_or_else(|| ConsensusError::InvalidBlockStore("height overflow".to_owned()))?;
            if block.header.height != expected_height {
                return Err(ConsensusError::InvalidBlockStore(format!(
                    "non-sequential finalized block height: expected {expected_height}, got {}",
                    block.header.height
                )));
            }
            if block.header.parent != tip_hash {
                return Err(ConsensusError::ParentHashMismatch {
                    expected: tip_hash,
                    got: block.header.parent,
                });
            }

            by_hash.insert(block_hash.as_bytes().as_slice(), encoded_block.as_ref())?;
            by_height.insert(block.header.height, block_hash.as_bytes().as_slice())?;
            if let Some(cert_bytes) = finalization_cert {
                certs.insert(block.header.height, cert_bytes)?;
            }
            meta.insert(META_TIP_HASH, block_hash.as_bytes().as_slice())?;
            meta.insert(META_TIP_HEIGHT, &block.header.height.to_le_bytes()[..])?;
        }
        write_txn.commit()?;
        Ok(block_hash)
    }

    /// Looks up a finalized block by its header hash.
    pub fn get_block_by_hash(&self, hash: &Hash32) -> Result<Option<Block>, ConsensusError> {
        let read_txn = self.db.begin_read()?;
        let by_hash = read_txn.open_table(BLOCKS_BY_HASH)?;
        match by_hash.get(hash.as_bytes().as_slice())? {
            Some(guard) => {
                let block = Block::decode_bytes(guard.value())
                    .map_err(|e| ConsensusError::Storage(format!("corrupt block codec: {e}")))?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Looks up a finalized block by height (`0` = genesis).
    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, ConsensusError> {
        let read_txn = self.db.begin_read()?;
        let by_height = read_txn.open_table(BLOCKS_BY_HEIGHT)?;
        let Some(hash_guard) = by_height.get(height)? else {
            return Ok(None);
        };
        let hash = decode_hash32(hash_guard.value())?;
        let by_hash = read_txn.open_table(BLOCKS_BY_HASH)?;
        let Some(block_guard) = by_hash.get(hash.as_bytes().as_slice())? else {
            return Err(ConsensusError::Storage(format!(
                "missing block payload for height {height} hash {hash}"
            )));
        };
        let block = Block::decode_bytes(block_guard.value())
            .map_err(|e| ConsensusError::Storage(format!("corrupt block codec: {e}")))?;
        Ok(Some(block))
    }

    /// Looks up the raw finalization certificate bytes stored for `height`.
    pub fn get_finalization_by_height(
        &self,
        height: u64,
    ) -> Result<Option<Vec<u8>>, ConsensusError> {
        let read_txn = self.db.begin_read()?;
        let certs = read_txn.open_table(FINALIZATIONS_BY_HEIGHT)?;
        Ok(certs.get(height)?.map(|g| g.value().to_vec()))
    }
}

fn read_tip_from_txn(read_txn: &ReadTransaction) -> Result<(u64, Hash32), ConsensusError> {
    let meta = read_txn.open_table(CHAIN_META)?;
    let h = read_u64_meta(&meta, META_TIP_HEIGHT)?;
    let hash = read_hash_meta(&meta, META_TIP_HASH)?;
    Ok((h, hash))
}

fn read_u64_meta(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<u64, ConsensusError> {
    let guard = table.get(key)?.ok_or_else(|| {
        ConsensusError::InvalidBlockStore("block store not initialized".to_owned())
    })?;
    let arr: [u8; 8] = guard
        .value()
        .try_into()
        .map_err(|_| ConsensusError::Storage("corrupt u64 chain meta".to_owned()))?;
    Ok(u64::from_le_bytes(arr))
}

fn read_hash_meta(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Hash32, ConsensusError> {
    let guard = table.get(key)?.ok_or_else(|| {
        ConsensusError::InvalidBlockStore("block store not initialized".to_owned())
    })?;
    decode_hash32(guard.value())
}

fn decode_hash32(bytes: &[u8]) -> Result<Hash32, ConsensusError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ConsensusError::Storage("corrupt 32-byte hash in block store".to_owned()))?;
    Ok(Hash32(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_block(height: u64, parent: Hash32) -> Block {
        Block {
            header: BlockHeader {
                height,
                parent,
                timestamp_ms: 1_700_000_000_000 + height * 1_000,
                state_root: Hash32([u8::try_from(height).unwrap_or(9); 32]),
                tx_root: merkle_root(&[]),
                proposer: AccountId([7u8; 32]),
            },
            txs: Vec::new(),
        }
    }

    #[test]
    fn block_store_genesis_sequential_append_and_disk_reopen() {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "centrium_block_store_test_{}_{}.redb",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        path.push(unique);

        let genesis = BlockStore::genesis_block_for(
            1_700_000_000_000,
            Hash32([1u8; 32]),
            AccountId([7u8; 32]),
        );
        let ghash = genesis.header.block_hash();
        let b1 = sample_block(1, ghash);
        let h1 = b1.header.block_hash();
        let b2 = sample_block(2, h1);
        let h2 = b2.header.block_hash();

        {
            let store = BlockStore::open_or_create(&path).expect("open store");
            assert!(!store.is_initialized().expect("init check"));
            assert_eq!(store.init_genesis(&genesis).expect("init genesis"), ghash);
            assert_eq!(store.init_genesis(&genesis).expect("idempotent"), ghash);
            assert_eq!(
                store
                    .put_finalized_block(&b1, Some(b"cert-1"))
                    .expect("put b1"),
                h1
            );
            assert_eq!(
                store
                    .put_finalized_block(&b2, Some(b"cert-2"))
                    .expect("put b2"),
                h2
            );
            assert_eq!(store.tip().expect("tip"), (2, h2));
        }

        let reopened = BlockStore::open_or_create(&path).expect("reopen");
        assert_eq!(reopened.genesis_hash().expect("ghash"), ghash);
        assert_eq!(reopened.tip().expect("tip"), (2, h2));
        assert_eq!(reopened.get_block_by_height(0).expect("g"), Some(genesis));
        assert_eq!(reopened.get_block_by_height(1).expect("b1"), Some(b1));
        assert_eq!(reopened.get_block_by_hash(&h2).expect("b2"), Some(b2));
        assert_eq!(
            reopened.get_finalization_by_height(2).expect("cert2"),
            Some(b"cert-2".to_vec())
        );

        // Non-sequential height or parent mismatch must be rejected.
        let bad_height = sample_block(4, h2);
        assert!(matches!(
            reopened.put_finalized_block(&bad_height, None),
            Err(ConsensusError::InvalidBlockStore(_))
        ));
        let bad_parent = sample_block(3, ghash);
        assert!(matches!(
            reopened.put_finalized_block(&bad_parent, None),
            Err(ConsensusError::ParentHashMismatch { .. })
        ));

        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }
}
