//! Snapshot-consistent inclusion proofs for Frontier, without holding the node's
//! state mutex during the scan. The tree duplicates its unpaired right child.
use crate::engine::frontier::{CLOSED, LIVE};
use crate::storage::{
    ACCOUNTS_TABLE, CONTACTS_TABLE, META_HEIGHT, META_TABLE, PENDING_TABLE, TABLE_ORDER,
    read_meta_u64, state_leaf_hash,
};
use crate::{StateError, StateStore};
use centrium_types::Hash32;
use redb::{ReadTransaction, ReadableDatabase, ReadableTable};
use sha2::{Digest, Sha256};

/// A read-only MVCC snapshot. Consume it promptly to release old pages.
pub struct WitnessReader(ReadTransaction);

/// Height, exact CFS1 bytes and bottom-up sibling nodes for one plan.
pub struct PlanWitness {
    pub height: u64,
    pub value: Vec<u8>,
    pub root: Hash32,
    /// A true flag means the sibling is on the left.
    pub path: Vec<(bool, [u8; 32])>,
}

impl StateStore {
    pub fn witness_reader(&self) -> Result<WitnessReader, StateError> {
        Ok(WitnessReader(self.db.begin_read()?))
    }
}

impl WitnessReader {
    pub fn prove(self, id: &Hash32) -> Result<Option<PlanWitness>, StateError> {
        let meta = self.0.open_table(META_TABLE)?;
        let height = read_meta_u64(&meta, META_HEIGHT)?;
        for prefix in [LIVE, CLOSED] {
            let key = [prefix, id.as_bytes()].concat();
            let Some(raw) = meta.get(key.as_slice())? else {
                continue;
            };
            let value = raw.value().to_vec();
            let book = centrium_frontier::Book::decode(&value)?;
            if book.plan().id() != id.0
                || book.closed() != (prefix == CLOSED)
                || book.closed() != (height >= book.plan().deadline())
            {
                return Err(StateError::Frontier("inconsistent plan witness"));
            }
            let mut tree = Tree::default();
            let tables = [ACCOUNTS_TABLE, CONTACTS_TABLE, PENDING_TABLE, META_TABLE];
            for (name, def) in TABLE_ORDER.iter().zip(tables) {
                let table = self.0.open_table(def)?;
                for entry in table.iter()? {
                    let (k, v) = entry?;
                    tree.push(
                        state_leaf_hash(name, k.value(), v.value()),
                        *name == "meta" && k.value() == key,
                    );
                }
            }
            let (root, path) = tree.finish().ok_or(StateError::Frontier("missing leaf"))?;
            return Ok(Some(PlanWitness {
                height,
                value,
                root,
                path,
            }));
        }
        Ok(None)
    }
}

#[derive(Clone, Copy)]
struct Node {
    hash: [u8; 32],
    target: bool,
}
type Path = Vec<(bool, [u8; 32])>;

fn merge(left: Node, right: Node, path: &mut Path) -> Node {
    // A self-pair on the right edge must emit only one sibling.
    if left.target {
        path.push((false, right.hash));
    } else if right.target {
        path.push((true, left.hash));
    }
    Node {
        hash: Sha256::new()
            .chain_update([1])
            .chain_update(left.hash)
            .chain_update(right.hash)
            .finalize()
            .into(),
        target: left.target || right.target,
    }
}

#[derive(Default)]
struct Tree {
    peaks: Vec<Option<Node>>,
    path: Path,
}

impl Tree {
    fn push(&mut self, leaf: Hash32, target: bool) {
        let mut node = Node {
            hash: Sha256::new()
                .chain_update([0])
                .chain_update(leaf.0)
                .finalize()
                .into(),
            target,
        };
        for peak in &mut self.peaks {
            let Some(left) = peak.take() else {
                *peak = Some(node);
                return;
            };
            node = merge(left, node, &mut self.path);
        }
        self.peaks.push(Some(node));
    }

    fn finish(mut self) -> Option<(Hash32, Path)> {
        let mut pending = self
            .peaks
            .into_iter()
            .enumerate()
            .filter_map(|(level, node)| Some((level, node?)));
        let (mut level, mut node) = pending.next()?;
        for (height, left) in pending {
            while level < height {
                node = merge(node, node, &mut self.path);
                level += 1;
            }
            node = merge(left, node, &mut self.path);
            level += 1;
        }
        node.target.then_some((Hash32(node.hash), self.path))
    }
}

/// Reconstruct the consensus root from a CFS1 byte string and a bottom-up path.
pub fn plan_root(value: &[u8], path: &[(bool, [u8; 32])]) -> Result<Hash32, StateError> {
    if path.len() > 64 || value.len() > 4708 {
        return Err(StateError::Frontier("oversized inclusion proof"));
    }
    let book = centrium_frontier::Book::decode(value)?;
    let prefix = if book.closed() { CLOSED } else { LIVE };
    let key = [prefix, &book.plan().id()].concat();
    let leaf = state_leaf_hash("meta", &key, value);
    let mut node = Sha256::new()
        .chain_update([0])
        .chain_update(leaf.0)
        .finalize()
        .into();
    for &(left, other) in path {
        let (a, b) = if left { (other, node) } else { (node, other) };
        node = Sha256::new()
            .chain_update([1])
            .chain_update(a)
            .chain_update(b)
            .finalize()
            .into();
    }
    Ok(Hash32(node))
}

#[cfg(test)]
mod tests {
    use super::*;
    use centrium_types::merkle_root;

    #[test]
    fn streaming_witness_matches_consensus_for_every_position() {
        assert!(Tree::default().finish().is_none());
        let leaves: Vec<_> = (0..=128).map(|i| Hash32([i; 32])).collect();
        for n in 1..=leaves.len() {
            let expected = merkle_root(&leaves[..n]);
            for selected in 0..n {
                let mut tree = Tree::default();
                for (index, &leaf) in leaves[..n].iter().enumerate() {
                    tree.push(leaf, index == selected);
                }
                let (root, path) = tree.finish().expect("proof");
                assert_eq!(root, expected);
                assert_eq!(path.len(), n.next_power_of_two().ilog2() as usize);
                let mut hash: [u8; 32] = Sha256::new()
                    .chain_update([0])
                    .chain_update(leaves[selected].0)
                    .finalize()
                    .into();
                for (depth, (left, other)) in path.into_iter().enumerate() {
                    assert_eq!(left, selected >> depth & 1 == 1);
                    let pair = if left { [other, hash] } else { [hash, other] };
                    hash = Sha256::new()
                        .chain_update([1])
                        .chain_update(pair.concat())
                        .finalize()
                        .into();
                }
                assert_eq!(Hash32(hash), expected);
            }
        }
    }
}
