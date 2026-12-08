use core::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use centrium_state::{BlockExecution, BlockOutcome, StateBatch, StateStore};
use centrium_types::{
    AccountId, Block, BlockHeader, Hash32, Lane, MAX_TXS_PER_BLOCK, SignedTx, merkle_root,
};
use commonware_codec::EncodeSize;

use crate::error::ConsensusError;
use crate::limits::{BlockLimits, tx_gas};

/// Deterministic output produced by [`build_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltBlock {
    /// Complete proposed block (`Lane0` strictly before `Lane1`).
    pub block: Block,
    /// Pre-computed post-block execution outcome and `StateBatch`.
    pub outcome: BlockOutcome,
    /// Number of `Lane0` transactions included.
    pub lane0_count: usize,
    /// Number of `Lane1` transactions included.
    pub lane1_count: usize,
    /// Total execution gas across included transactions.
    pub total_gas: u64,
    /// Total encoded byte size across included transactions.
    pub total_bytes: usize,
}

/// Result returned by [`verify_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlock {
    /// Verified post-block state transition outcome.
    pub outcome: BlockOutcome,
    /// Number of `Lane0` transactions in the block.
    pub lane0_count: usize,
    /// Number of `Lane1` transactions in the block.
    pub lane1_count: usize,
    /// Total execution gas across block transactions.
    pub total_gas: u64,
    /// Total encoded byte size across block transactions.
    pub total_bytes: usize,
}

struct CandidateItem {
    signed_tx: SignedTx,
    tx_hash: Hash32,
    gas: u64,
    bytes: usize,
}

#[derive(Eq, PartialEq)]
struct ReadyTx {
    fee: u64,
    tx_hash: Hash32,
    sender: AccountId,
    index: usize,
}

impl Ord for ReadyTx {
    fn cmp(&self, other: &Self) -> Ordering {
        self.fee
            .cmp(&other.fee)
            .then_with(|| other.tx_hash.cmp(&self.tx_hash))
    }
}

impl PartialOrd for ReadyTx {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct LaneAccounting {
    selected: Vec<SignedTx>,
    selected_hashes: Vec<Hash32>,
    total_gas: u64,
    total_bytes: usize,
    lane0_count: usize,
    lane1_count: usize,
}

/// Builds a deterministic block against committed state with strict `Lane0` preemption.
pub fn build_block(
    store: &StateStore,
    parent: Hash32,
    height: u64,
    timestamp_ms: u64,
    proposer: AccountId,
    candidates: &[SignedTx],
    limits: &BlockLimits,
) -> Result<BuiltBlock, ConsensusError> {
    build_block_with_base(
        store,
        &StateBatch::default(),
        parent,
        height,
        timestamp_ms,
        proposer,
        candidates,
        limits,
    )
}

/// Builds a deterministic block on top of an unfinalized `base` state overlay.
#[allow(clippy::too_many_arguments)]
pub fn build_block_with_base(
    store: &StateStore,
    base: &StateBatch,
    parent: Hash32,
    height: u64,
    timestamp_ms: u64,
    proposer: AccountId,
    candidates: &[SignedTx],
    limits: &BlockLimits,
) -> Result<BuiltBlock, ConsensusError> {
    limits.validate()?;
    let mut exec = store.begin_block_with_base(base, height, timestamp_ms, proposer)?;

    let mut seen_hashes = BTreeSet::new();
    let mut lane0_by_sender: BTreeMap<AccountId, Vec<CandidateItem>> = BTreeMap::new();
    let mut lane1_by_sender: BTreeMap<AccountId, Vec<CandidateItem>> = BTreeMap::new();

    for stx in candidates {
        let tx_hash = stx.tx_hash();
        if !seen_hashes.insert(tx_hash) {
            continue;
        }
        let item = CandidateItem {
            gas: tx_gas(stx),
            bytes: stx.encode_size(),
            signed_tx: stx.clone(),
            tx_hash,
        };
        let target_map = match stx.tx.lane() {
            Lane::Lane0 => &mut lane0_by_sender,
            Lane::Lane1 => &mut lane1_by_sender,
        };
        target_map.entry(stx.tx.sender).or_default().push(item);
    }

    sort_sender_queues(&mut lane0_by_sender);
    sort_sender_queues(&mut lane1_by_sender);

    let mut acc = LaneAccounting {
        selected: Vec::new(),
        selected_hashes: Vec::new(),
        total_gas: 0,
        total_bytes: 0,
        lane0_count: 0,
        lane1_count: 0,
    };

    select_lane(&mut exec, Lane::Lane0, &lane0_by_sender, limits, &mut acc)?;
    select_lane(&mut exec, Lane::Lane1, &lane1_by_sender, limits, &mut acc)?;

    let outcome = exec.end_block()?;
    let tx_root = merkle_root(&acc.selected_hashes);
    let block = Block {
        header: BlockHeader {
            height,
            parent,
            timestamp_ms,
            state_root: outcome.state_root,
            tx_root,
            proposer,
        },
        txs: acc.selected,
    };

    Ok(BuiltBlock {
        block,
        outcome,
        lane0_count: acc.lane0_count,
        lane1_count: acc.lane1_count,
        total_gas: acc.total_gas,
        total_bytes: acc.total_bytes,
    })
}

/// Verifies lane ordering, reserve limits, `tx_root`, zero-revert execution, and `state_root`.
pub fn verify_block(
    store: &StateStore,
    block: &Block,
    expected_parent: Hash32,
    limits: &BlockLimits,
) -> Result<VerifiedBlock, ConsensusError> {
    verify_block_with_base(
        store,
        &StateBatch::default(),
        block,
        expected_parent,
        limits,
    )
}

/// Verifies a block on top of an unfinalized `base` state overlay.
pub fn verify_block_with_base(
    store: &StateStore,
    base: &StateBatch,
    block: &Block,
    expected_parent: Hash32,
    limits: &BlockLimits,
) -> Result<VerifiedBlock, ConsensusError> {
    limits.validate()?;
    if block.header.parent != expected_parent {
        return Err(ConsensusError::ParentHashMismatch {
            expected: expected_parent,
            got: block.header.parent,
        });
    }
    let effective_max_txs = limits.max_txs.min(MAX_TXS_PER_BLOCK);
    if block.txs.len() > effective_max_txs {
        return Err(ConsensusError::TooManyTransactions {
            max: effective_max_txs,
            got: block.txs.len(),
        });
    }

    let mut seen_lane1 = false;
    let mut lane0_count = 0usize;
    let mut lane1_count = 0usize;
    let mut lane1_gas = 0u64;
    let mut lane1_bytes = 0usize;
    let mut total_gas = 0u64;
    let mut total_bytes = 0usize;
    let lane1_max_gas = limits.lane1_max_gas();
    let lane1_max_bytes = limits.lane1_max_bytes();

    for stx in &block.txs {
        let gas = tx_gas(stx);
        let bytes = stx.encode_size();

        total_gas = total_gas
            .checked_add(gas)
            .ok_or(ConsensusError::BlockGasLimitExceeded {
                max: limits.max_block_gas,
                got: u64::MAX,
            })?;
        if total_gas > limits.max_block_gas {
            return Err(ConsensusError::BlockGasLimitExceeded {
                max: limits.max_block_gas,
                got: total_gas,
            });
        }

        total_bytes =
            total_bytes
                .checked_add(bytes)
                .ok_or(ConsensusError::BlockBytesLimitExceeded {
                    max: limits.max_block_bytes,
                    got: usize::MAX,
                })?;
        if total_bytes > limits.max_block_bytes {
            return Err(ConsensusError::BlockBytesLimitExceeded {
                max: limits.max_block_bytes,
                got: total_bytes,
            });
        }

        match stx.tx.lane() {
            Lane::Lane0 => {
                if seen_lane1 {
                    return Err(ConsensusError::InvalidLaneOrder);
                }
                lane0_count += 1;
            }
            Lane::Lane1 => {
                seen_lane1 = true;
                lane1_count += 1;
                lane1_gas =
                    lane1_gas
                        .checked_add(gas)
                        .ok_or(ConsensusError::Lane1GasLimitExceeded {
                            max: lane1_max_gas,
                            got: u64::MAX,
                        })?;
                if lane1_gas > lane1_max_gas {
                    return Err(ConsensusError::Lane1GasLimitExceeded {
                        max: lane1_max_gas,
                        got: lane1_gas,
                    });
                }

                lane1_bytes = lane1_bytes.checked_add(bytes).ok_or(
                    ConsensusError::Lane1BytesLimitExceeded {
                        max: lane1_max_bytes,
                        got: usize::MAX,
                    },
                )?;
                if lane1_bytes > lane1_max_bytes {
                    return Err(ConsensusError::Lane1BytesLimitExceeded {
                        max: lane1_max_bytes,
                        got: lane1_bytes,
                    });
                }
            }
        }
    }

    let outcome = store.execute_block_with_base(base, block)?;
    Ok(VerifiedBlock {
        outcome,
        lane0_count,
        lane1_count,
        total_gas,
        total_bytes,
    })
}

fn sort_sender_queues(by_sender: &mut BTreeMap<AccountId, Vec<CandidateItem>>) {
    for list in by_sender.values_mut() {
        list.sort_by(|a, b| {
            a.signed_tx
                .tx
                .nonce
                .cmp(&b.signed_tx.tx.nonce)
                .then_with(|| Reverse(a.signed_tx.tx.fee).cmp(&Reverse(b.signed_tx.tx.fee)))
                .then_with(|| a.tx_hash.cmp(&b.tx_hash))
        });
    }
}

fn select_lane(
    exec: &mut BlockExecution,
    lane: Lane,
    by_sender: &BTreeMap<AccountId, Vec<CandidateItem>>,
    limits: &BlockLimits,
    acc: &mut LaneAccounting,
) -> Result<(), ConsensusError> {
    let mut heap = BinaryHeap::new();
    for (sender, list) in by_sender {
        if let Some(first) = list.first() {
            heap.push(ReadyTx {
                fee: first.signed_tx.tx.fee,
                tx_hash: first.tx_hash,
                sender: *sender,
                index: 0,
            });
        }
    }

    let mut lane_gas = 0u64;
    let mut lane_bytes = 0usize;
    let max_txs = limits.max_txs.min(MAX_TXS_PER_BLOCK);
    let lane1_max_gas = limits.lane1_max_gas();
    let lane1_max_bytes = limits.lane1_max_bytes();

    while let Some(ready) = heap.pop() {
        if acc.selected.len() >= max_txs {
            break;
        }
        let Some(list) = by_sender.get(&ready.sender) else {
            continue;
        };
        let Some(item) = list.get(ready.index) else {
            continue;
        };

        let Some(next_total_gas) = acc.total_gas.checked_add(item.gas) else {
            continue;
        };
        let Some(next_total_bytes) = acc.total_bytes.checked_add(item.bytes) else {
            continue;
        };
        if next_total_gas > limits.max_block_gas || next_total_bytes > limits.max_block_bytes {
            continue;
        }

        let Some(next_lane_gas) = lane_gas.checked_add(item.gas) else {
            continue;
        };
        let Some(next_lane_bytes) = lane_bytes.checked_add(item.bytes) else {
            continue;
        };
        if lane == Lane::Lane1
            && (next_lane_gas > lane1_max_gas || next_lane_bytes > lane1_max_bytes)
        {
            continue;
        }

        if exec.apply_tx(&item.signed_tx).is_ok() {
            acc.selected.push(item.signed_tx.clone());
            acc.selected_hashes.push(item.tx_hash);
            acc.total_gas = next_total_gas;
            acc.total_bytes = next_total_bytes;
            lane_gas = next_lane_gas;
            lane_bytes = next_lane_bytes;
            match lane {
                Lane::Lane0 => acc.lane0_count += 1,
                Lane::Lane1 => acc.lane1_count += 1,
            }

            let consumed_nonce = item.signed_tx.tx.nonce;
            let mut next_idx = ready.index + 1;
            while let Some(candidate) = list.get(next_idx) {
                if candidate.signed_tx.tx.nonce > consumed_nonce {
                    heap.push(ReadyTx {
                        fee: candidate.signed_tx.tx.fee,
                        tx_hash: candidate.tx_hash,
                        sender: ready.sender,
                        index: next_idx,
                    });
                    break;
                }
                next_idx += 1;
            }
        }
    }

    Ok(())
}
