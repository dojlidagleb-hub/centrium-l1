use centrium_consensus::SlhCheckpoint;
use centrium_types::{Account, AccountId, Block, Hash32, Pending};
use commonware_codec::Encode;
use serde::{Deserialize, Serialize};

/// Encodes `bytes` as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes an even-length hexadecimal string (with optional `0x` prefix).
pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let body = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if !body.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_owned());
    }
    let mut out = Vec::with_capacity(body.len() / 2);
    let (pairs, _) = body.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a fixed 32-byte hexadecimal identifier.
pub fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = decode_hex(input)?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

/// Result returned by `crx_sendTx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendTxResponse {
    /// Canonical `SHA-256` transaction hash (hex).
    pub tx_hash: String,
    /// Execution lane (`0` for Lane 0 control plane, `1` for Lane 1 transfers/registrations).
    pub lane: u8,
    /// Deterministic `Pending::id` (hex) if this transaction is a `Transfer` that could enter Pending.
    pub pending_id: Option<String>,
}

/// Account state returned by `crx_getAccount`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    /// Immutable `AccountId` (hex).
    pub account_id: String,
    /// Spendable `$CRX` balance in base units (`1 CRX = 10^9`).
    pub balance: u64,
    /// Locked balance in unmatured `Pending` transfers and Frontier escrows.
    pub locked: u64,
    /// Refundable anti-spam registration deposit.
    pub deposit: u64,
    /// Next expected transaction nonce.
    pub nonce: u64,
    /// Whether outgoing transfers are frozen.
    pub frozen: bool,
    /// Height at which account was frozen (or `0`).
    pub frozen_at: u64,
    /// Height of last `Unfreeze` (used for 60-block freeze cooldown).
    pub unfrozen_at: Option<u64>,
    /// Active hot signing algorithm ID (`0x01 = Ed25519 + ML-DSA-65`).
    pub hot_alg_id: u8,
    /// Wire v3.1.1 `pk_hash` of active hot key (hex), if valid.
    pub hot_pk_hash: String,
    /// Cold `SLH-DSA-SHA2-192s` recovery public key (48 bytes hex).
    pub recovery_pk_hex: String,
    /// Registered guardian `AccountId`s (hex).
    pub guardians: Vec<String>,
    /// Required guardian approval count.
    pub guardian_threshold: u8,
    /// Chain state height when read.
    pub chain_height: u64,
}

impl AccountView {
    /// Builds an [`AccountView`] from on-chain state.
    pub fn from_account(id: &AccountId, acc: &Account, chain_height: u64) -> Self {
        let hot_pk_hash = acc
            .policy
            .hot
            .pk_hash()
            .map(|h| encode_hex(&h))
            .unwrap_or_default();
        Self {
            account_id: encode_hex(id.as_bytes()),
            balance: acc.balance,
            locked: acc.locked,
            deposit: acc.deposit,
            nonce: acc.nonce,
            frozen: acc.frozen,
            frozen_at: acc.frozen_at,
            unfrozen_at: acc.unfrozen_at,
            hot_alg_id: acc.policy.hot.alg_id().as_u8(),
            hot_pk_hash,
            recovery_pk_hex: encode_hex(acc.policy.recovery.as_bytes()),
            guardians: acc
                .policy
                .guardians
                .iter()
                .map(|g| encode_hex(g.as_bytes()))
                .collect(),
            guardian_threshold: acc.policy.guardian_threshold,
            chain_height,
        }
    }
}

/// Pending transfer entry returned by `crx_getPending`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingView {
    /// Pending transfer ID (hex).
    pub id: String,
    /// Sender `AccountId` (hex).
    pub from: String,
    /// Recipient `AccountId` (hex).
    pub to: String,
    /// Locked amount in base units.
    pub amount: u64,
    /// Height at which the transfer matures.
    pub release_h: u64,
    /// Current chain state height when queried.
    pub current_height: u64,
}

impl PendingView {
    /// Converts a [`Pending`] into a [`PendingView`].
    pub fn from_pending(p: &Pending, current_height: u64) -> Self {
        Self {
            id: encode_hex(p.id.as_bytes()),
            from: encode_hex(p.from.as_bytes()),
            to: encode_hex(p.to.as_bytes()),
            amount: p.amount,
            release_h: p.release_h,
            current_height,
        }
    }
}

/// Finalized block summary returned by `crx_getBlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockView {
    /// Block height (`0` for genesis).
    pub height: u64,
    /// Canonical block hash (hex).
    pub block_hash: String,
    /// Parent block hash (hex).
    pub parent: String,
    /// Block timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Post-block Merkle `state_root` (hex).
    pub state_root: String,
    /// Transaction Merkle root (hex).
    pub tx_root: String,
    /// Block proposer `AccountId` (hex).
    pub proposer: String,
    /// Number of transactions in the block.
    pub tx_count: usize,
    /// Ordered transaction hashes included in the block (hex).
    pub tx_hashes: Vec<String>,
    /// Canonical `commonware-codec` serialized block bytes (hex).
    pub block_hex: String,
}

impl BlockView {
    /// Converts a finalized [`Block`] into a [`BlockView`].
    pub fn from_block(block: &Block) -> Self {
        let block_hash = block.header.block_hash();
        let encoded = block.encode();
        Self {
            height: block.header.height,
            block_hash: encode_hex(block_hash.as_bytes()),
            parent: encode_hex(block.header.parent.as_bytes()),
            timestamp_ms: block.header.timestamp_ms,
            state_root: encode_hex(block.header.state_root.as_bytes()),
            tx_root: encode_hex(block.header.tx_root.as_bytes()),
            proposer: encode_hex(block.header.proposer.as_bytes()),
            tx_count: block.txs.len(),
            tx_hashes: block
                .txs
                .iter()
                .map(|stx| encode_hex(stx.tx_hash().as_bytes()))
                .collect(),
            block_hex: encode_hex(encoded.as_ref()),
        }
    }
}

/// Decoded cold `SLH-DSA-SHA2-192s` finality checkpoint metadata for light clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhCheckpointView {
    /// Network chain ID.
    pub chain_id: u64,
    /// Epoch index at checkpoint height.
    pub epoch: u64,
    /// Checkpointed block height.
    pub height: u64,
    /// Finalized block hash committed in checkpoint (hex).
    pub block_hash: String,
    /// Finalized `state_root` committed in checkpoint (hex).
    pub state_root: String,
    /// Whether this checkpoint sits on an epoch boundary.
    pub is_epoch_boundary: bool,
    /// Number of `SLH-DSA` validator signatures in the `2f+1` quorum certificate.
    pub signer_count: usize,
    /// Canonical encoded [`SlhCheckpoint`] bytes (hex).
    pub checkpoint_hex: String,
}

impl SlhCheckpointView {
    /// Builds a [`SlhCheckpointView`] from a decoded checkpoint and its canonical encoded bytes.
    pub fn from_checkpoint(ckpt: &SlhCheckpoint, raw_bytes: &[u8]) -> Self {
        Self {
            chain_id: ckpt.body.chain_id,
            epoch: ckpt.body.epoch,
            height: ckpt.body.height,
            block_hash: encode_hex(ckpt.body.block_hash.as_bytes()),
            state_root: encode_hex(ckpt.body.state_root.as_bytes()),
            is_epoch_boundary: ckpt.body.is_epoch_boundary,
            signer_count: ckpt.signatures.len(),
            checkpoint_hex: encode_hex(raw_bytes),
        }
    }
}

/// Chain parameters, BFT finalization certificate, and latest SLH checkpoint returned by `crx_getFinality`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityView {
    /// Active chain ID.
    pub chain_id: u64,
    /// Fixed minimum base fee in base units (`min_base_fee`).
    pub min_base_fee: u64,
    /// Undo window length in blocks (`UNDO_BLOCKS`).
    pub undo_blocks: u64,
    /// Refundable `CreateAccount` deposit in base units (`0.5 CRX`).
    pub create_account_deposit: u64,
    /// Finalized block height queried (tip if height omitted).
    pub finalized_height: u64,
    /// Canonical hash of the finalized block at `finalized_height` (hex).
    pub finalized_block_hash: String,
    /// Canonical `state_root` at `finalized_height` (hex).
    pub finalized_state_root: String,
    /// Block timestamp at `finalized_height` (Unix ms).
    pub finalized_timestamp_ms: u64,
    /// Raw encoded Simplex finalization certificate at `finalized_height` (hex), if retained/present.
    pub finalization_cert_hex: Option<String>,
    /// Latest persisted `2f+1` `SLH-DSA` checkpoint (if at least one checkpoint height has been reached).
    pub last_slh_checkpoint: Option<SlhCheckpointView>,
}

/// Converts a raw [`Hash32`] to lowercase hex.
pub fn hash32_hex(h: &Hash32) -> String {
    encode_hex(h.as_bytes())
}

/// Public, confirmed Frontier state. Openings are never part of this response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierView {
    pub id: String,
    pub height: u64,
    pub plan_hex: String,
    pub rows: Vec<Option<String>>,
    pub edges: Vec<u16>,
    pub ready: bool,
    pub closed: bool,
    pub locked: u64,
    pub refunded: u64,
    pub paid_mask: u16,
    pub terminal_mask: u16,
    pub fork_mask: u16,
}

impl FrontierView {
    pub fn from_book(book: &centrium_frontier::Book, height: u64) -> Self {
        Self {
            id: encode_hex(&book.plan().id()),
            height,
            plan_hex: encode_hex(&book.plan().encode()),
            rows: book
                .rows()
                .iter()
                .map(|r| r.as_ref().map(|b| encode_hex(&b.encode())))
                .collect(),
            edges: book.edges().to_vec(),
            ready: book.ready(),
            closed: book.closed(),
            locked: book.locked(),
            refunded: book.refunded(),
            paid_mask: book.paid(),
            terminal_mask: book.terminals(),
            fork_mask: book.forks(),
        }
    }
}
