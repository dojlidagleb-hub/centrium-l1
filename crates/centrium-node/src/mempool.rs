use core::cmp::Reverse;
use core::fmt;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use centrium_consensus::TxPool;

use centrium_crypto::{
    AlgId, CryptoError, HybridPublicKey, KeyEntry, SlhPublicKey, verify_chained, verify_slh,
};
use centrium_state::verify::validate_policy_for_registration;
use centrium_state::{ChainParams, FrontierWatch, StateError, StateStore};
use centrium_types::{
    Account, AccountId, AccountPolicy, GuardianApproval, Hash32, Lane, SignedTx, Tx, TxKind,
    TxSignature, create_account_pop_prehash,
};
use commonware_codec::EncodeSize;

/// Admission limits protecting memory and CPU before PQ verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MempoolConfig {
    /// Maximum total number of transactions retained in the pool.
    pub max_txs: usize,
    /// Maximum cumulative encoded byte size across pooled transactions.
    pub max_total_bytes: usize,
    /// Maximum encoded byte size of a single transaction.
    pub max_tx_bytes: usize,
    /// Maximum number of concurrent transactions allowed per sender account.
    pub max_txs_per_sender: usize,
    /// Maximum nonce lookahead allowed above the sender's current on-chain nonce.
    pub max_nonce_gap: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_txs: 4_096,
            max_total_bytes: 32 * 1024 * 1024,
            max_tx_bytes: 64 * 1024,
            max_txs_per_sender: 16,
            max_nonce_gap: 16,
        }
    }
}

/// Telemetry counters proving O(1) pre-signature deduplication and preemption behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MempoolStats {
    /// Duplicate `tx_hash` rejections before signature verification.
    pub dedup_hash_hits: u64,
    /// Duplicate `(sender, nonce)` rejections before signature verification.
    pub dedup_sender_nonce_hits: u64,
    /// Number of transactions that reached cryptographic signature verification.
    pub sig_verify_attempts: u64,
    /// Number of `Lane1` transactions replaced by authenticated `Lane0` preemption.
    pub preemptions: u64,
}

/// Result returned when inserting a validated transaction into [`Mempool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsertOutcome {
    /// Hash of the admitted transaction.
    pub tx_hash: Hash32,
    /// Hash of a `Lane1` transaction evicted by `Lane0` preemption at `(sender, nonce)`.
    pub preempted: Option<Hash32>,
}

/// Errors returned on [`Mempool`] admission or maintenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    /// Encoded transaction exceeded `max_tx_bytes`.
    TxTooLarge {
        /// Maximum permitted encoded byte length.
        max: usize,
        /// Actual transaction encoded byte length.
        got: usize,
    },
    /// Exact transaction hash already exists in the pool.
    DuplicateTxHash(Hash32),
    /// Pool already holds a non-preemptable transaction for `(sender, nonce)`.
    DuplicateSenderNonce {
        /// Sender account identifier.
        sender: AccountId,
        /// Transaction nonce.
        nonce: u64,
    },
    /// Sender has reached `max_txs_per_sender`.
    SenderLimitExceeded {
        /// Sender account identifier.
        sender: AccountId,
        /// Configured per-sender limit.
        max: usize,
    },
    /// Pool has reached `max_txs`.
    PoolFull {
        /// Configured transaction capacity.
        max: usize,
    },
    /// Accepting transaction would exceed `max_total_bytes`.
    PoolBytesExceeded {
        /// Maximum pool bytes.
        max: usize,
        /// Current pooled bytes.
        current: usize,
        /// Incoming transaction bytes.
        tx_bytes: usize,
    },
    /// Transaction nonce is already stale (`< account.nonce`).
    NonceTooLow {
        /// Current on-chain account nonce.
        min: u64,
        /// Provided transaction nonce.
        got: u64,
    },
    /// Transaction nonce exceeds allowed lookahead window (`account.nonce + max_nonce_gap`).
    NonceTooHigh {
        /// Maximum accepted nonce.
        max: u64,
        /// Provided transaction nonce.
        got: u64,
    },
    /// Cryptographic signature check failed (preserving Ed25519 vs ML-DSA-65 failure kind).
    InvalidSignature(CryptoError),
    /// Underlying ledger state lookup or policy validation failure.
    State(StateError),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TxTooLarge { max, got } => write!(f, "tx size {got} exceeds limit {max}"),
            Self::DuplicateTxHash(h) => write!(f, "duplicate tx_hash {h}"),
            Self::DuplicateSenderNonce { sender, nonce } => {
                write!(f, "duplicate (sender={sender}, nonce={nonce})")
            }
            Self::SenderLimitExceeded { sender, max } => {
                write!(f, "sender {sender} reached limit {max}")
            }
            Self::PoolFull { max } => write!(f, "mempool full (max {max} txs)"),
            Self::PoolBytesExceeded {
                max,
                current,
                tx_bytes,
            } => write!(
                f,
                "mempool byte limit exceeded: {current} + {tx_bytes} > {max}"
            ),
            Self::NonceTooLow { min, got } => write!(f, "nonce {got} below account nonce {min}"),
            Self::NonceTooHigh { max, got } => write!(f, "nonce {got} above max lookahead {max}"),
            Self::InvalidSignature(err) => write!(f, "invalid signature: {err}"),
            Self::State(err) => write!(f, "state check failed: {err}"),
        }
    }
}

impl std::error::Error for MempoolError {}

impl From<StateError> for MempoolError {
    fn from(err: StateError) -> Self {
        Self::State(err)
    }
}

#[derive(Debug, Clone)]
struct MempoolEntry {
    signed_tx: SignedTx,
    bytes: usize,
    frontier: Option<FrontierWatch>,
}

/// Memory pool with O(1) `(sender, nonce)` and `tx_hash` deduplication before signature verification.
#[derive(Debug)]
pub struct Mempool {
    config: MempoolConfig,
    by_hash: HashMap<Hash32, MempoolEntry>,
    by_sender_nonce: HashMap<(AccountId, u64), Hash32>,
    sender_counts: HashMap<AccountId, usize>,
    total_bytes: usize,
    stats: MempoolStats,
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new(MempoolConfig::default())
    }
}

impl Mempool {
    /// Creates an empty mempool configured with `config`.
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            config,
            by_hash: HashMap::new(),
            by_sender_nonce: HashMap::new(),
            sender_counts: HashMap::new(),
            total_bytes: 0,
            stats: MempoolStats::default(),
        }
    }

    /// Returns the number of pooled transactions.
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Returns `true` when the mempool contains no transactions.
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// Returns cumulative encoded bytes currently held in the pool.
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the active pooled transaction count for `sender`.
    pub fn sender_tx_count(&self, sender: &AccountId) -> usize {
        self.sender_counts.get(sender).copied().unwrap_or(0)
    }

    /// Returns `true` if `tx_hash` is currently pooled.
    pub fn contains_hash(&self, tx_hash: &Hash32) -> bool {
        self.by_hash.contains_key(tx_hash)
    }

    /// Returns `true` if `(sender, nonce)` is currently pooled.
    pub fn contains_sender_nonce(&self, sender: &AccountId, nonce: u64) -> bool {
        self.by_sender_nonce.contains_key(&(*sender, nonce))
    }

    /// Returns deduplication, signature verification, and preemption counters.
    pub const fn stats(&self) -> MempoolStats {
        self.stats
    }

    /// Removes and returns a transaction by `tx_hash` if present.
    pub fn remove(&mut self, tx_hash: &Hash32) -> Option<SignedTx> {
        let entry = self.by_hash.remove(tx_hash)?;
        let sender = entry.signed_tx.tx.sender;
        let nonce = entry.signed_tx.tx.nonce;

        if self.by_sender_nonce.get(&(sender, nonce)) == Some(tx_hash) {
            self.by_sender_nonce.remove(&(sender, nonce));
        }
        self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);

        if let Some(count) = self.sender_counts.get_mut(&sender) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.sender_counts.remove(&sender);
            }
        }
        Some(entry.signed_tx)
    }

    /// Admits `signed_tx` using the ordered O(1) dedup -> limits -> state -> Ed25519 -> ML-DSA gate.
    pub fn insert(
        &mut self,
        signed_tx: SignedTx,
        store: &StateStore,
    ) -> Result<InsertOutcome, MempoolError> {
        let tx_bytes = signed_tx.encode_size();
        if tx_bytes > self.config.max_tx_bytes {
            return Err(MempoolError::TxTooLarge {
                max: self.config.max_tx_bytes,
                got: tx_bytes,
            });
        }

        let tx_hash = signed_tx.tx_hash();
        let sender = signed_tx.tx.sender;
        let nonce = signed_tx.tx.nonce;
        let incoming_lane = signed_tx.tx.lane();

        // Stage 1: O(1) dedup BEFORE touching crypto or state.
        if self.by_hash.contains_key(&tx_hash) {
            self.stats.dedup_hash_hits += 1;
            return Err(MempoolError::DuplicateTxHash(tx_hash));
        }

        let mut preempt_hash = None;
        if let Some(&existing_hash) = self.by_sender_nonce.get(&(sender, nonce)) {
            let existing_lane = self
                .by_hash
                .get(&existing_hash)
                .map(|e| e.signed_tx.tx.lane());
            if incoming_lane == Lane::Lane0 && existing_lane == Some(Lane::Lane1) {
                preempt_hash = Some(existing_hash);
            } else {
                self.stats.dedup_sender_nonce_hits += 1;
                return Err(MempoolError::DuplicateSenderNonce { sender, nonce });
            }
        }

        // Stage 2: Capacity & per-sender limits BEFORE cryptographic verification.
        if let Some(old_hash) = preempt_hash {
            let old_bytes = self.by_hash.get(&old_hash).map(|e| e.bytes).unwrap_or(0);
            let next_bytes = self
                .total_bytes
                .saturating_sub(old_bytes)
                .checked_add(tx_bytes)
                .ok_or(MempoolError::PoolBytesExceeded {
                    max: self.config.max_total_bytes,
                    current: self.total_bytes,
                    tx_bytes,
                })?;
            if next_bytes > self.config.max_total_bytes {
                return Err(MempoolError::PoolBytesExceeded {
                    max: self.config.max_total_bytes,
                    current: self.total_bytes,
                    tx_bytes,
                });
            }
        } else {
            let sender_count = self.sender_tx_count(&sender);
            if sender_count >= self.config.max_txs_per_sender {
                return Err(MempoolError::SenderLimitExceeded {
                    sender,
                    max: self.config.max_txs_per_sender,
                });
            }
            if self.by_hash.len() >= self.config.max_txs {
                return Err(MempoolError::PoolFull {
                    max: self.config.max_txs,
                });
            }
            let next_bytes =
                self.total_bytes
                    .checked_add(tx_bytes)
                    .ok_or(MempoolError::PoolBytesExceeded {
                        max: self.config.max_total_bytes,
                        current: self.total_bytes,
                        tx_bytes,
                    })?;
            if next_bytes > self.config.max_total_bytes {
                return Err(MempoolError::PoolBytesExceeded {
                    max: self.config.max_total_bytes,
                    current: self.total_bytes,
                    tx_bytes,
                });
            }
        }

        // Stage 3: Cheap state/nonce/sunset pre-checks BEFORE PQ verification.
        let params = store.chain_params()?;
        if signed_tx.tx.chain_id != params.chain_id {
            return Err(MempoolError::State(StateError::InvalidChainId {
                expected: params.chain_id,
                got: signed_tx.tx.chain_id,
            }));
        }
        if signed_tx.tx.fee < params.min_base_fee {
            return Err(MempoolError::State(StateError::FeeTooLow {
                min_base_fee: params.min_base_fee,
                got: signed_tx.tx.fee,
            }));
        }

        let sender_acc = store
            .get_account(&sender)?
            .ok_or(MempoolError::State(StateError::AccountNotFound(sender)))?;
        if nonce < sender_acc.nonce {
            return Err(MempoolError::NonceTooLow {
                min: sender_acc.nonce,
                got: nonce,
            });
        }
        let max_nonce = sender_acc.nonce.saturating_add(self.config.max_nonce_gap);
        if nonce > max_nonce {
            return Err(MempoolError::NonceTooHigh {
                max: max_nonce,
                got: nonce,
            });
        }

        let next_height = store.height()?.saturating_add(1);
        validate_state_preconditions(&signed_tx.tx, &sender_acc, &params, next_height, store)?;

        // Stage 4: Ed25519 FIRST, ML-DSA-65 SECOND (or SLH recovery).
        self.stats.sig_verify_attempts += 1;
        verify_mempool_signatures(&signed_tx, &sender_acc, &params, store)?;

        // Only authenticated submissions can trigger a full row or DAG check.
        let frontier = if matches!(signed_tx.tx.kind, TxKind::Frontier { .. }) {
            Some(store.preflight_frontier(
                &signed_tx.tx,
                &sender_acc,
                next_height,
                params.min_base_fee,
            )?)
        } else {
            None
        };

        // Stage 5: Commit into pool (atomic preemption after full verification).
        if let Some(old_hash) = preempt_hash {
            let _ = self.remove(&old_hash);
            self.stats.preemptions += 1;
        }

        self.by_hash.insert(
            tx_hash,
            MempoolEntry {
                signed_tx,
                bytes: tx_bytes,
                frontier,
            },
        );
        self.by_sender_nonce.insert((sender, nonce), tx_hash);
        *self.sender_counts.entry(sender).or_insert(0) += 1;
        self.total_bytes += tx_bytes;

        Ok(InsertOutcome {
            tx_hash,
            preempted: preempt_hash,
        })
    }

    /// Exports pooled transactions in deterministic `(Lane, Reverse(fee), sender, nonce, tx_hash)` order.
    pub fn candidates(&self) -> Vec<SignedTx> {
        let mut items: Vec<(Hash32, &SignedTx)> = self
            .by_hash
            .iter()
            .map(|(h, entry)| (*h, &entry.signed_tx))
            .collect();
        items.sort_by(|(ha, a), (hb, b)| {
            a.tx.lane()
                .cmp(&b.tx.lane())
                .then_with(|| Reverse(a.tx.fee).cmp(&Reverse(b.tx.fee)))
                .then_with(|| a.tx.sender.cmp(&b.tx.sender))
                .then_with(|| a.tx.nonce.cmp(&b.tx.nonce))
                .then_with(|| ha.cmp(hb))
        });
        items.into_iter().map(|(_, tx)| tx.clone()).collect()
    }

    /// Removes committed transactions, entries whose nonce is below on-chain `account.nonce`,
    /// and head-nonce entries whose state preconditions fail at the next block height.
    pub fn prune_committed(
        &mut self,
        store: &StateStore,
        committed_hashes: &[Hash32],
    ) -> Result<usize, MempoolError> {
        let mut to_remove = BTreeSet::new();
        for hash in committed_hashes {
            if self.by_hash.contains_key(hash) {
                to_remove.insert(*hash);
            }
        }

        let params = store.chain_params()?;
        let next_height = store.height()?.saturating_add(1);
        let mut cached_accounts: HashMap<AccountId, Option<Account>> = HashMap::new();
        for (hash, entry) in &mut self.by_hash {
            if to_remove.contains(hash) {
                continue;
            }
            let tx = &entry.signed_tx.tx;
            let sender = tx.sender;
            let acc_opt = if let Some(cached) = cached_accounts.get(&sender) {
                cached
            } else {
                let fetched = store.get_account(&sender)?;
                cached_accounts.entry(sender).or_insert(fetched)
            };
            match acc_opt {
                Some(acc) if tx.nonce < acc.nonce => {
                    to_remove.insert(*hash);
                }
                Some(acc) if tx.nonce == acc.nonce => {
                    if validate_state_preconditions(tx, acc, &params, next_height, store).is_err() {
                        to_remove.insert(*hash);
                        continue;
                    }
                    if let Some(watch) = &mut entry.frontier
                        && !watch.unchanged(store, next_height, acc)?
                    {
                        match store.preflight_frontier(tx, acc, next_height, params.min_base_fee) {
                            Ok(next) => *watch = next,
                            Err(_) => {
                                to_remove.insert(*hash);
                            }
                        }
                    }
                }
                None => {
                    to_remove.insert(*hash);
                }
                _ => {}
            }
        }

        let mut removed = 0usize;
        for hash in to_remove {
            if self.remove(&hash).is_some() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Thread-safe handle around [`Mempool`] implementing [`TxPool`] for Simplex consensus.
#[derive(Debug, Clone, Default)]
pub struct SharedMempool(pub Arc<Mutex<Mempool>>);

impl SharedMempool {
    /// Creates an empty thread-safe mempool configured with `config`.
    pub fn new(config: MempoolConfig) -> Self {
        Self(Arc::new(Mutex::new(Mempool::new(config))))
    }

    /// Validates and inserts `signed_tx` into the shared mempool.
    pub fn insert(
        &self,
        signed_tx: SignedTx,
        store: &StateStore,
    ) -> Result<InsertOutcome, MempoolError> {
        let mut guard = self.0.lock().map_err(|_| {
            MempoolError::State(StateError::Codec("mempool mutex poisoned".to_owned()))
        })?;
        guard.insert(signed_tx, store)
    }
}

impl TxPool for SharedMempool {
    fn candidates(&self) -> Vec<SignedTx> {
        self.0
            .lock()
            .map(|guard| guard.candidates())
            .unwrap_or_default()
    }

    fn prune_committed(&self, store: &StateStore, committed_hashes: &[Hash32]) {
        if let Ok(mut guard) = self.0.lock() {
            let _ = guard.prune_committed(store, committed_hashes);
        }
    }

    fn insert_remote(&self, store: &StateStore, stx: SignedTx) {
        let _ = self.insert(stx, store);
    }
}

fn require_balance(acc: &Account, required: u64) -> Result<(), MempoolError> {
    if acc.balance < required {
        return Err(MempoolError::State(StateError::InsufficientBalance {
            available: acc.balance,
            required,
        }));
    }
    Ok(())
}

fn validate_state_preconditions(
    tx: &Tx,
    sender_acc: &Account,
    params: &ChainParams,
    next_height: u64,
    store: &StateStore,
) -> Result<(), MempoolError> {
    let sender_alg = sender_acc.policy.hot.alg_id();
    if params.is_sunset(sender_alg) && !matches!(tx.kind, TxKind::MigrateToSelf { .. }) {
        return Err(MempoolError::State(StateError::AccountAlgorithmSunset(
            sender_alg,
        )));
    }

    match &tx.kind {
        TxKind::CreateAccount { policy, .. } => {
            let new_id = AccountId::from_policy(policy);
            validate_policy_for_registration(policy, &new_id, params, true)?;
            if tx.nonce == sender_acc.nonce {
                let required = tx
                    .fee
                    .checked_add(params.create_account_deposit)
                    .ok_or(MempoolError::State(StateError::ArithmeticOverflow))?;
                require_balance(sender_acc, required)?;
                if store.get_account(&new_id)?.is_some() {
                    return Err(MempoolError::State(StateError::AccountAlreadyExists(
                        new_id,
                    )));
                }
            }
        }
        TxKind::Frontier { .. } => {
            if tx.nonce != sender_acc.nonce {
                return Err(MempoolError::State(StateError::InvalidNonce {
                    expected: sender_acc.nonce,
                    got: tx.nonce,
                }));
            }
            if sender_acc.frozen {
                return Err(MempoolError::State(StateError::AccountFrozen(tx.sender)));
            }
            require_balance(sender_acc, tx.fee)?;
        }
        TxKind::Transfer { to, amount } => {
            if *amount == 0 {
                return Err(MempoolError::State(StateError::InvalidAmount));
            }
            if tx.nonce == sender_acc.nonce {
                if sender_acc.frozen {
                    return Err(MempoolError::State(StateError::AccountFrozen(tx.sender)));
                }
                let required = tx
                    .fee
                    .checked_add(*amount)
                    .ok_or(MempoolError::State(StateError::ArithmeticOverflow))?;
                require_balance(sender_acc, required)?;
                if store.get_account(to)?.is_none() {
                    return Err(MempoolError::State(StateError::AccountNotFound(*to)));
                }
            }
        }
        TxKind::Freeze { account } => {
            if *account != tx.sender {
                return Err(MempoolError::State(StateError::SenderTargetMismatch {
                    sender: tx.sender,
                    target: *account,
                }));
            }
            if tx.nonce == sender_acc.nonce {
                if sender_acc.frozen {
                    return Err(MempoolError::State(StateError::AccountAlreadyFrozen(
                        *account,
                    )));
                }
                if let Some(unfrozen_at) = sender_acc.unfrozen_at {
                    let until_height = unfrozen_at
                        .checked_add(params.unfreeze_cooldown_blocks)
                        .ok_or(MempoolError::State(StateError::ArithmeticOverflow))?;
                    if next_height < until_height {
                        return Err(MempoolError::State(StateError::FreezeCooldownActive {
                            account: *account,
                            until_height,
                        }));
                    }
                }
                require_balance(sender_acc, tx.fee)?;
            }
        }
        TxKind::Unfreeze { account } => {
            if *account != tx.sender {
                return Err(MempoolError::State(StateError::SenderTargetMismatch {
                    sender: tx.sender,
                    target: *account,
                }));
            }
            if tx.nonce == sender_acc.nonce {
                if !sender_acc.frozen {
                    return Err(MempoolError::State(StateError::AccountNotFrozen(*account)));
                }
                require_balance(sender_acc, tx.fee)?;
            }
        }
        TxKind::RotateKey { new_hot } => {
            let mut next_policy = sender_acc.policy.clone();
            next_policy.hot = new_hot.clone();
            validate_policy_for_registration(&next_policy, &tx.sender, params, true)?;
            if tx.nonce == sender_acc.nonce {
                require_balance(sender_acc, tx.fee)?;
            }
        }
        TxKind::MigrateToSelf { new_hot } => {
            if !params.is_sunset(sender_alg) {
                return Err(MempoolError::State(StateError::AlgorithmNotSunset(
                    sender_alg,
                )));
            }
            let mut next_policy = sender_acc.policy.clone();
            next_policy.hot = new_hot.clone();
            validate_policy_for_registration(&next_policy, &tx.sender, params, false)?;
            if tx.nonce == sender_acc.nonce {
                require_balance(sender_acc, tx.fee)?;
            }
        }
        TxKind::CancelPending { pending_id } => {
            if tx.nonce == sender_acc.nonce {
                let pending = store.get_pending(pending_id)?.ok_or(MempoolError::State(
                    StateError::PendingNotFound(*pending_id),
                ))?;
                if pending.from != tx.sender {
                    return Err(MempoolError::State(StateError::PendingOwnerMismatch {
                        expected: pending.from,
                        got: tx.sender,
                    }));
                }
                if next_height >= pending.release_h {
                    return Err(MempoolError::State(StateError::PendingAlreadyMatured {
                        id: *pending_id,
                        release_h: pending.release_h,
                        current_height: next_height,
                    }));
                }
                if sender_acc.locked < pending.amount {
                    return Err(MempoolError::State(StateError::InsufficientLocked {
                        available: sender_acc.locked,
                        required: pending.amount,
                    }));
                }
                let unlocked_balance = sender_acc
                    .balance
                    .checked_add(pending.amount)
                    .ok_or(MempoolError::State(StateError::ArithmeticOverflow))?;
                if unlocked_balance < tx.fee {
                    return Err(MempoolError::State(StateError::InsufficientBalance {
                        available: unlocked_balance,
                        required: tx.fee,
                    }));
                }
            }
        }
    }

    Ok(())
}

fn verify_mempool_signatures(
    signed_tx: &SignedTx,
    sender_acc: &Account,
    params: &ChainParams,
    store: &StateStore,
) -> Result<(), MempoolError> {
    let tx = &signed_tx.tx;
    match &tx.kind {
        TxKind::CreateAccount { policy, pop } => {
            verify_hot_sig(&sender_acc.policy.hot, tx, &signed_tx.signature)?;
            let pop_pk =
                HybridPublicKey::try_from(&policy.hot).map_err(MempoolError::InvalidSignature)?;
            let pop_prehash = create_account_pop_prehash(params.chain_id, policy)
                .map_err(|e| MempoolError::State(StateError::Crypto(e)))?;
            verify_chained(&pop_pk, &pop_prehash, pop).map_err(MempoolError::InvalidSignature)
        }
        TxKind::Frontier { .. } => {
            if !matches!(signed_tx.signature, TxSignature::Hot(_)) {
                return Err(MempoolError::State(StateError::UnauthorizedSignature));
            }
            verify_hot_sig(&sender_acc.policy.hot, tx, &signed_tx.signature)
        }
        TxKind::Transfer { .. } => verify_hot_sig(&sender_acc.policy.hot, tx, &signed_tx.signature),
        TxKind::CancelPending { .. } | TxKind::Freeze { .. } => {
            verify_hot_or_guardians_sig(&sender_acc.policy, tx, &signed_tx.signature, params, store)
        }
        TxKind::Unfreeze { .. } | TxKind::RotateKey { .. } | TxKind::MigrateToSelf { .. } => {
            verify_recovery_sig(&sender_acc.policy.recovery, tx, &signed_tx.signature)
        }
    }
}

fn verify_hot_sig(hot: &KeyEntry, tx: &Tx, sig: &TxSignature) -> Result<(), MempoolError> {
    let pk_hash = hot.pk_hash().map_err(|e| MempoolError::State(e.into()))?;
    match (hot, sig) {
        (KeyEntry::Hybrid { .. }, TxSignature::Hot(chained)) => {
            let pk = HybridPublicKey::try_from(hot).map_err(MempoolError::InvalidSignature)?;
            let m_prime = tx
                .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
                .map_err(|e| MempoolError::State(e.into()))?;
            verify_chained(&pk, &m_prime, chained).map_err(MempoolError::InvalidSignature)
        }
        (KeyEntry::SlhDsa { pk_slh }, TxSignature::Recovery(slh)) => {
            let pk = SlhPublicKey::from_bytes(pk_slh).map_err(MempoolError::InvalidSignature)?;
            let m_prime = tx
                .signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)
                .map_err(|e| MempoolError::State(e.into()))?;
            verify_slh(&pk, &m_prime, slh).map_err(MempoolError::InvalidSignature)
        }
        _ => Err(MempoolError::State(StateError::UnauthorizedSignature)),
    }
}

fn verify_recovery_sig(
    recovery: &SlhPublicKey,
    tx: &Tx,
    sig: &TxSignature,
) -> Result<(), MempoolError> {
    let TxSignature::Recovery(slh) = sig else {
        return Err(MempoolError::State(StateError::UnauthorizedSignature));
    };
    let pk_hash = recovery
        .pk_hash()
        .map_err(|e| MempoolError::State(e.into()))?;
    let m_prime = tx
        .signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)
        .map_err(|e| MempoolError::State(e.into()))?;
    verify_slh(recovery, &m_prime, slh).map_err(MempoolError::InvalidSignature)
}

fn verify_hot_or_guardians_sig(
    policy: &AccountPolicy,
    tx: &Tx,
    sig: &TxSignature,
    params: &ChainParams,
    store: &StateStore,
) -> Result<(), MempoolError> {
    match sig {
        TxSignature::Guardians(approvals) => {
            verify_guardian_sigs(policy, tx, approvals, params, store)
        }
        _ => verify_hot_sig(&policy.hot, tx, sig),
    }
}

fn verify_guardian_sigs(
    target_policy: &AccountPolicy,
    tx: &Tx,
    approvals: &[GuardianApproval],
    params: &ChainParams,
    store: &StateStore,
) -> Result<(), MempoolError> {
    if target_policy.guardian_threshold == 0 {
        return Err(MempoolError::State(StateError::UnauthorizedSignature));
    }
    if approvals.len() < usize::from(target_policy.guardian_threshold) {
        return Err(MempoolError::State(
            StateError::InsufficientGuardianApprovals {
                required: target_policy.guardian_threshold,
                got: approvals.len(),
            },
        ));
    }

    let mut seen = BTreeSet::new();
    for approval in approvals {
        if !target_policy.guardians.contains(&approval.guardian) {
            return Err(MempoolError::State(StateError::InvalidGuardian(
                approval.guardian,
            )));
        }
        if !seen.insert(approval.guardian) {
            return Err(MempoolError::State(StateError::DuplicateGuardian(
                approval.guardian,
            )));
        }

        let guardian_acc = store
            .get_account(&approval.guardian)?
            .ok_or(MempoolError::State(StateError::AccountNotFound(
                approval.guardian,
            )))?;
        let alg = guardian_acc.policy.hot.alg_id();
        if params.is_sunset(alg) {
            return Err(MempoolError::State(StateError::AccountAlgorithmSunset(alg)));
        }
        let pk = HybridPublicKey::try_from(&guardian_acc.policy.hot)
            .map_err(|_| MempoolError::State(StateError::UnauthorizedSignature))?;
        let pk_hash = guardian_acc
            .policy
            .hot
            .pk_hash()
            .map_err(|e| MempoolError::State(e.into()))?;
        let m_prime = tx
            .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
            .map_err(|e| MempoolError::State(e.into()))?;
        verify_chained(&pk, &m_prime, &approval.signature)
            .map_err(MempoolError::InvalidSignature)?;
    }

    Ok(())
}
