use centrium_crypto::AlgId;
use centrium_types::{
    Account, AccountId, Block, Hash32, Lane, MAX_TXS_PER_BLOCK, Pending, SignedTx, Tx, TxKind,
    TxSignature,
};
use commonware_codec::{Copying, DecodeExt};
use redb::{ReadTransaction, ReadableDatabase, ReadableTable};

use crate::error::StateError;
use crate::overlay::StateBatch;
use crate::params::{ChainParams, PENDING_MIN_THRESHOLD};
use crate::storage::{
    META_BURNED, META_HEIGHT, META_LAST_TIMESTAMP_MS, PENDING_TABLE, StateStore, SupplyAudit,
    read_chain_params_from_txn, read_meta_u64,
};
use crate::verify::{
    validate_policy_for_registration, verify_create_account_pop, verify_guardian_signatures,
    verify_hot_signature, verify_recovery_signature,
};

/// State-level side effect produced by applying a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxEffect {
    /// New account registered with a refundable deposit.
    AccountCreated {
        /// Newly created account identifier.
        account: AccountId,
        /// Refundable deposit held on the account.
        deposit: u64,
    },
    /// Instant transfer completed and directed contact `(from, to)` recorded.
    TransferInstant {
        /// Sender account.
        from: AccountId,
        /// Recipient account.
        to: AccountId,
        /// Amount transferred.
        amount: u64,
    },
    /// Large non-contact transfer locked into a `Pending` undo window.
    TransferPending {
        /// Newly created pending entry.
        pending: Pending,
    },
    /// Active pending transfer cancelled prior to `release_h`.
    PendingCancelled {
        /// Cancelled pending transfer ID.
        pending_id: Hash32,
        /// Amount returned from `locked` to `balance`.
        amount: u64,
    },
    /// Account frozen against outgoing `Transfer`.
    AccountFrozen {
        /// Frozen account identifier.
        account: AccountId,
    },
    /// Account unfrozen via cold SLH-DSA recovery key; cooldown active until `cooldown_until`.
    AccountUnfrozen {
        /// Unfrozen account identifier.
        account: AccountId,
        /// First height at which `Freeze` is permitted again.
        cooldown_until: u64,
    },
    /// Hot key rotated via recovery SLH-DSA while preserving `AccountId`.
    KeyRotated {
        /// Account whose hot key was rotated.
        account: AccountId,
    },
    /// Account migrated off a sunset algorithm via `MigrateToSelf`.
    MigratedToSelf {
        /// Migrated account identifier.
        account: AccountId,
        /// Replacement hot key algorithm identifier.
        new_alg: AlgId,
    },
}

/// Receipt emitted for a validated and applied transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxReceipt {
    /// Canonical `SHA-256("CRX-TX" || encode(signed_tx))` hash.
    pub tx_hash: Hash32,
    /// Execution lane (`Lane0` or `Lane1`).
    pub lane: Lane,
    /// Total fee paid by sender (`burned + proposer_tip`).
    pub fee: u64,
    /// Fixed `min_base_fee` burned on this transaction.
    pub burned: u64,
    /// Tip above `min_base_fee` credited to the block proposer.
    pub proposer_tip: u64,
    /// Domain effect applied to state.
    pub effect: TxEffect,
}

/// Deterministic output of executing a full block against `StateStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockOutcome {
    /// Executed block height.
    pub height: u64,
    /// Block consensus timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Proposer account credited with tips.
    pub proposer: AccountId,
    /// Computed post-block binary SHA-256 Merkle state root.
    pub state_root: Hash32,
    /// Identifiers of `Pending` transfers matured in `begin_block`.
    pub matured_pending: Vec<Hash32>,
    /// Ordered transaction receipts matching `block.txs`.
    pub receipts: Vec<TxReceipt>,
    /// Cumulative burned base fees after this block.
    pub burned: u64,
    /// Atomic delta batch ready for `StateStore::commit_block`.
    pub batch: StateBatch,
}

/// Interactive single-block execution context (`begin_block` -> `apply_tx`* -> `end_block`).
pub struct BlockExecution {
    read_txn: ReadTransaction,
    params: ChainParams,
    height: u64,
    timestamp_ms: u64,
    proposer: AccountId,
    burned: u64,
    seen_lane1: bool,
    matured_pending: Vec<Hash32>,
    receipts: Vec<TxReceipt>,
    batch: StateBatch,
}

impl BlockExecution {
    /// Returns the height of the block currently executing.
    pub const fn height(&self) -> u64 {
        self.height
    }

    /// Reads an account through the in-progress block overlay.
    pub fn get_account(&self, id: &AccountId) -> Result<Option<Account>, StateError> {
        self.batch.get_account(&self.read_txn, id)
    }

    /// Reads a pending transfer through the in-progress block overlay.
    pub fn get_pending(&self, id: &Hash32) -> Result<Option<Pending>, StateError> {
        self.batch.get_pending(&self.read_txn, id)
    }

    /// Verifies the `$CRX` supply invariant on the in-progress block state.
    pub fn verify_supply_invariant(&self) -> Result<SupplyAudit, StateError> {
        self.batch.verify_supply_invariant(&self.read_txn)
    }

    /// Validates and atomically applies a single [`SignedTx`] to this block overlay.
    ///
    /// On error, the block overlay remains completely unchanged.
    pub fn apply_tx(&mut self, signed_tx: &SignedTx) -> Result<TxReceipt, StateError> {
        let tx = &signed_tx.tx;
        let lane = tx.lane();
        if lane == Lane::Lane0 && self.seen_lane1 {
            return Err(StateError::InvalidLaneOrder);
        }
        if tx.chain_id != self.params.chain_id {
            return Err(StateError::InvalidChainId {
                expected: self.params.chain_id,
                got: tx.chain_id,
            });
        }
        if tx.fee < self.params.min_base_fee {
            return Err(StateError::FeeTooLow {
                min_base_fee: self.params.min_base_fee,
                got: tx.fee,
            });
        }

        let mut sender = self
            .batch
            .get_account(&self.read_txn, &tx.sender)?
            .ok_or(StateError::AccountNotFound(tx.sender))?;
        if tx.nonce != sender.nonce {
            return Err(StateError::InvalidNonce {
                expected: sender.nonce,
                got: tx.nonce,
            });
        }

        let sender_alg = sender.policy.hot.alg_id();
        if self.params.is_sunset(sender_alg) && !matches!(tx.kind, TxKind::MigrateToSelf { .. }) {
            return Err(StateError::AccountAlgorithmSunset(sender_alg));
        }

        let tx_hash = signed_tx.tx_hash();
        let effect = match &tx.kind {
            TxKind::CreateAccount { policy, pop } => {
                self.apply_create_account(&mut sender, tx, &signed_tx.signature, policy, pop)?
            }
            TxKind::Transfer { to, amount } => {
                self.apply_transfer(&mut sender, tx, &signed_tx.signature, tx_hash, *to, *amount)?
            }
            TxKind::CancelPending { pending_id } => {
                self.apply_cancel_pending(&mut sender, tx, &signed_tx.signature, *pending_id)?
            }
            TxKind::Freeze { account } => {
                self.apply_freeze(&mut sender, tx, &signed_tx.signature, *account)?
            }
            TxKind::Unfreeze { account } => {
                self.apply_unfreeze(&mut sender, tx, &signed_tx.signature, *account)?
            }
            TxKind::RotateKey { new_hot } => {
                self.apply_rotate_key(&mut sender, tx, &signed_tx.signature, new_hot)?
            }
            TxKind::MigrateToSelf { new_hot } => {
                self.apply_migrate_to_self(&mut sender, tx, &signed_tx.signature, new_hot)?
            }
        };

        let burned_delta = self.params.min_base_fee;
        let proposer_tip = tx
            .fee
            .checked_sub(burned_delta)
            .ok_or(StateError::ArithmeticOverflow)?;
        let next_burned = self
            .burned
            .checked_add(burned_delta)
            .ok_or(StateError::ArithmeticOverflow)?;

        self.burned = next_burned;
        self.batch.set_meta_u64(META_BURNED, next_burned);

        if proposer_tip > 0 {
            let mut proposer_acc = self
                .batch
                .get_account(&self.read_txn, &self.proposer)?
                .ok_or(StateError::AccountNotFound(self.proposer))?;
            proposer_acc.balance = proposer_acc
                .balance
                .checked_add(proposer_tip)
                .ok_or(StateError::ArithmeticOverflow)?;
            self.batch.put_account(&self.proposer, &proposer_acc);
        }

        if lane == Lane::Lane1 {
            self.seen_lane1 = true;
        }

        let receipt = TxReceipt {
            tx_hash,
            lane,
            fee: tx.fee,
            burned: burned_delta,
            proposer_tip,
            effect,
        };
        self.receipts.push(receipt.clone());
        Ok(receipt)
    }

    /// Finalizes the block and computes the canonical post-block `state_root`.
    pub fn end_block(self) -> Result<BlockOutcome, StateError> {
        let state_root = self.batch.compute_state_root(&self.read_txn)?;
        let _ = self.batch.verify_supply_invariant(&self.read_txn)?;
        drop(self.read_txn);
        Ok(BlockOutcome {
            height: self.height,
            timestamp_ms: self.timestamp_ms,
            proposer: self.proposer,
            state_root,
            matured_pending: self.matured_pending,
            receipts: self.receipts,
            burned: self.burned,
            batch: self.batch,
        })
    }

    fn apply_create_account(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        policy: &centrium_types::AccountPolicy,
        pop: &centrium_crypto::ChainedSignature,
    ) -> Result<TxEffect, StateError> {
        let deposit = self.params.create_account_deposit;
        let required = tx
            .fee
            .checked_add(deposit)
            .ok_or(StateError::ArithmeticOverflow)?;
        if sender.balance < required {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required,
            });
        }

        let new_id = AccountId::from_policy(policy);
        if self.batch.get_account(&self.read_txn, &new_id)?.is_some() {
            return Err(StateError::AccountAlreadyExists(new_id));
        }

        validate_policy_for_registration(policy, &new_id, &self.params, true)?;
        verify_hot_signature(&sender.policy.hot, tx, sig)?;
        verify_create_account_pop(self.params.chain_id, policy, pop)?;

        sender.balance -= required;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&tx.sender, sender);

        let new_account = Account::new_created(policy.clone(), deposit);
        self.batch.put_account(&new_id, &new_account);

        Ok(TxEffect::AccountCreated {
            account: new_id,
            deposit,
        })
    }

    fn apply_transfer(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        tx_hash: Hash32,
        to: AccountId,
        amount: u64,
    ) -> Result<TxEffect, StateError> {
        if sender.frozen {
            return Err(StateError::AccountFrozen(tx.sender));
        }
        if amount == 0 {
            return Err(StateError::InvalidAmount);
        }

        let required = tx
            .fee
            .checked_add(amount)
            .ok_or(StateError::ArithmeticOverflow)?;
        if sender.balance < required {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required,
            });
        }

        if self.batch.get_account(&self.read_txn, &to)?.is_none() {
            return Err(StateError::AccountNotFound(to));
        }

        verify_hot_signature(&sender.policy.hot, tx, sig)?;

        let is_contact = self.batch.has_contact(&self.read_txn, &tx.sender, &to)?;
        let threshold = PENDING_MIN_THRESHOLD.max(sender.balance / 10);

        if !is_contact && amount > threshold {
            let release_h = self
                .height
                .checked_add(self.params.undo_blocks)
                .ok_or(StateError::ArithmeticOverflow)?;
            let pending_id = Pending::compute_id(&tx_hash);
            if self
                .batch
                .get_pending(&self.read_txn, &pending_id)?
                .is_some()
            {
                return Err(StateError::PendingAlreadyExists(pending_id));
            }
            let next_locked = sender
                .locked
                .checked_add(amount)
                .ok_or(StateError::ArithmeticOverflow)?;
            let next_nonce = sender
                .nonce
                .checked_add(1)
                .ok_or(StateError::ArithmeticOverflow)?;

            sender.balance -= required;
            sender.locked = next_locked;
            sender.nonce = next_nonce;
            self.batch.put_account(&tx.sender, sender);

            let pending = Pending {
                id: pending_id,
                from: tx.sender,
                to,
                amount,
                release_h,
            };
            self.batch.put_pending(&pending);
            return Ok(TxEffect::TransferPending { pending });
        }

        sender.balance -= required;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&tx.sender, sender);

        let mut recipient = self
            .batch
            .get_account(&self.read_txn, &to)?
            .ok_or(StateError::AccountNotFound(to))?;
        recipient.balance = recipient
            .balance
            .checked_add(amount)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&to, &recipient);
        self.batch.insert_contact(&tx.sender, &to);

        Ok(TxEffect::TransferInstant {
            from: tx.sender,
            to,
            amount,
        })
    }

    fn apply_cancel_pending(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        pending_id: Hash32,
    ) -> Result<TxEffect, StateError> {
        let pending = self
            .batch
            .get_pending(&self.read_txn, &pending_id)?
            .ok_or(StateError::PendingNotFound(pending_id))?;

        if pending.from != tx.sender {
            return Err(StateError::PendingOwnerMismatch {
                expected: pending.from,
                got: tx.sender,
            });
        }
        if self.height >= pending.release_h {
            return Err(StateError::PendingAlreadyMatured {
                id: pending_id,
                release_h: pending.release_h,
                current_height: self.height,
            });
        }
        if sender.locked < pending.amount {
            return Err(StateError::InsufficientLocked {
                available: sender.locked,
                required: pending.amount,
            });
        }

        let unlocked_balance = sender
            .balance
            .checked_add(pending.amount)
            .ok_or(StateError::ArithmeticOverflow)?;
        if unlocked_balance < tx.fee {
            return Err(StateError::InsufficientBalance {
                available: unlocked_balance,
                required: tx.fee,
            });
        }

        self.verify_hot_or_guardians(&sender.policy, tx, sig)?;

        sender.locked -= pending.amount;
        sender.balance = unlocked_balance - tx.fee;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&tx.sender, sender);
        self.batch.remove_pending(&pending_id);

        Ok(TxEffect::PendingCancelled {
            pending_id,
            amount: pending.amount,
        })
    }

    fn apply_freeze(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        target: AccountId,
    ) -> Result<TxEffect, StateError> {
        if target != tx.sender {
            return Err(StateError::SenderTargetMismatch {
                sender: tx.sender,
                target,
            });
        }
        if sender.frozen {
            return Err(StateError::AccountAlreadyFrozen(target));
        }
        if let Some(unfrozen_at) = sender.unfrozen_at {
            let until_height = unfrozen_at
                .checked_add(self.params.unfreeze_cooldown_blocks)
                .ok_or(StateError::ArithmeticOverflow)?;
            if self.height < until_height {
                return Err(StateError::FreezeCooldownActive {
                    account: target,
                    until_height,
                });
            }
        }
        if sender.balance < tx.fee {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required: tx.fee,
            });
        }

        self.verify_hot_or_guardians(&sender.policy, tx, sig)?;

        sender.balance -= tx.fee;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        sender.frozen = true;
        sender.frozen_at = self.height;
        self.batch.put_account(&tx.sender, sender);

        Ok(TxEffect::AccountFrozen { account: target })
    }

    fn apply_unfreeze(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        target: AccountId,
    ) -> Result<TxEffect, StateError> {
        if target != tx.sender {
            return Err(StateError::SenderTargetMismatch {
                sender: tx.sender,
                target,
            });
        }
        if !sender.frozen {
            return Err(StateError::AccountNotFrozen(target));
        }
        if sender.balance < tx.fee {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required: tx.fee,
            });
        }

        verify_recovery_signature(&sender.policy.recovery, tx, sig)?;

        sender.balance -= tx.fee;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        sender.frozen = false;
        sender.unfrozen_at = Some(self.height);
        self.batch.put_account(&tx.sender, sender);

        let cooldown_until = self
            .height
            .checked_add(self.params.unfreeze_cooldown_blocks)
            .ok_or(StateError::ArithmeticOverflow)?;
        Ok(TxEffect::AccountUnfrozen {
            account: target,
            cooldown_until,
        })
    }

    fn apply_rotate_key(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        new_hot: &centrium_crypto::KeyEntry,
    ) -> Result<TxEffect, StateError> {
        if sender.balance < tx.fee {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required: tx.fee,
            });
        }

        let mut next_policy = sender.policy.clone();
        next_policy.hot = new_hot.clone();
        validate_policy_for_registration(&next_policy, &tx.sender, &self.params, true)?;
        verify_recovery_signature(&sender.policy.recovery, tx, sig)?;

        sender.policy = next_policy;
        sender.balance -= tx.fee;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&tx.sender, sender);

        Ok(TxEffect::KeyRotated { account: tx.sender })
    }

    fn apply_migrate_to_self(
        &mut self,
        sender: &mut Account,
        tx: &Tx,
        sig: &TxSignature,
        new_hot: &centrium_crypto::KeyEntry,
    ) -> Result<TxEffect, StateError> {
        let current_alg = sender.policy.hot.alg_id();
        if !self.params.is_sunset(current_alg) {
            return Err(StateError::AlgorithmNotSunset(current_alg));
        }
        if sender.balance < tx.fee {
            return Err(StateError::InsufficientBalance {
                available: sender.balance,
                required: tx.fee,
            });
        }

        let mut next_policy = sender.policy.clone();
        next_policy.hot = new_hot.clone();
        validate_policy_for_registration(&next_policy, &tx.sender, &self.params, false)?;
        verify_recovery_signature(&sender.policy.recovery, tx, sig)?;

        let new_alg = new_hot.alg_id();
        sender.policy = next_policy;
        sender.balance -= tx.fee;
        sender.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        self.batch.put_account(&tx.sender, sender);

        Ok(TxEffect::MigratedToSelf {
            account: tx.sender,
            new_alg,
        })
    }

    fn verify_hot_or_guardians(
        &self,
        policy: &centrium_types::AccountPolicy,
        tx: &Tx,
        sig: &TxSignature,
    ) -> Result<(), StateError> {
        match sig {
            TxSignature::Guardians(approvals) => {
                verify_guardian_signatures(policy, tx, approvals, &self.params, |guardian_id| {
                    self.batch.get_account(&self.read_txn, guardian_id)
                })
            }
            _ => verify_hot_signature(&policy.hot, tx, sig),
        }
    }
}

impl StateStore {
    /// Begins executing block `(height, timestamp_ms)` and matures all `Pending` transfers with `release_h <= height`.
    pub fn begin_block(
        &self,
        height: u64,
        timestamp_ms: u64,
        proposer: AccountId,
    ) -> Result<BlockExecution, StateError> {
        let read_txn = self.db.begin_read()?;
        let params = read_chain_params_from_txn(&read_txn)?;
        let (current_height, last_timestamp_ms, burned) = {
            let meta = read_txn.open_table(super::storage::META_TABLE)?;
            (
                read_meta_u64(&meta, META_HEIGHT)?,
                read_meta_u64(&meta, META_LAST_TIMESTAMP_MS)?,
                read_meta_u64(&meta, META_BURNED)?,
            )
        };

        let expected_height = current_height
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        if height != expected_height {
            return Err(StateError::InvalidBlockHeight {
                expected: expected_height,
                got: height,
            });
        }
        if timestamp_ms < last_timestamp_ms {
            return Err(StateError::InvalidTimestamp {
                previous_ms: last_timestamp_ms,
                got_ms: timestamp_ms,
            });
        }

        let mut batch = StateBatch::default();
        if batch.get_account(&read_txn, &proposer)?.is_none() {
            return Err(StateError::AccountNotFound(proposer));
        }
        batch.set_meta_u64(META_HEIGHT, height);
        batch.set_meta_u64(META_LAST_TIMESTAMP_MS, timestamp_ms);

        let mut matured_list = Vec::new();
        {
            let pending_tbl = read_txn.open_table(PENDING_TABLE)?;
            for entry in pending_tbl.iter()? {
                let (_, val) = entry?;
                let pending = Pending::decode(Copying(val.value()))?;
                if pending.release_h <= height {
                    matured_list.push(pending);
                }
            }
        }

        let mut matured_pending = Vec::with_capacity(matured_list.len());
        for pending in matured_list {
            let mut from_acc = batch
                .get_account(&read_txn, &pending.from)?
                .ok_or(StateError::AccountNotFound(pending.from))?;
            if from_acc.locked < pending.amount {
                return Err(StateError::InsufficientLocked {
                    available: from_acc.locked,
                    required: pending.amount,
                });
            }
            from_acc.locked -= pending.amount;
            batch.put_account(&pending.from, &from_acc);

            let mut to_acc = batch
                .get_account(&read_txn, &pending.to)?
                .ok_or(StateError::AccountNotFound(pending.to))?;
            to_acc.balance = to_acc
                .balance
                .checked_add(pending.amount)
                .ok_or(StateError::ArithmeticOverflow)?;
            batch.put_account(&pending.to, &to_acc);

            batch.insert_contact(&pending.from, &pending.to);
            batch.remove_pending(&pending.id);
            matured_pending.push(pending.id);
        }

        Ok(BlockExecution {
            read_txn,
            params,
            height,
            timestamp_ms,
            proposer,
            burned,
            seen_lane1: false,
            matured_pending,
            receipts: Vec::new(),
            batch,
        })
    }

    /// Commits a finished [`BlockOutcome`] atomically and verifies `state_root` matches.
    pub fn commit_block(&self, outcome: &BlockOutcome) -> Result<Hash32, StateError> {
        let committed_root = self.commit(&outcome.batch)?;
        if committed_root != outcome.state_root {
            return Err(StateError::StateRootMismatch {
                expected: outcome.state_root,
                got: committed_root,
            });
        }
        Ok(committed_root)
    }

    /// Executes and validates a complete candidate [`Block`] without committing it to disk.
    pub fn execute_block(&self, block: &Block) -> Result<BlockOutcome, StateError> {
        if block.txs.len() > MAX_TXS_PER_BLOCK {
            return Err(StateError::BlockTooManyTxs {
                max: MAX_TXS_PER_BLOCK,
                got: block.txs.len(),
            });
        }

        let expected_tx_root = block.compute_tx_root();
        if expected_tx_root != block.header.tx_root {
            return Err(StateError::TxRootMismatch {
                expected: expected_tx_root,
                got: block.header.tx_root,
            });
        }

        let mut exec = self.begin_block(
            block.header.height,
            block.header.timestamp_ms,
            block.header.proposer,
        )?;
        for stx in &block.txs {
            let _ = exec.apply_tx(stx)?;
        }

        let outcome = exec.end_block()?;
        if outcome.state_root != block.header.state_root {
            return Err(StateError::StateRootMismatch {
                expected: outcome.state_root,
                got: block.header.state_root,
            });
        }
        Ok(outcome)
    }
}
