//! Consensus state is under disjoint, versioned keys in the existing meta tree.
//! A prospective transition stages every edit in a private batch. Admission and
//! block execution share the same validation, including eligibility and fees.
use std::collections::BTreeMap;

use centrium_frontier::{Book, Change, Id, MAX_CLOSURES, MAX_HORIZON, MIN_HORIZON, Operation};
use centrium_types::{Account, AccountId, Hash32, Tx, TxKind, TxSignature};
use redb::{ReadTransaction, ReadableDatabase, ReadableTable};
use sha2::{Digest, Sha256};

use super::{BlockExecution, StateBatch, StateError, StateStore, TxEffect, verify_hot_signature};
use crate::storage::META_TABLE;

pub(crate) const LIVE: &[u8] = b"cf1/live/";
pub(crate) const CLOSED: &[u8] = b"cf1/closed/";
const OWNER: &[u8] = b"cf1/owner/";
const DUE: &[u8] = b"cf1/due/";

impl From<centrium_frontier::Error> for StateError {
    fn from(error: centrium_frontier::Error) -> Self {
        Self::Frontier(error.0)
    }
}

fn key(prefix: &[u8], id: &[u8]) -> Vec<u8> {
    [prefix, id].concat()
}

struct View<'a> {
    db: &'a ReadTransaction,
    base: &'a StateBatch,
    top: &'a StateBatch,
    height: u64,
}

impl View<'_> {
    fn meta(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        if let Some(v) = self.top.meta.get(k).or_else(|| self.base.meta.get(k)) {
            return Ok(v.clone());
        }
        let table = self.db.open_table(META_TABLE)?;
        Ok(table.get(k)?.map(|v| v.value().to_vec()))
    }

    fn account(&self, id: &AccountId) -> Result<Account, StateError> {
        self.top
            .get_account_with_base(self.base, self.db, id)?
            .ok_or(StateError::AccountNotFound(*id))
    }

    fn live(&self, id: &Id) -> Result<Book, StateError> {
        let raw = self
            .meta(&key(LIVE, id))?
            .ok_or(StateError::Frontier("unknown or closed plan"))?;
        let book = Book::decode(&raw)?;
        if book.plan().id() != *id || book.closed() {
            return Err(StateError::Frontier("inconsistent plan index"));
        }
        Ok(book)
    }

    fn plan_schedule(&self, delta: &mut StateBatch, book: &Book) -> Result<(), StateError> {
        let p = book.plan();
        let duration = p.deadline().saturating_sub(self.height);
        if !(MIN_HORIZON..=MAX_HORIZON).contains(&duration) {
            return Err(StateError::Frontier("invalid deadline"));
        }
        let owner = key(OWNER, &p.sponsor());
        if self.meta(&owner)?.is_some() {
            return Err(StateError::Frontier("one live plan per sponsor"));
        }
        let due = key(DUE, &p.deadline().to_be_bytes());
        let mut agenda = self.meta(&due)?.unwrap_or_default();
        if !agenda.len().is_multiple_of(32) || agenda.len() >= 32 * MAX_CLOSURES {
            return Err(StateError::Frontier("closure block full"));
        }
        let id = p.id();
        agenda.extend(id);
        delta.meta.insert(owner, Some(id.to_vec()));
        delta.meta.insert(due, Some(agenda));
        Ok(())
    }

    fn distribute(
        &self,
        accounts: &mut BTreeMap<AccountId, Account>,
        book: &Book,
        change: Change,
    ) -> Result<(), StateError> {
        let sponsor = AccountId(book.plan().sponsor());
        if let std::collections::btree_map::Entry::Vacant(e) = accounts.entry(sponsor) {
            e.insert(self.account(&sponsor)?);
        }
        let payer = accounts
            .get_mut(&sponsor)
            .ok_or(StateError::AccountNotFound(sponsor))?;
        payer.locked = payer
            .locked
            .checked_sub(change.released)
            .ok_or(StateError::ArithmeticOverflow)?;
        payer.balance = payer
            .balance
            .checked_add(change.refund)
            .ok_or(StateError::ArithmeticOverflow)?;
        for (i, v) in book.plan().vertices().iter().enumerate() {
            if change.paid & (1 << i) == 0 {
                continue;
            }
            let id = AccountId(v.account);
            let acc = match accounts.entry(id) {
                std::collections::btree_map::Entry::Vacant(e) => e.insert(self.account(&id)?),
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            };
            acc.balance = acc
                .balance
                .checked_add(v.weight)
                .ok_or(StateError::ArithmeticOverflow)?;
        }
        Ok(())
    }

    fn prepare(
        &self,
        tx: &Tx,
        sender: &Account,
        payload: &[u8],
        base_fee: u64,
    ) -> Result<(StateBatch, TxEffect, u64), StateError> {
        if sender.frozen {
            return Err(StateError::AccountFrozen(tx.sender));
        }
        if tx.nonce != sender.nonce {
            return Err(StateError::InvalidNonce {
                expected: sender.nonce,
                got: tx.nonce,
            });
        }
        let mut delta = StateBatch::default();
        let op = Operation::decode(payload)?;
        let id = op.id();
        let mut charge = tx.fee;
        let mut change = Change {
            paid: 0,
            refund: 0,
            released: 0,
        };
        let book = match op {
            Operation::Open(plan) => {
                if tx.sender.0 != plan.sponsor()
                    || tx.chain_id != plan.chain()
                    || tx.nonce != plan.nonce()
                {
                    return Err(StateError::Frontier("open context mismatch"));
                }
                let minimum = base_fee
                    .checked_mul(1 + plan.vertices().len() as u64)
                    .ok_or(StateError::ArithmeticOverflow)?;
                if tx.fee < minimum {
                    return Err(StateError::FeeTooLow {
                        min_base_fee: minimum,
                        got: tx.fee,
                    });
                }
                charge = charge
                    .checked_add(plan.reserve())
                    .ok_or(StateError::ArithmeticOverflow)?;
                for v in plan.vertices() {
                    self.account(&AccountId(v.account))?;
                }
                let book = Book::new(plan);
                self.plan_schedule(&mut delta, &book)?;
                book
            }
            op => {
                let mut book = self.live(&id)?;
                if self.height >= book.plan().deadline() || book.plan().chain() != tx.chain_id {
                    return Err(StateError::Frontier("expired or wrong network"));
                }
                match op {
                    Operation::Bind(binding) => {
                        let vertex = book
                            .plan()
                            .vertices()
                            .get(binding.index() as usize)
                            .ok_or(StateError::Frontier("unknown vertex"))?;
                        if vertex.account != tx.sender.0 {
                            return Err(StateError::Frontier("row owner mismatch"));
                        }
                        book.bind(binding)?;
                    }
                    Operation::Present(path) => {
                        change = book.present(&path)?;
                    }
                    Operation::Open(_) => return Err(StateError::Frontier("unexpected open")),
                }
                book
            }
        };
        let mut paid_by = sender.clone();
        paid_by.balance =
            sender
                .balance
                .checked_sub(charge)
                .ok_or(StateError::InsufficientBalance {
                    available: sender.balance,
                    required: charge,
                })?;
        paid_by.locked = sender
            .locked
            .checked_add(charge - tx.fee)
            .ok_or(StateError::ArithmeticOverflow)?;
        paid_by.nonce = sender
            .nonce
            .checked_add(1)
            .ok_or(StateError::ArithmeticOverflow)?;
        let mut accounts = BTreeMap::from([(tx.sender, paid_by)]);
        // The submitting account can itself be the sponsor or recipient.
        if change.released != 0 {
            self.distribute(&mut accounts, &book, change)?;
        }
        for (address, account) in accounts {
            delta.put_account(&address, &account);
        }
        delta.meta.insert(key(LIVE, &id), Some(book.encode()));
        Ok((
            delta,
            TxEffect::Frontier {
                plan_id: Hash32(id),
                paid_mask: change.paid,
                refund: change.refund,
                locked: book.locked(),
                fork_mask: book.forks(),
            },
            book.plan().deadline(),
        ))
    }
}

impl BlockExecution {
    pub(super) fn apply_frontier(
        &mut self,
        sender: &Account,
        tx: &Tx,
        sig: &TxSignature,
        payload: &[u8],
    ) -> Result<TxEffect, StateError> {
        if !matches!(sig, TxSignature::Hot(_)) {
            return Err(StateError::UnauthorizedSignature);
        }
        verify_hot_signature(&sender.policy.hot, tx, sig)?;
        let view = View {
            db: &self.read_txn,
            base: &self.base,
            top: &self.batch,
            height: self.height,
        };
        let (delta, effect, _) = view.prepare(tx, sender, payload, self.params.min_base_fee)?;
        self.batch.apply_batch(&delta);
        Ok(effect)
    }
}

/// Pruning hint for an already fully authenticated operation. A matching hint
/// must never replace full validation at admission or during block execution.
#[derive(Clone, Debug)]
pub struct FrontierWatch {
    key: Vec<u8>,
    digest: Option<[u8; 32]>,
    last_height: u64,
    charge: u64,
}

impl FrontierWatch {
    /// Caller separately checks the immutable sender/nonce, freeze and algorithm gates.
    /// No account can disappear. Opening a competing plan would consume the sender's nonce.
    pub fn unchanged(
        &self,
        store: &StateStore,
        height: u64,
        sender: &Account,
    ) -> Result<bool, StateError> {
        if height > self.last_height || sender.balance < self.charge {
            return Ok(false);
        }
        let read = store.db.begin_read()?;
        let table = read.open_table(META_TABLE)?;
        let current = table
            .get(self.key.as_slice())?
            .map(|v| Sha256::digest(v.value()).into());
        Ok(current == self.digest)
    }
}

impl StateStore {
    /// Full operation and device-proof check after the mempool verifies the hybrid signature.
    /// A future nonce or an operation depending on uncommitted bindings must wait for finalization.
    pub fn preflight_frontier(
        &self,
        tx: &Tx,
        sender: &Account,
        height: u64,
        base_fee: u64,
    ) -> Result<FrontierWatch, StateError> {
        let TxKind::Frontier { payload } = &tx.kind else {
            return Err(StateError::Frontier("not a Frontier operation"));
        };
        let read = self.db.begin_read()?;
        let empty = StateBatch::default();
        let view = View {
            db: &read,
            base: &empty,
            top: &empty,
            height,
        };
        let (_, effect, deadline) = view.prepare(tx, sender, payload, base_fee)?;
        let TxEffect::Frontier {
            plan_id, locked, ..
        } = effect
        else {
            return Err(StateError::Frontier("incorrect preview"));
        };
        let (key, last_height, charge) = if payload.starts_with(b"CFP1") {
            (
                key(DUE, &deadline.to_be_bytes()),
                deadline.checked_sub(MIN_HORIZON),
                tx.fee.checked_add(locked),
            )
        } else {
            (
                key(LIVE, plan_id.as_bytes()),
                deadline.checked_sub(1),
                Some(tx.fee),
            )
        };
        let digest = view.meta(&key)?.map(|v| Sha256::digest(v).into());
        Ok(FrontierWatch {
            key,
            digest,
            last_height: last_height.ok_or(StateError::ArithmeticOverflow)?,
            charge: charge.ok_or(StateError::ArithmeticOverflow)?,
        })
    }

    /// Read either a live plan or its final receipt, never uncommitted data.
    pub fn frontier_book(&self, id: &Hash32) -> Result<Option<Book>, StateError> {
        let read = self.db.begin_read()?;
        let table = read.open_table(META_TABLE)?;
        for prefix in [LIVE, CLOSED] {
            if let Some(raw) = table.get(key(prefix, id.as_bytes()).as_slice())? {
                let book = Book::decode(raw.value())?;
                if book.plan().id() != id.0 || book.closed() != (prefix == CLOSED) {
                    return Err(StateError::Frontier("invalid book index"));
                }
                return Ok(Some(book));
            }
        }
        Ok(None)
    }
}

pub(super) fn close_due(
    db: &ReadTransaction,
    base: &StateBatch,
    top: &mut StateBatch,
    height: u64,
) -> Result<(), StateError> {
    let due = key(DUE, &height.to_be_bytes());
    let Some(agenda) = (View {
        db,
        base,
        top,
        height,
    })
    .meta(&due)?
    else {
        return Ok(());
    };
    let (ids, rem) = agenda.as_chunks::<32>();
    if !rem.is_empty() || ids.len() > MAX_CLOSURES {
        return Err(StateError::Frontier("invalid agenda"));
    }
    for id in ids {
        let view = View {
            db,
            base,
            top,
            height,
        };
        let mut book = view.live(id)?;
        let owner = key(OWNER, &book.plan().sponsor());
        if book.plan().deadline() != height || view.meta(&owner)?.as_deref() != Some(id.as_slice())
        {
            return Err(StateError::Frontier("agenda mismatch"));
        }
        let change = book.close()?;
        let mut accounts = BTreeMap::new();
        view.distribute(&mut accounts, &book, change)?;
        for (address, account) in accounts {
            top.put_account(&address, &account);
        }
        top.meta.insert(owner, None);
        top.meta.insert(key(LIVE, id), None);
        top.meta.insert(key(CLOSED, id), Some(book.encode()));
    }
    top.meta.insert(due, None);
    Ok(())
}
