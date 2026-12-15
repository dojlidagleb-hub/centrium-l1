use core::fmt;

use centrium_crypto::{AlgId, CryptoError};
use centrium_types::{AccountId, Hash32};
use commonware_codec::Error as CodecError;

/// Errors returned by Centrium `$CRX v3` state persistence and block/transaction execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// Underlying `redb` database or storage engine error.
    Storage(String),
    /// Canonical codec serialization or deserialization error.
    Codec(String),
    /// Cryptographic verification or key parsing error.
    Crypto(CryptoError),
    /// Genesis has already been initialized in this store.
    AlreadyInitialized,
    /// State store has not been initialized with genesis yet.
    NotInitialized,
    /// Genesis configuration failed validation.
    InvalidGenesis(String),
    /// Block height did not match `current_height + 1`.
    InvalidBlockHeight {
        /// Expected next block height.
        expected: u64,
        /// Provided block height.
        got: u64,
    },
    /// Block timestamp regressed relative to parent block timestamp.
    InvalidTimestamp {
        /// Last committed block timestamp in milliseconds.
        previous_ms: u64,
        /// Candidate block timestamp in milliseconds.
        got_ms: u64,
    },
    /// Transaction `chain_id` does not match store `chain_id`.
    InvalidChainId {
        /// Configured chain ID.
        expected: u64,
        /// Transaction chain ID.
        got: u64,
    },
    /// Transaction fee is below `min_base_fee`.
    FeeTooLow {
        /// Required minimum base fee (burned).
        min_base_fee: u64,
        /// Provided transaction fee.
        got: u64,
    },
    /// Referenced account does not exist.
    AccountNotFound(AccountId),
    /// Target account ID already exists.
    AccountAlreadyExists(AccountId),
    /// Transaction nonce does not match `account.nonce`.
    InvalidNonce {
        /// Expected account nonce.
        expected: u64,
        /// Provided transaction nonce.
        got: u64,
    },
    /// Account lacks sufficient spendable `balance`.
    InsufficientBalance {
        /// Available spendable balance.
        available: u64,
        /// Required balance.
        required: u64,
    },
    /// Account lacks sufficient `locked` balance for pending settlement/cancellation.
    InsufficientLocked {
        /// Available locked balance.
        available: u64,
        /// Required locked balance.
        required: u64,
    },
    /// Zero or invalid transfer amount.
    InvalidAmount,
    /// Account policy failed structural or registration validation.
    InvalidPolicy(String),
    /// Public key failed registration guard (e.g., small-order or non-canonical Ed25519 key).
    InvalidKeyRegistration(CryptoError),
    /// Account is frozen and cannot perform `Transfer`.
    AccountFrozen(AccountId),
    /// `Unfreeze` called on an account that is not frozen.
    AccountNotFrozen(AccountId),
    /// `Freeze` called on an account that is already frozen.
    AccountAlreadyFrozen(AccountId),
    /// `Freeze` rejected because post-`Unfreeze` cooldown is still active.
    FreezeCooldownActive {
        /// Target account identifier.
        account: AccountId,
        /// First block height at which `Freeze` is allowed again.
        until_height: u64,
    },
    /// Referenced pending transfer does not exist.
    PendingNotFound(Hash32),
    /// Pending transfer ID collision detected.
    PendingAlreadyExists(Hash32),
    /// `CancelPending` attempted at or after `release_h`.
    PendingAlreadyMatured {
        /// Pending transfer ID.
        id: Hash32,
        /// Scheduled maturation height.
        release_h: u64,
        /// Current block height.
        current_height: u64,
    },
    /// Transaction sender is not the owner (`from`) of the `Pending` transfer.
    PendingOwnerMismatch {
        /// Pending `from` account.
        expected: AccountId,
        /// Transaction sender.
        got: AccountId,
    },
    /// Transaction `sender` does not match target account field.
    SenderTargetMismatch {
        /// Expected target account.
        sender: AccountId,
        /// Provided target account.
        target: AccountId,
    },
    /// Sender or guardian hot algorithm is in `sunset_algs`; only `MigrateToSelf` is allowed.
    AccountAlgorithmSunset(AlgId),
    /// `MigrateToSelf` invoked when current hot algorithm is not in `sunset_algs`.
    AlgorithmNotSunset(AlgId),
    /// Replacement hot key uses an algorithm that is itself in `sunset_algs`.
    TargetAlgorithmSunset(AlgId),
    /// Signature variant or cryptographic verification failed authorization check.
    UnauthorizedSignature,
    /// Fewer than `guardian_threshold` distinct guardian approvals were supplied.
    InsufficientGuardianApprovals {
        /// Required threshold.
        required: u8,
        /// Supplied approval count.
        got: usize,
    },
    /// Duplicate guardian in policy or approval list.
    DuplicateGuardian(AccountId),
    /// Approval provided by an account not in target `policy.guardians`.
    InvalidGuardian(AccountId),
    /// `Lane0` transaction appeared after a `Lane1` transaction in the same block.
    InvalidLaneOrder,
    /// Block contains more than `MAX_TXS_PER_BLOCK` transactions.
    BlockTooManyTxs {
        /// Maximum permitted transaction count.
        max: usize,
        /// Actual transaction count.
        got: usize,
    },
    /// Block header `tx_root` does not match computed `merkle_root` over transactions.
    TxRootMismatch {
        /// Computed `tx_root`.
        expected: Hash32,
        /// Header `tx_root`.
        got: Hash32,
    },
    /// Block header `state_root` does not match computed post-block `state_root`.
    StateRootMismatch {
        /// Computed `state_root`.
        expected: Hash32,
        /// Header `state_root`.
        got: Hash32,
    },
    /// Invalid Frontier plan, device binding, proof or schedule.
    Frontier(&'static str),
    /// Checked integer arithmetic overflowed or underflowed.
    ArithmeticOverflow,
    /// Supply invariant `sum(balance) + sum(locked) + burned + sum(deposits) == TOTAL_SUPPLY` failed.
    SupplyInvariantViolated {
        /// Expected total supply (`TOTAL_SUPPLY`).
        expected: u128,
        /// Observed total sum across state.
        actual: u128,
    },
    /// Active escrows and pending amounts must reconcile with the locked balance.
    LockedPendingMismatch {
        /// Sum of `account.locked` across all accounts.
        sum_locked: u128,
        /// Sum of `amount` across all pending entries.
        sum_pending: u128,
        sum_frontier: u128,
    },
}

impl StateError {
    pub(crate) fn storage(err: impl fmt::Display) -> Self {
        Self::Storage(err.to_string())
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frontier(msg) => write!(f, "frontier: {msg}"),
            Self::Storage(msg) => write!(f, "storage error: {msg}"),
            Self::Codec(msg) => write!(f, "codec error: {msg}"),
            Self::Crypto(err) => write!(f, "crypto error: {err}"),
            Self::AlreadyInitialized => f.write_str("state store is already initialized"),
            Self::NotInitialized => f.write_str("state store is not initialized"),
            Self::InvalidGenesis(msg) => write!(f, "invalid genesis: {msg}"),
            Self::InvalidBlockHeight { expected, got } => {
                write!(f, "invalid block height: expected {expected}, got {got}")
            }
            Self::InvalidTimestamp {
                previous_ms,
                got_ms,
            } => write!(
                f,
                "invalid block timestamp {got_ms}: earlier than parent timestamp {previous_ms}"
            ),
            Self::InvalidChainId { expected, got } => {
                write!(f, "invalid chain_id: expected {expected}, got {got}")
            }
            Self::FeeTooLow { min_base_fee, got } => {
                write!(f, "fee {got} is below min_base_fee {min_base_fee}")
            }
            Self::AccountNotFound(id) => write!(f, "account not found: {id}"),
            Self::AccountAlreadyExists(id) => write!(f, "account already exists: {id}"),
            Self::InvalidNonce { expected, got } => {
                write!(f, "invalid nonce: expected {expected}, got {got}")
            }
            Self::InsufficientBalance {
                available,
                required,
            } => write!(
                f,
                "insufficient balance: available {available}, required {required}"
            ),
            Self::InsufficientLocked {
                available,
                required,
            } => write!(
                f,
                "insufficient locked balance: available {available}, required {required}"
            ),
            Self::InvalidAmount => f.write_str("transaction amount must be non-zero"),
            Self::InvalidPolicy(msg) => write!(f, "invalid account policy: {msg}"),
            Self::InvalidKeyRegistration(err) => write!(f, "key registration rejected: {err}"),
            Self::AccountFrozen(id) => write!(f, "account is frozen: {id}"),
            Self::AccountNotFrozen(id) => write!(f, "account is not frozen: {id}"),
            Self::AccountAlreadyFrozen(id) => write!(f, "account is already frozen: {id}"),
            Self::FreezeCooldownActive {
                account,
                until_height,
            } => write!(
                f,
                "freeze cooldown active for {account} until height {until_height}"
            ),
            Self::PendingNotFound(id) => write!(f, "pending transfer not found: {id}"),
            Self::PendingAlreadyExists(id) => write!(f, "pending transfer already exists: {id}"),
            Self::PendingAlreadyMatured {
                id,
                release_h,
                current_height,
            } => write!(
                f,
                "pending {id} already matured at release_h {release_h} (current height {current_height})"
            ),
            Self::PendingOwnerMismatch { expected, got } => {
                write!(
                    f,
                    "pending owner mismatch: expected {expected}, got sender {got}"
                )
            }
            Self::SenderTargetMismatch { sender, target } => {
                write!(f, "sender {sender} does not match target {target}")
            }
            Self::AccountAlgorithmSunset(alg) => {
                write!(
                    f,
                    "hot key algorithm {} is sunset; only MigrateToSelf is permitted",
                    alg.as_u8()
                )
            }
            Self::AlgorithmNotSunset(alg) => {
                write!(f, "hot key algorithm {} is not sunset", alg.as_u8())
            }
            Self::TargetAlgorithmSunset(alg) => {
                write!(f, "replacement algorithm {} is sunset", alg.as_u8())
            }
            Self::UnauthorizedSignature => f.write_str("unauthorized or invalid signature"),
            Self::InsufficientGuardianApprovals { required, got } => {
                write!(
                    f,
                    "insufficient guardian approvals: required {required}, got {got}"
                )
            }
            Self::DuplicateGuardian(id) => write!(f, "duplicate guardian account: {id}"),
            Self::InvalidGuardian(id) => write!(f, "account is not a guardian: {id}"),
            Self::InvalidLaneOrder => f.write_str("Lane0 transaction appeared after Lane1"),
            Self::BlockTooManyTxs { max, got } => {
                write!(f, "block has {got} transactions, exceeding limit {max}")
            }
            Self::TxRootMismatch { expected, got } => {
                write!(f, "tx_root mismatch: expected {expected}, got {got}")
            }
            Self::StateRootMismatch { expected, got } => {
                write!(f, "state_root mismatch: expected {expected}, got {got}")
            }
            Self::ArithmeticOverflow => f.write_str("arithmetic overflow"),
            Self::SupplyInvariantViolated { expected, actual } => {
                write!(
                    f,
                    "supply invariant violated: expected {expected}, actual {actual}"
                )
            }
            Self::LockedPendingMismatch {
                sum_locked,
                sum_pending,
                sum_frontier,
            } => write!(
                f,
                "locked balance mismatch: sum(account.locked)={sum_locked}, sum(pending.amount)={sum_pending}, sum(frontier)={sum_frontier}"
            ),
        }
    }
}

impl std::error::Error for StateError {}

impl From<CryptoError> for StateError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<CodecError> for StateError {
    fn from(err: CodecError) -> Self {
        Self::Codec(format!("{err:?}"))
    }
}

impl From<redb::DatabaseError> for StateError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::storage(err)
    }
}

impl From<redb::TransactionError> for StateError {
    fn from(err: redb::TransactionError) -> Self {
        Self::storage(err)
    }
}

impl From<redb::TableError> for StateError {
    fn from(err: redb::TableError) -> Self {
        Self::storage(err)
    }
}

impl From<redb::StorageError> for StateError {
    fn from(err: redb::StorageError) -> Self {
        Self::storage(err)
    }
}

impl From<redb::CommitError> for StateError {
    fn from(err: redb::CommitError) -> Self {
        Self::storage(err)
    }
}
