use core::fmt;

use centrium_state::StateError;
use centrium_types::Hash32;

/// Errors returned by Centrium block construction and block validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    /// Underlying `$CRX v3` state transition or validation failure.
    State(StateError),
    /// Candidate block's `header.parent` did not match expected parent block hash.
    ParentHashMismatch {
        /// Expected parent block hash.
        expected: Hash32,
        /// Parent hash recorded in block header.
        got: Hash32,
    },
    /// `Lane0` transaction appeared after a `Lane1` transaction in the block.
    InvalidLaneOrder,
    /// Block exceeded the configured maximum transaction count.
    TooManyTransactions {
        /// Configured transaction limit.
        max: usize,
        /// Actual transaction count in block.
        got: usize,
    },
    /// Total gas across `Lane0 + Lane1` exceeded `max_block_gas`.
    BlockGasLimitExceeded {
        /// Maximum permitted block gas.
        max: u64,
        /// Total gas in block.
        got: u64,
    },
    /// Total serialized transaction bytes exceeded `max_block_bytes`.
    BlockBytesLimitExceeded {
        /// Maximum permitted serialized bytes across block transactions.
        max: usize,
        /// Actual serialized bytes across block transactions.
        got: usize,
    },
    /// `Lane1` gas exceeded `max_block_gas - lane0_reserve_gas`.
    Lane1GasLimitExceeded {
        /// Maximum gas available to `Lane1` after reserving for `Lane0`.
        max: u64,
        /// Total `Lane1` gas in block.
        got: u64,
    },
    /// `Lane1` serialized bytes exceeded `max_block_bytes - lane0_reserve_bytes`.
    Lane1BytesLimitExceeded {
        /// Maximum bytes available to `Lane1` after reserving for `Lane0`.
        max: usize,
        /// Total `Lane1` serialized bytes in block.
        got: usize,
    },
    /// Block limits configuration violates protocol reserve invariants.
    InvalidLimits(String),
    /// Block persistence or chain metadata error.
    Storage(String),
    /// Block store initialization or validation failure.
    InvalidBlockStore(String),
    /// Consensus signing scheme initialization or key registration failure.
    InvalidScheme(String),
    /// Double-vote / equivocation fault proof validation error.
    InvalidFaultProof(String),
    /// SLH-DSA checkpoint validation or quorum assembly error.
    InvalidCheckpoint(String),
    /// Validator unbonding lock has not yet elapsed (`14` days minimum).
    UnbondingLockActive {
        /// Consensus block timestamp (ms) when withdrawal becomes eligible.
        available_at_ms: u64,
        /// Current consensus block timestamp (ms).
        current_ms: u64,
    },
    /// Validator stake registry state or parameter error.
    InvalidRegistry(String),
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::State(err) => write!(f, "state error: {err}"),
            Self::ParentHashMismatch { expected, got } => {
                write!(f, "parent hash mismatch: expected {expected}, got {got}")
            }
            Self::InvalidLaneOrder => f.write_str("Lane0 transaction appeared after Lane1"),
            Self::TooManyTransactions { max, got } => {
                write!(f, "too many transactions: got {got}, max {max}")
            }
            Self::BlockGasLimitExceeded { max, got } => {
                write!(f, "block gas {got} exceeds limit {max}")
            }
            Self::BlockBytesLimitExceeded { max, got } => {
                write!(f, "block bytes {got} exceeds limit {max}")
            }
            Self::Lane1GasLimitExceeded { max, got } => {
                write!(f, "Lane1 gas {got} exceeds non-reserved limit {max}")
            }
            Self::Lane1BytesLimitExceeded { max, got } => {
                write!(f, "Lane1 bytes {got} exceeds non-reserved limit {max}")
            }
            Self::InvalidLimits(msg) => write!(f, "invalid block limits: {msg}"),
            Self::Storage(msg) => write!(f, "block storage error: {msg}"),
            Self::InvalidBlockStore(msg) => write!(f, "invalid block store state: {msg}"),
            Self::InvalidScheme(msg) => write!(f, "invalid consensus scheme: {msg}"),
            Self::InvalidFaultProof(msg) => write!(f, "invalid fault proof: {msg}"),
            Self::InvalidCheckpoint(msg) => write!(f, "invalid SLH checkpoint: {msg}"),
            Self::UnbondingLockActive {
                available_at_ms,
                current_ms,
            } => write!(
                f,
                "unbonding lock active until {available_at_ms}ms (current {current_ms}ms)"
            ),
            Self::InvalidRegistry(msg) => write!(f, "invalid validator registry operation: {msg}"),
        }
    }
}

impl std::error::Error for ConsensusError {}

impl From<StateError> for ConsensusError {
    fn from(err: StateError) -> Self {
        Self::State(err)
    }
}

impl From<redb::DatabaseError> for ConsensusError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::TransactionError> for ConsensusError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::TableError> for ConsensusError {
    fn from(err: redb::TableError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::StorageError> for ConsensusError {
    fn from(err: redb::StorageError) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<redb::CommitError> for ConsensusError {
    fn from(err: redb::CommitError) -> Self {
        Self::Storage(err.to_string())
    }
}
