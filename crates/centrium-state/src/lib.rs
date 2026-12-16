#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! `$CRX` v3 state machine, Merkle state root, and redb persistence for Centrium L1.

pub mod engine;
pub mod error;
pub mod overlay;
pub mod params;
pub mod storage;
pub mod verify;
pub mod witness;

pub use engine::frontier::FrontierWatch;
pub use engine::{BlockExecution, BlockOutcome, TxEffect, TxReceipt};
pub use error::StateError;
pub use overlay::StateBatch;
pub use params::{
    ChainParams, DEFAULT_MIN_BASE_FEE, GenesisBucket, GenesisConfig, PENDING_MIN_THRESHOLD,
};
pub use storage::{StateStore, SupplyAudit};

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-state"
}

#[cfg(test)]
mod tests {
    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-state");
    }
}
