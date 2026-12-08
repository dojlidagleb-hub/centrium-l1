#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Simplex consensus integration, Lane 0 preemption, and SLH-DSA checkpoints for Centrium L1.

pub mod builder;
pub mod error;
pub mod limits;

pub use builder::{BuiltBlock, VerifiedBlock, build_block, verify_block};
pub use error::ConsensusError;
pub use limits::{
    BlockLimits, DEFAULT_MAX_BLOCK_BYTES, DEFAULT_MAX_BLOCK_GAS, LANE0_MIN_BYTE_RESERVE,
    LANE0_MIN_GAS_RESERVE_BPS, tx_gas,
};

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-consensus"
}

#[cfg(test)]
mod tests {
    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-consensus");
    }
}
