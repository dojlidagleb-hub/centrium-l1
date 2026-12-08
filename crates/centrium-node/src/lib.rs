#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Centrium L1 node runtime, mempool, P2P networking, and genesis wiring.

pub mod genesis;
pub mod mempool;
pub mod node;

pub use genesis::{
    GenesisFile, NodeConfig, ValidatorGenesisEntry, decode_hex, decode_hex_32, encode_hex,
    generate_local_testnet,
};
pub use mempool::{
    InsertOutcome, Mempool, MempoolConfig, MempoolError, MempoolStats, SharedMempool,
};
pub use node::run_node;

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-node"
}

#[cfg(test)]
mod tests {
    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-node");
    }
}
