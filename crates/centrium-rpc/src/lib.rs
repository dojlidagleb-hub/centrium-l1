#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! JSON-RPC API (`jsonrpsee`) and CLI wallet library for Centrium L1.

mod attestation;
pub mod client;
pub mod server;
pub mod types;
pub mod wallet;

pub use client::CrxRpcClient;
pub use jsonrpsee::server::ServerHandle;
pub use server::{RpcContext, TxSubmitter, build_rpc_module, start_rpc_server};
pub use types::{
    AccountView, BlockView, FinalityView, FrontierView, PendingView, SendTxResponse,
    SlhCheckpointView, decode_hex, decode_hex_32, encode_hex, hash32_hex,
};
pub use wallet::{
    WalletFile, build_cancel_pending_tx, build_create_account_tx, build_freeze_tx,
    build_frontier_tx, build_mobile_registration, build_rotate_key_tx, build_transfer_tx,
    build_unfreeze_tx, generate_hot_seeds,
};

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-rpc"
}

#[cfg(test)]
mod tests {
    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-rpc");
    }
}
