#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Core transaction, block, account types, and canonical `commonware-codec` serialization for Centrium L1.

pub mod account;
pub mod codec_helpers;
pub mod ids;

pub use account::{Account, AccountPolicy, Pending};
pub use ids::{
    AccountId, CREATE_ACCOUNT_DEPOSIT, CRX_DECIMALS, Hash32, Lane, MAX_GUARDIANS,
    MAX_TXS_PER_BLOCK, ONE_CRX, TOTAL_SUPPLY, UNDO_BLOCKS, UNFREEZE_COOLDOWN_BLOCKS, merkle_root,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_match_spec() {
        assert_eq!(ONE_CRX, 1_000_000_000);
        assert_eq!(TOTAL_SUPPLY, 1_000_000_000_000_000_000);
        assert_eq!(UNDO_BLOCKS, 43_200);
        assert_eq!(CREATE_ACCOUNT_DEPOSIT, 500_000_000);
        assert_eq!(UNFREEZE_COOLDOWN_BLOCKS, 60);
        assert_eq!(MAX_GUARDIANS, 3);
    }
}
