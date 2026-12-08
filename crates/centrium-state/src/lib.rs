#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! `$CRX` v3 state machine, Merkle state root, and redb persistence for Centrium L1.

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
