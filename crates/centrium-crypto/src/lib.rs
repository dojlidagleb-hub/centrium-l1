#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Cryptographic primitives, Wire v3.1.1 prehash, hybrid keys, and KAT vectors for Centrium L1.

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-crypto"
}

#[cfg(test)]
mod tests {
    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-crypto");
    }
}
