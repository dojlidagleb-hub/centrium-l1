#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

fn main() {
    println!(
        "crx-wallet v{} ({} scaffold)",
        env!("CARGO_PKG_VERSION"),
        centrium_rpc::crate_id()
    );
}
