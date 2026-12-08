#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

fn main() {
    println!(
        "{} v{} (scaffold)",
        centrium_node::crate_id(),
        env!("CARGO_PKG_VERSION")
    );
}
