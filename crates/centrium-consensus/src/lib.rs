#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Simplex consensus integration, Lane 0 preemption, and SLH-DSA checkpoints for Centrium L1.

pub mod block_store;
pub mod builder;
pub mod checkpoint;
pub mod elector;
pub mod error;
pub mod fault_proof;
pub mod limits;
pub mod pq_scheme;
pub mod simplex_app;
pub mod simplex_runner;
pub mod staking;
pub mod wire;
pub mod witness;

pub use block_store::BlockStore;
pub use builder::{
    BuiltBlock, VerifiedBlock, build_block, build_block_with_base, verify_block,
    verify_block_with_base,
};
pub use checkpoint::{
    MAX_CHECKPOINT_SIGNERS, SLH_CHECKPOINT_INTERVAL, SlhCheckpoint, SlhCheckpointBody,
    SlhCheckpointSignature, should_checkpoint,
};
pub use elector::{FisherYatesElector, FisherYatesRoundRobin, compute_fisher_yates_permutation};
pub use error::ConsensusError;
pub use fault_proof::{FaultKind, FaultProof};
pub use limits::{
    BlockLimits, DEFAULT_MAX_BLOCK_BYTES, DEFAULT_MAX_BLOCK_GAS, LANE0_MIN_BYTE_RESERVE,
    LANE0_MIN_GAS_RESERVE_BPS, tx_gas,
};
pub use pq_scheme::{
    HybridCertificate, HybridVoteScheme, HybridVoteSignature, VoteAdmission, VoteGate,
    VoteVerifySnapshot, vote_prehash,
};
pub use simplex_app::{
    CentriumApp, CentriumAppConfig, CentriumMailbox, CheckpointConfig, FaultExtractor,
    FinalitySnapshot, HybridFaultExtractor, NoopTxPool, SharedTxQueue, TxPool,
};
pub use simplex_runner::{
    SimplexNodeConfig, SimplexNodeHandle, spawn_ed25519_simplex_node, spawn_hybrid_pq_simplex_node,
    spawn_simplex_node,
};
pub use staking::{
    SlashOutcome, UnbondingEntry, VALIDATOR_MIN_UNBOND_MS, VALIDATOR_MIN_UNBOND_SECS,
    ValidatorStake, ValidatorStakeRegistry,
};
pub use wire::{BLOCK_CHANNEL, BlockNetMsg, digest_to_hash32, hash32_to_digest};

/// Returns the crate identifier for workspace smoke verification.
pub const fn crate_id() -> &'static str {
    "centrium-consensus"
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::crate_id;

    #[test]
    fn smoke_crate_id() {
        assert_eq!(crate_id(), "centrium-consensus");
    }

    #[test]
    fn no_centrium_crate_uses_bls12381_or_blst() {
        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("workspace root");
        let crates_dir = workspace_root.join("crates");
        let forbidden = ["blst", "bls12381", "bls12_381"];

        for entry in std::fs::read_dir(&crates_dir).expect("read crates dir") {
            let crate_path = entry.expect("dir entry").path();
            if !crate_path.is_dir() {
                continue;
            }
            let manifest = crate_path.join("Cargo.toml");
            let manifest_text = std::fs::read_to_string(&manifest).expect("read Cargo.toml");
            for term in forbidden {
                assert!(
                    !manifest_text.contains(term),
                    "forbidden term `{term}` found in {}",
                    manifest.display()
                );
            }

            let src_dir = crate_path.join("src");
            if src_dir.is_dir() {
                scan_dir_no_bls(&src_dir, &crate_path);
            }
        }
    }

    fn scan_dir_no_bls(dir: &Path, crate_path: &Path) {
        for entry in std::fs::read_dir(dir).expect("read src dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                scan_dir_no_bls(&path, crate_path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path).expect("read rs");
                let prod_part = text.split("#[cfg(test)]").next().unwrap_or(&text);
                assert!(
                    !prod_part.contains("blst::") && !prod_part.contains("bls12381"),
                    "forbidden BLS symbol found in non-test code of {}",
                    path.strip_prefix(crate_path).unwrap_or(&path).display()
                );
            }
        }
    }
}
