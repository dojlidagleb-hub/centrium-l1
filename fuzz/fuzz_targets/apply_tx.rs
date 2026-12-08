#![no_main]

use std::sync::OnceLock;

use centrium_crypto::{HybridKeypair, SlhKeypair};
use centrium_state::{ChainParams, GenesisConfig, StateStore};
use centrium_types::{AccountId, AccountPolicy, Block, SignedTx};
use libfuzzer_sys::fuzz_target;

const GENESIS_TS: u64 = 1_700_000_000_000;

struct Fixture {
    genesis: GenesisConfig,
    proposer: AccountId,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut policies = Vec::with_capacity(6);
        for seed in 1u8..=6 {
            let mut s_ed = [0u8; 32];
            s_ed[0] = seed;
            let mut s_pq = [0u8; 32];
            s_pq[0] = seed.wrapping_add(100);
            let hot = HybridKeypair::from_seeds(s_ed, s_pq)
                .expect("hybrid")
                .public_key()
                .to_key_entry();
            let recovery = *SlhKeypair::from_seeds(
                [seed; 24],
                [seed.wrapping_add(1); 24],
                [seed.wrapping_add(2); 24],
            )
            .expect("slh")
            .public_key();
            policies.push(AccountPolicy::new(hot, recovery, Vec::new(), 0).expect("policy"));
        }
        let arr: [AccountPolicy; 6] = policies.try_into().expect("6 policies");
        let proposer = AccountId::from_policy(&arr[0]);
        let genesis =
            GenesisConfig::v01_six_buckets(ChainParams::default_for_chain(1), GENESIS_TS, arr);
        Fixture { genesis, proposer }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();

    if let Ok(stx) = SignedTx::decode_bytes(data) {
        let store = StateStore::in_memory().expect("in-memory store");
        store.init_genesis(&f.genesis).expect("init genesis");
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, f.proposer)
            .expect("begin_block");
        let _ = exec.apply_tx(&stx);
        exec.verify_supply_invariant()
            .expect("supply invariant preserved after apply_tx");
    }

    if let Ok(blk) = Block::decode_bytes(data) {
        let store = StateStore::in_memory().expect("in-memory store");
        store.init_genesis(&f.genesis).expect("init genesis");
        let _ = store.execute_block(&blk);
        store
            .verify_supply_invariant()
            .expect("supply invariant preserved after execute_block");
    }
});
