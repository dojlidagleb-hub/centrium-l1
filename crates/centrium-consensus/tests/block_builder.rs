use std::sync::OnceLock;

use centrium_consensus::{
    BlockLimits, ConsensusError, LANE0_MIN_BYTE_RESERVE, build_block, tx_gas, verify_block,
};
use centrium_crypto::{AlgId, HybridKeypair, SlhKeypair};
use centrium_state::{ChainParams, DEFAULT_MIN_BASE_FEE, GenesisConfig, StateError, StateStore};
use centrium_types::{
    AccountId, AccountPolicy, Block, BlockHeader, Hash32, Lane, ONE_CRX, SignedTx, TOTAL_SUPPLY,
    Tx, TxKind, TxSignature, merkle_root,
};
use commonware_codec::EncodeSize;

const CHAIN_ID: u64 = 1;
const GENESIS_TS: u64 = 1_700_000_000_000;

struct Keys {
    actors: Vec<(HybridKeypair, SlhKeypair)>,
    ids: Vec<AccountId>,
    genesis: GenesisConfig,
}

fn fixture() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut actors = Vec::with_capacity(6);
        let mut policies_vec = Vec::with_capacity(6);
        for seed in 1u8..=6 {
            let mut s_ed = [0u8; 32];
            s_ed[0] = seed;
            let mut s_pq = [0u8; 32];
            s_pq[0] = seed.wrapping_add(100);
            let hot = HybridKeypair::from_seeds(s_ed, s_pq).expect("hybrid");
            let rec = SlhKeypair::from_seeds(
                [seed; 24],
                [seed.wrapping_add(1); 24],
                [seed.wrapping_add(2); 24],
            )
            .expect("slh");
            policies_vec.push(
                AccountPolicy::new(
                    hot.public_key().to_key_entry(),
                    *rec.public_key(),
                    Vec::new(),
                    0,
                )
                .expect("policy"),
            );
            actors.push((hot, rec));
        }
        let policies: [AccountPolicy; 6] = policies_vec.try_into().expect("6");
        let ids: Vec<AccountId> = policies.iter().map(AccountId::from_policy).collect();
        let genesis = GenesisConfig::v01_six_buckets(
            ChainParams::default_for_chain(CHAIN_ID),
            GENESIS_TS,
            policies,
        );
        Keys {
            actors,
            ids,
            genesis,
        }
    })
}

fn sign_hot(tx: &Tx, kp: &HybridKeypair) -> SignedTx {
    let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
    let prehash = tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash");
    let sig = kp.sign_chained_deterministic(&prehash).expect("sign");
    SignedTx {
        tx: tx.clone(),
        signature: TxSignature::Hot(sig),
    }
}

fn init_store() -> StateStore {
    let store = StateStore::in_memory().expect("in-memory store");
    store.init_genesis(&fixture().genesis).expect("genesis");
    store
}

#[test]
fn verify_block_rejects_lane1_before_lane0() {
    let f = fixture();
    let store = init_store();
    let proposer = f.ids[0];
    let alice = f.ids[5];
    let bob = f.ids[4];

    let transfer = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: ONE_CRX,
            },
        },
        &f.actors[4].0,
    );
    let freeze = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );

    let bad_txs = vec![transfer, freeze];
    let bad_block = Block {
        header: BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: GENESIS_TS + 1_000,
            state_root: Hash32::ZERO,
            tx_root: merkle_root(&bad_txs.iter().map(SignedTx::tx_hash).collect::<Vec<_>>()),
            proposer,
        },
        txs: bad_txs,
    };

    assert_eq!(
        verify_block(&store, &bad_block, Hash32::ZERO, &BlockLimits::default()),
        Err(ConsensusError::InvalidLaneOrder)
    );
}

#[test]
fn same_block_freeze_preempts_transfer_from_same_account() {
    let f = fixture();
    let store = init_store();
    let proposer = f.ids[0];
    let alice = f.ids[5];
    let bob = f.ids[4];

    // Candidate order deliberately places high-fee Transfer(nonce=0) BEFORE Freeze(nonce=0)
    // and also Transfer(nonce=1). Build must still pick Freeze(nonce=0) in Lane 0 first,
    // making both Transfers invalid and excluding them from the block.
    let high_fee_transfer_n0 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 50_000,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let high_fee_transfer_n1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE + 50_000,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let freeze_n0 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );

    let built = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        &[
            high_fee_transfer_n0,
            high_fee_transfer_n1,
            freeze_n0.clone(),
        ],
        &BlockLimits::default(),
    )
    .expect("build_block");

    assert_eq!(built.lane0_count, 1);
    assert_eq!(built.lane1_count, 0);
    assert_eq!(built.block.txs, vec![freeze_n0]);

    let verified = verify_block(&store, &built.block, Hash32::ZERO, &BlockLimits::default())
        .expect("verify_block");
    assert_eq!(verified.outcome.state_root, built.outcome.state_root);

    store.commit_block(&verified.outcome).expect("commit");
    assert!(
        store
            .get_account(&alice)
            .expect("get")
            .expect("alice")
            .frozen
    );
    assert_eq!(
        store
            .verify_supply_invariant()
            .expect("supply invariant")
            .total(),
        u128::from(TOTAL_SUPPLY)
    );
}

#[test]
fn verify_block_rejects_reverting_lane0_tx() {
    let f = fixture();
    let store = init_store();
    let proposer = f.ids[0];
    let alice = f.ids[5];

    // Unfreeze on non-frozen account fails in apply_tx -> verify_block rejects block.
    let reverting_unfreeze = SignedTx {
        tx: Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Unfreeze { account: alice },
        },
        signature: TxSignature::Recovery(
            f.actors[5]
                .1
                .sign_deterministic(&[0u8; 64])
                .expect("dummy slh"),
        ),
    };

    let built = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        std::slice::from_ref(&reverting_unfreeze),
        &BlockLimits::default(),
    )
    .expect("build excludes reverting tx");
    assert!(built.block.txs.is_empty());

    let forged_block = Block {
        header: BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: GENESIS_TS + 1_000,
            state_root: Hash32::ZERO,
            tx_root: merkle_root(&[reverting_unfreeze.tx_hash()]),
            proposer,
        },
        txs: vec![reverting_unfreeze],
    };
    assert!(matches!(
        verify_block(&store, &forged_block, Hash32::ZERO, &BlockLimits::default()),
        Err(ConsensusError::State(StateError::AccountNotFrozen(_)))
    ));
}

#[test]
fn lane0_reserve_prevents_lane1_flood_and_verify_block_enforces_lane1_cap() {
    let f = fixture();
    let store = init_store();
    let proposer = f.ids[0];

    let transfer1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[1],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 1_000,
            kind: TxKind::Transfer {
                to: f.ids[0],
                amount: ONE_CRX,
            },
        },
        &f.actors[1].0,
    );
    let transfer2 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[2],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 500,
            kind: TxKind::Transfer {
                to: f.ids[0],
                amount: ONE_CRX,
            },
        },
        &f.actors[2].0,
    );
    let freeze_l0 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[5],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: f.ids[5] },
        },
        &f.actors[5].0,
    );

    let g1 = tx_gas(&transfer1);
    let g_l0 = tx_gas(&freeze_l0);
    // Allow max_block_gas big enough for transfer1 + freeze_l0 (even both transfers if reserve didn't exist!),
    // but set lane1_max_gas so only 1 Transfer fits in Lane 1 while Freeze fits in Lane 0 reserve.
    let tight_limits = BlockLimits {
        max_block_gas: g1 + g_l0,
        max_block_bytes: LANE0_MIN_BYTE_RESERVE + transfer1.encode_size() * 4,
        max_txs: 16,
        lane0_reserve_gas: g_l0.max((g1 + g_l0).div_ceil(20)),
        lane0_reserve_bytes: LANE0_MIN_BYTE_RESERVE,
    };
    assert!(tight_limits.validate().is_ok());
    assert!(tight_limits.lane1_max_gas() >= g1);
    assert!(tight_limits.lane1_max_gas() < g1 + tx_gas(&transfer2));

    let built = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        &[transfer2.clone(), transfer1.clone(), freeze_l0.clone()],
        &tight_limits,
    )
    .expect("build with tight limits");

    assert_eq!(built.lane0_count, 1);
    assert_eq!(built.lane1_count, 1);
    assert_eq!(built.block.txs[0].tx.lane(), Lane::Lane0);
    assert_eq!(built.block.txs[1].tx_hash(), transfer1.tx_hash());
    assert!(verify_block(&store, &built.block, Hash32::ZERO, &tight_limits).is_ok());

    // Forged block packing both Lane 1 txs MUST be rejected by Lane1GasLimitExceeded
    let forged_txs = vec![transfer1, transfer2];
    let forged = Block {
        header: BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: GENESIS_TS + 1_000,
            state_root: Hash32::ZERO,
            tx_root: merkle_root(&forged_txs.iter().map(SignedTx::tx_hash).collect::<Vec<_>>()),
            proposer,
        },
        txs: forged_txs,
    };
    assert!(matches!(
        verify_block(&store, &forged, Hash32::ZERO, &tight_limits),
        Err(ConsensusError::Lane1GasLimitExceeded { .. })
    ));
}

#[test]
fn build_block_is_deterministic_across_candidate_permutations_and_orders_by_fee() {
    let f = fixture();
    let store = init_store();
    let proposer = f.ids[0];

    let low_fee = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[1],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 100,
            kind: TxKind::Transfer {
                to: f.ids[0],
                amount: ONE_CRX,
            },
        },
        &f.actors[1].0,
    );
    let mid_fee = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[2],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 1_000,
            kind: TxKind::Transfer {
                to: f.ids[0],
                amount: ONE_CRX,
            },
        },
        &f.actors[2].0,
    );
    let high_fee = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[3],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 10_000,
            kind: TxKind::Transfer {
                to: f.ids[0],
                amount: ONE_CRX,
            },
        },
        &f.actors[3].0,
    );
    let lane0_freeze = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[5],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: f.ids[5] },
        },
        &f.actors[5].0,
    );

    let b1 = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        &[
            low_fee.clone(),
            mid_fee.clone(),
            high_fee.clone(),
            lane0_freeze.clone(),
        ],
        &BlockLimits::default(),
    )
    .expect("b1");

    let b2 = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        &[
            high_fee.clone(),
            lane0_freeze.clone(),
            low_fee.clone(),
            mid_fee.clone(),
        ],
        &BlockLimits::default(),
    )
    .expect("b2");

    assert_eq!(b1.block, b2.block);
    assert_eq!(b1.outcome.state_root, b2.outcome.state_root);
    assert_eq!(
        b1.block
            .txs
            .iter()
            .map(SignedTx::tx_hash)
            .collect::<Vec<_>>(),
        vec![
            lane0_freeze.tx_hash(),
            high_fee.tx_hash(),
            mid_fee.tx_hash(),
            low_fee.tx_hash(),
        ]
    );
}
