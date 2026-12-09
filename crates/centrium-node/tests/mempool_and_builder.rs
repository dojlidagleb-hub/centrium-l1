use std::sync::OnceLock;

use centrium_consensus::{BlockLimits, build_block, verify_block};
use centrium_crypto::{AlgId, ChainedSignature, CryptoError, HybridKeypair, SlhKeypair};
use centrium_node::{Mempool, MempoolConfig, MempoolError};
use centrium_state::{ChainParams, DEFAULT_MIN_BASE_FEE, GenesisConfig, StateError, StateStore};
use centrium_types::{
    AccountId, AccountPolicy, Hash32, ONE_CRX, SignedTx, TOTAL_SUPPLY, Tx, TxKind, TxSignature,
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

fn sign_recovery(tx: &Tx, kp: &SlhKeypair) -> SignedTx {
    let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
    let prehash = tx
        .signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)
        .expect("prehash");
    let sig = kp.sign_deterministic(&prehash).expect("sign slh");
    SignedTx {
        tx: tx.clone(),
        signature: TxSignature::Recovery(sig),
    }
}

fn commit_txs(
    store: &StateStore,
    parent: Hash32,
    height: u64,
    txs: Vec<SignedTx>,
    expected_included: usize,
) -> Hash32 {
    let f = fixture();
    let built = build_block(
        store,
        parent,
        height,
        GENESIS_TS + height * 1_000,
        f.ids[0],
        &txs,
        &BlockLimits::default(),
    )
    .expect("build block");
    assert_eq!(built.block.txs.len(), expected_included);
    let verified =
        verify_block(store, &built.block, parent, &BlockLimits::default()).expect("verify block");
    store.commit_block(&verified.outcome).expect("commit block");
    built.block.header.block_hash()
}

fn init_store() -> StateStore {
    let store = StateStore::in_memory().expect("in-memory store");
    store.init_genesis(&fixture().genesis).expect("genesis");
    store
}

#[test]
fn dedup_rejects_duplicate_hash_and_sender_nonce_before_signature_check() {
    let f = fixture();
    let store = init_store();
    let sender = f.ids[5];
    let to = f.ids[4];

    let mut pool = Mempool::default();

    let tx1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 100,
            kind: TxKind::Transfer {
                to,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let tx1_hash = tx1.tx_hash();
    let out = pool.insert(tx1.clone(), &store).expect("insert tx1");
    assert_eq!(out.tx_hash, tx1_hash);
    assert_eq!(out.preempted, None);
    assert_eq!(pool.stats().sig_verify_attempts, 1);

    // Re-insert exact tx1 -> rejected O(1) by tx_hash BEFORE signature verify
    assert_eq!(
        pool.insert(tx1, &store),
        Err(MempoolError::DuplicateTxHash(tx1_hash))
    );
    assert_eq!(pool.stats().dedup_hash_hits, 1);
    assert_eq!(pool.stats().sig_verify_attempts, 1);

    // Different tx2 at same (sender, nonce=0) with garbage signature -> rejected O(1) by (sender, nonce)
    // BEFORE signature verify!
    let mut tx2_garbage = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 999,
            kind: TxKind::Transfer {
                to,
                amount: 2 * ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let corrupted = ChainedSignature::new([0u8; 64], vec![0u8; 3_309]).expect("sig shape");
    tx2_garbage.signature = TxSignature::Hot(corrupted);

    assert_eq!(
        pool.insert(tx2_garbage, &store),
        Err(MempoolError::DuplicateSenderNonce { sender, nonce: 0 })
    );
    assert_eq!(pool.stats().dedup_sender_nonce_hits, 1);
    assert_eq!(pool.stats().sig_verify_attempts, 1);
}

#[test]
fn signature_verification_checks_ed25519_before_mldsa() {
    let f = fixture();
    let store = init_store();
    let sender = f.ids[5];
    let to = f.ids[4];
    let mut pool = Mempool::default();

    let valid = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let TxSignature::Hot(ref valid_chained) = valid.signature else {
        panic!("expected hot signature");
    };

    // Corrupt Ed25519 signature bytes -> rejected at cheap Ed25519 gate first
    let mut bad_ed = *valid_chained.sig_ed();
    bad_ed[0] ^= 0x01;
    let mut tx_bad_ed = valid.clone();
    tx_bad_ed.signature = TxSignature::Hot(
        ChainedSignature::new(bad_ed, valid_chained.sig_pq().to_vec()).expect("shape"),
    );
    assert_eq!(
        pool.insert(tx_bad_ed, &store),
        Err(MempoolError::InvalidSignature(
            CryptoError::InvalidEd25519Signature
        ))
    );

    // Valid Ed25519 + corrupted ML-DSA bytes -> passes Ed25519 and fails ML-DSA
    let mut bad_pq = valid_chained.sig_pq().to_vec();
    bad_pq[10] ^= 0x80;
    let sig_ed = *valid_chained.sig_ed();
    let mut tx_bad_pq = valid;
    tx_bad_pq.signature = TxSignature::Hot(ChainedSignature::new(sig_ed, bad_pq).expect("shape"));
    assert_eq!(
        pool.insert(tx_bad_pq, &store),
        Err(MempoolError::InvalidSignature(
            CryptoError::InvalidMlDsaSignature
        ))
    );
    assert_eq!(pool.stats().sig_verify_attempts, 2);
}

#[test]
fn mempool_enforces_size_per_sender_and_total_limits() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];
    let bob = f.ids[4];

    let sample = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let tx_size = sample.encode_size();

    // 1) max_tx_bytes enforced before anything else
    let mut tiny_tx_pool = Mempool::new(MempoolConfig {
        max_tx_bytes: tx_size - 1,
        ..MempoolConfig::default()
    });
    assert_eq!(
        tiny_tx_pool.insert(sample.clone(), &store),
        Err(MempoolError::TxTooLarge {
            max: tx_size - 1,
            got: tx_size
        })
    );
    assert_eq!(tiny_tx_pool.stats().sig_verify_attempts, 0);

    // 2) Per-sender cap & max_nonce_gap
    let mut limited_pool = Mempool::new(MempoolConfig {
        max_txs: 3,
        max_total_bytes: tx_size * 4,
        max_tx_bytes: tx_size * 2,
        max_txs_per_sender: 2,
        max_nonce_gap: 2,
    });

    limited_pool.insert(sample, &store).expect("alice nonce 0");
    let a1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    limited_pool.insert(a1, &store).expect("alice nonce 1");

    let a2 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 2,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    assert_eq!(
        limited_pool.insert(a2, &store),
        Err(MempoolError::SenderLimitExceeded {
            sender: alice,
            max: 2
        })
    );

    // Nonce gap rejected before signature verification
    let bob_high_nonce = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 3,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: ONE_CRX,
            },
        },
        &f.actors[4].0,
    );
    assert_eq!(
        limited_pool.insert(bob_high_nonce, &store),
        Err(MempoolError::NonceTooHigh { max: 2, got: 3 })
    );

    // Fill max_txs = 3 via bob nonce 0, then next distinct sender fails PoolFull BEFORE sig verify
    let bob0 = sign_hot(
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
    limited_pool.insert(bob0, &store).expect("bob nonce 0");
    let before_attempts = limited_pool.stats().sig_verify_attempts;

    let carol0 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: f.ids[3],
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: ONE_CRX,
            },
        },
        &f.actors[3].0,
    );
    assert_eq!(
        limited_pool.insert(carol0, &store),
        Err(MempoolError::PoolFull { max: 3 })
    );
    assert_eq!(limited_pool.stats().sig_verify_attempts, before_attempts);
}

#[test]
fn e2e_mempool_lane0_preemption_block_build_verify_and_prune() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];
    let bob = f.ids[4];
    let carol = f.ids[3];
    let proposer = f.ids[0];
    let mut pool = Mempool::default();

    // 1) Alice submits Lane 1 Transfer(nonce=0, high fee)
    let alice_transfer = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE + 50_000,
            kind: TxKind::Transfer {
                to: carol,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    let alice_transfer_hash = alice_transfer.tx_hash();
    pool.insert(alice_transfer, &store).expect("alice transfer");

    // 2) An attacker submits bogus-sig Lane 0 Freeze(nonce=0) -> MUST NOT evict Alice's Transfer!
    let mut forged_freeze = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );
    forged_freeze.signature =
        TxSignature::Hot(ChainedSignature::new([0u8; 64], vec![0u8; 3_309]).expect("dummy"));
    assert!(pool.insert(forged_freeze, &store).is_err());
    assert!(pool.contains_hash(&alice_transfer_hash));
    assert_eq!(pool.stats().preemptions, 0);

    // 3) Authenticated Lane 0 Freeze(nonce=0) from Alice preempts her Lane 1 Transfer(nonce=0)
    let real_freeze_alice = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );
    let preempt_out = pool
        .insert(real_freeze_alice.clone(), &store)
        .expect("preempt");
    assert_eq!(preempt_out.preempted, Some(alice_transfer_hash));
    assert!(!pool.contains_hash(&alice_transfer_hash));
    assert_eq!(pool.stats().preemptions, 1);

    // 4) Bob submits both Freeze(nonce=0, Lane 0) and Transfer(nonce=1, Lane 1)
    let bob_freeze = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: bob },
        },
        &f.actors[4].0,
    );
    let bob_transfer = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE + 10_000,
            kind: TxKind::Transfer {
                to: carol,
                amount: ONE_CRX,
            },
        },
        &f.actors[4].0,
    );
    pool.insert(bob_freeze.clone(), &store).expect("bob freeze");
    pool.insert(bob_transfer.clone(), &store)
        .expect("bob transfer");

    // 5) Build & verify block: both Freezes execute first, Bob's Transfer is excluded due to freeze!
    let candidates = pool.candidates();
    let built = build_block(
        &store,
        Hash32::ZERO,
        1,
        GENESIS_TS + 1_000,
        proposer,
        &candidates,
        &BlockLimits::default(),
    )
    .expect("build block");
    assert_eq!(built.lane0_count, 2);
    assert_eq!(built.lane1_count, 0);

    let verified = verify_block(&store, &built.block, Hash32::ZERO, &BlockLimits::default())
        .expect("verify block");
    store.commit_block(&verified.outcome).expect("commit block");
    assert_eq!(
        store.verify_supply_invariant().expect("supply").total(),
        u128::from(TOTAL_SUPPLY)
    );

    // 6) Prune committed txs; bob_transfer (nonce=1) is now an unexecutable head tx
    // because Bob is frozen, so prune_committed evicts it too.
    let committed_hashes: Vec<Hash32> = built.block.txs.iter().map(SignedTx::tx_hash).collect();
    let pruned = pool
        .prune_committed(&store, &committed_hashes)
        .expect("prune");
    assert_eq!(pruned, 3);
    assert_eq!(pool.len(), 0);
    assert!(!pool.contains_hash(&bob_transfer.tx_hash()));
    assert_eq!(pool.total_bytes(), 0);
}

#[test]
fn admission_rejects_transfer_exceeding_balance() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];
    let bob = f.ids[4];
    let balance = store
        .get_account(&alice)
        .expect("get account")
        .expect("alice exists")
        .balance;

    let mut pool = Mempool::default();

    let overspend = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: balance,
            },
        },
        &f.actors[5].0,
    );
    assert!(matches!(
        pool.insert(overspend, &store),
        Err(MempoolError::State(StateError::InsufficientBalance { .. }))
    ));

    let overflow = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: u64::MAX,
            },
        },
        &f.actors[5].0,
    );
    assert!(matches!(
        pool.insert(overflow, &store),
        Err(MempoolError::State(_))
    ));
    assert_eq!(pool.stats().sig_verify_attempts, 0);
    assert!(pool.is_empty());

    // Wallet is NOT bricked: a valid transfer at nonce 0 is admitted cleanly.
    let valid = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );
    pool.insert(valid, &store)
        .expect("valid transfer admitted at nonce 0");
}

#[test]
fn admission_rejects_cancel_pending_by_non_owner() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];
    let bob = f.ids[4];
    let balance = store
        .get_account(&alice)
        .expect("get account")
        .expect("alice exists")
        .balance;

    let large_transfer = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: balance / 2,
            },
        },
        &f.actors[5].0,
    );
    commit_txs(&store, Hash32::ZERO, 1, vec![large_transfer], 1);

    let pendings = store.list_pendings().expect("list pendings");
    assert_eq!(pendings.len(), 1);
    let pending_id = pendings[0].id;

    let mut pool = Mempool::default();

    let bob_cancel = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CancelPending { pending_id },
        },
        &f.actors[4].0,
    );
    assert!(matches!(
        pool.insert(bob_cancel, &store),
        Err(MempoolError::State(StateError::PendingOwnerMismatch { .. }))
    ));

    let missing_cancel = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CancelPending {
                pending_id: Hash32::from_bytes([0xAB; 32]),
            },
        },
        &f.actors[4].0,
    );
    assert!(matches!(
        pool.insert(missing_cancel, &store),
        Err(MempoolError::State(StateError::PendingNotFound(_)))
    ));

    let alice_cancel = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CancelPending { pending_id },
        },
        &f.actors[5].0,
    );
    pool.insert(alice_cancel, &store)
        .expect("owner cancel admitted");
}

#[test]
fn admission_rejects_freeze_during_unfreeze_cooldown() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];

    let freeze1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );
    let h1 = commit_txs(&store, Hash32::ZERO, 1, vec![freeze1], 1);

    let unfreeze = sign_recovery(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Unfreeze { account: alice },
        },
        &f.actors[5].1,
    );
    let _h2 = commit_txs(&store, h1, 2, vec![unfreeze], 1);

    let mut pool = Mempool::default();
    let freeze2 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 2,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &f.actors[5].0,
    );
    assert!(matches!(
        pool.insert(freeze2, &store),
        Err(MempoolError::State(StateError::FreezeCooldownActive {
            account,
            until_height: 62,
        })) if account == alice
    ));
}

#[test]
fn prune_evicts_head_tx_that_became_unexecutable() {
    let f = fixture();
    let store = init_store();
    let alice = f.ids[5];
    let bob = f.ids[4];
    let balance = store
        .get_account(&alice)
        .expect("get account")
        .expect("alice exists")
        .balance;
    let fee = DEFAULT_MIN_BASE_FEE;

    let mut pool = Mempool::default();

    let tx0 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee,
            kind: TxKind::Transfer {
                to: bob,
                amount: balance - fee - 1,
            },
        },
        &f.actors[5].0,
    );
    let tx1 = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee,
            kind: TxKind::Transfer {
                to: bob,
                amount: ONE_CRX,
            },
        },
        &f.actors[5].0,
    );

    pool.insert(tx0.clone(), &store).expect("insert tx0");
    pool.insert(tx1.clone(), &store).expect("insert tx1");

    // Build block from pool candidates: tx0 executes (leaving balance=1), tx1 fails in block builder.
    let candidates = pool.candidates();
    commit_txs(&store, Hash32::ZERO, 1, candidates, 1);

    let pruned = pool
        .prune_committed(&store, &[tx0.tx_hash()])
        .expect("prune");
    assert_eq!(pruned, 2);
    assert!(pool.is_empty());
    assert!(!pool.contains_hash(&tx1.tx_hash()));
    assert_eq!(pool.total_bytes(), 0);
}
