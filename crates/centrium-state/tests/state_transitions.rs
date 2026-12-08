use std::sync::OnceLock;

use centrium_crypto::{
    AlgId, CryptoError, ED25519_PK_LEN, HybridKeypair, KeyEntry, MLDSA65_PK_LEN, SlhKeypair,
};
use centrium_state::{
    ChainParams, DEFAULT_MIN_BASE_FEE, GenesisConfig, PENDING_MIN_THRESHOLD, StateError,
    StateStore, TxEffect,
};
use centrium_types::{
    AccountId, AccountPolicy, Block, BlockHeader, CREATE_ACCOUNT_DEPOSIT, GuardianApproval, Hash32,
    ONE_CRX, SignedTx, TOTAL_SUPPLY, Tx, TxKind, TxSignature, create_account_pop_prehash,
};

const CHAIN_ID: u64 = 1;
const GENESIS_TS: u64 = 1_700_000_000_000;

struct ActorKeys {
    hot: HybridKeypair,
    recovery: SlhKeypair,
}

impl ActorKeys {
    fn from_seed(seed: u8) -> Self {
        let mut s_ed = [0u8; 32];
        s_ed[0] = seed;
        let mut s_pq = [0u8; 32];
        s_pq[0] = seed.wrapping_add(100);
        let hot = HybridKeypair::from_seeds(s_ed, s_pq).expect("hybrid keypair");
        let recovery = SlhKeypair::from_seeds(
            [seed; 24],
            [seed.wrapping_add(1); 24],
            [seed.wrapping_add(2); 24],
        )
        .expect("slh keypair");
        Self { hot, recovery }
    }

    fn policy(&self, guardians: Vec<AccountId>, guardian_threshold: u8) -> AccountPolicy {
        AccountPolicy::new(
            self.hot.public_key().to_key_entry(),
            *self.recovery.public_key(),
            guardians,
            guardian_threshold,
        )
        .expect("valid policy")
    }
}

struct TestSuite {
    buckets: Vec<ActorKeys>,
    extra_hot: HybridKeypair,
}

fn suite() -> &'static TestSuite {
    static SUITE: OnceLock<TestSuite> = OnceLock::new();
    SUITE.get_or_init(|| {
        let buckets = (1u8..=10).map(ActorKeys::from_seed).collect();
        let extra_hot =
            HybridKeypair::from_seeds([0xaa; 32], [0xbb; 32]).expect("extra hybrid keypair");
        TestSuite { buckets, extra_hot }
    })
}

fn setup_store(undo_blocks: u64) -> (StateStore, Vec<AccountId>) {
    let s = suite();
    let mut params = ChainParams::default_for_chain(CHAIN_ID);
    params.undo_blocks = undo_blocks;

    let mut policies_vec = Vec::with_capacity(6);
    for actor in s.buckets.iter().take(6) {
        policies_vec.push(actor.policy(Vec::new(), 0));
    }
    let policies: [AccountPolicy; 6] = policies_vec.try_into().expect("6 policies");
    let ids: Vec<AccountId> = policies.iter().map(AccountId::from_policy).collect();
    let genesis = GenesisConfig::v01_six_buckets(params, GENESIS_TS, policies);

    let store = StateStore::in_memory().expect("in-memory store");
    store.init_genesis(&genesis).expect("init genesis");
    (store, ids)
}

fn sign_hot(tx: &Tx, kp: &HybridKeypair) -> SignedTx {
    let entry = kp.public_key().to_key_entry();
    let pk_hash = entry.pk_hash().expect("pk_hash");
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

fn sign_guardians(tx: &Tx, guardians: &[(AccountId, &HybridKeypair)]) -> SignedTx {
    let mut approvals = Vec::with_capacity(guardians.len());
    for &(id, kp) in guardians {
        let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
        let prehash = tx
            .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
            .expect("prehash");
        let sig = kp.sign_chained_deterministic(&prehash).expect("sign");
        approvals.push(GuardianApproval {
            guardian: id,
            signature: sig,
        });
    }
    SignedTx {
        tx: tx.clone(),
        signature: TxSignature::Guardians(approvals),
    }
}

fn make_pop(policy: &AccountPolicy, kp: &HybridKeypair) -> centrium_crypto::ChainedSignature {
    let m = create_account_pop_prehash(CHAIN_ID, policy).expect("pop prehash");
    kp.sign_chained_deterministic(&m).expect("sign pop")
}

fn run_single_block(
    store: &StateStore,
    height: u64,
    timestamp_ms: u64,
    proposer: AccountId,
    txs: Vec<SignedTx>,
) -> centrium_state::BlockOutcome {
    let mut exec = store
        .begin_block(height, timestamp_ms, proposer)
        .expect("begin_block");
    for tx in &txs {
        exec.apply_tx(tx).expect("apply_tx");
    }
    let outcome = exec.end_block().expect("end_block");
    let parent = Hash32::ZERO;
    let block = Block {
        header: BlockHeader {
            height,
            parent,
            timestamp_ms,
            state_root: outcome.state_root,
            tx_root: centrium_types::merkle_root(
                &txs.iter().map(SignedTx::tx_hash).collect::<Vec<_>>(),
            ),
            proposer,
        },
        txs,
    };
    let dry_run = store.execute_block(&block).expect("execute_block");
    assert_eq!(dry_run.state_root, outcome.state_root);

    let committed_root = store.commit_block(&outcome).expect("commit_block");
    assert_eq!(committed_root, outcome.state_root);
    let audit = store.verify_supply_invariant().expect("supply invariant");
    assert_eq!(audit.total(), u128::from(TOTAL_SUPPLY));
    outcome
}

#[test]
fn create_account_transfers_deposit_verifies_pop_and_rejects_small_order_keys() {
    let s = suite();
    let (store, ids) = setup_store(100);
    let proposer = ids[0];
    let sender = ids[0];

    let g1 = ids[1];
    let g2 = ids[2];
    let user_actor = &s.buckets[6];
    let user_policy = user_actor.policy(vec![g1, g2], 2);
    let user_id = AccountId::from_policy(&user_policy);
    let pop = make_pop(&user_policy, &user_actor.hot);

    let fee = DEFAULT_MIN_BASE_FEE + 500;
    let create_tx = Tx {
        chain_id: CHAIN_ID,
        sender,
        nonce: 0,
        fee,
        kind: TxKind::CreateAccount {
            policy: user_policy.clone(),
            pop: pop.clone(),
        },
    };
    let signed_create = sign_hot(&create_tx, &s.buckets[0].hot);

    // Wrong PoP rejected cleanly before committing state
    let mut bad_pop = signed_create.clone();
    if let TxKind::CreateAccount { pop: ref mut p, .. } = bad_pop.tx.kind {
        let wrong_m = create_account_pop_prehash(CHAIN_ID + 1, &user_policy).expect("prehash");
        *p = user_actor
            .hot
            .sign_chained_deterministic(&wrong_m)
            .expect("wrong pop");
    }
    let wrong_pop_signed = sign_hot(&bad_pop.tx, &s.buckets[0].hot);
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        assert_eq!(
            exec.apply_tx(&wrong_pop_signed),
            Err(StateError::UnauthorizedSignature)
        );
        assert!(exec.get_account(&user_id).expect("get").is_none());
    }

    // Small-order Ed25519 identity point `[1, 0, ..., 0]` rejected at CreateAccount
    let mut identity_ed = [0u8; ED25519_PK_LEN];
    identity_ed[0] = 1;
    let small_order_policy = AccountPolicy::new(
        KeyEntry::Hybrid {
            pk_ed: identity_ed,
            pk_mldsa: vec![0x11u8; MLDSA65_PK_LEN],
        },
        *user_actor.recovery.public_key(),
        vec![],
        0,
    )
    .expect("syntactic policy");
    let small_tx = Tx {
        chain_id: CHAIN_ID,
        sender,
        nonce: 0,
        fee,
        kind: TxKind::CreateAccount {
            policy: small_order_policy,
            pop: pop.clone(),
        },
    };
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        assert_eq!(
            exec.apply_tx(&sign_hot(&small_tx, &s.buckets[0].hot)),
            Err(StateError::InvalidKeyRegistration(
                CryptoError::SmallOrderEd25519Key
            ))
        );
    }

    // Valid CreateAccount succeeds and moves CREATE_ACCOUNT_DEPOSIT
    let outcome = run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![signed_create]);
    assert!(matches!(
        outcome.receipts[0].effect,
        TxEffect::AccountCreated {
            account,
            deposit
        } if account == user_id && deposit == CREATE_ACCOUNT_DEPOSIT
    ));
    let created = store
        .get_account(&user_id)
        .expect("get")
        .expect("user exists");
    assert_eq!(created.deposit, CREATE_ACCOUNT_DEPOSIT);
    assert_eq!(created.balance, 0);
    assert_eq!(store.burned().expect("burned"), DEFAULT_MIN_BASE_FEE);

    // Duplicate CreateAccount rejected
    let dup_tx = Tx {
        chain_id: CHAIN_ID,
        sender,
        nonce: 1,
        fee,
        kind: TxKind::CreateAccount {
            policy: user_policy,
            pop,
        },
    };
    {
        let mut exec = store
            .begin_block(2, GENESIS_TS + 2_000, proposer)
            .expect("begin");
        assert_eq!(
            exec.apply_tx(&sign_hot(&dup_tx, &s.buckets[0].hot)),
            Err(StateError::AccountAlreadyExists(user_id))
        );
    }
}

#[test]
fn transfer_instant_adds_directed_contact_and_large_non_contact_creates_pending() {
    let s = suite();
    let (store, ids) = setup_store(10);
    let alice = ids[5]; // insurance bucket: 50_000_000 CRX (10% = 5_000_000 CRX)
    let bob = ids[4]; // liquidity bucket: 100_000_000 CRX
    let proposer = ids[0];

    let alice_acc = store.get_account(&alice).expect("get").expect("alice");
    let threshold = PENDING_MIN_THRESHOLD.max(alice_acc.balance / 10);
    assert_eq!(threshold, alice_acc.balance / 10);

    // Exact boundary (== max(1000 CRX, balance/10)) MUST be instant even without prior contact
    let instant_tx = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: bob,
                amount: threshold,
            },
        },
        &s.buckets[5].hot,
    );
    let outcome1 = run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![instant_tx]);
    assert!(matches!(
        outcome1.receipts[0].effect,
        TxEffect::TransferInstant { .. }
    ));
    assert!(store.has_contact(&alice, &bob).expect("contact A->B"));
    // Directed contact: B->A does NOT exist yet!
    assert!(!store.has_contact(&bob, &alice).expect("no contact B->A"));

    // Large transfer B -> A above 10% of Bob's balance MUST go into Pending
    let bob_acc = store.get_account(&bob).expect("get").expect("bob");
    let large_amount = PENDING_MIN_THRESHOLD.max(bob_acc.balance / 10) + 1;
    let pending_tx = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: large_amount,
            },
        },
        &s.buckets[4].hot,
    );
    let outcome2 = run_single_block(&store, 2, GENESIS_TS + 2_000, bob, vec![pending_tx]);
    let pending = match &outcome2.receipts[0].effect {
        TxEffect::TransferPending { pending } => *pending,
        other => panic!("expected TransferPending, got {other:?}"),
    };
    assert_eq!(pending.release_h, 2 + 10);
    assert_eq!(
        store.get_account(&bob).expect("get").expect("bob").locked,
        large_amount
    );
    assert_eq!(store.get_pending(&pending.id).expect("get"), Some(pending));
}

#[test]
fn pending_cancel_before_release_via_hot_and_guardians() {
    let s = suite();
    let (store, ids) = setup_store(100);
    let funder = ids[0];
    let g1 = ids[1];
    let g2 = ids[2];
    let recipient = ids[3];
    let alice_actor = &s.buckets[6];
    let alice_policy = alice_actor.policy(vec![g1, g2], 2);
    let alice = AccountId::from_policy(&alice_policy);

    let create_alice = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: funder,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CreateAccount {
                policy: alice_policy.clone(),
                pop: make_pop(&alice_policy, &alice_actor.hot),
            },
        },
        &s.buckets[0].hot,
    );
    // Fund Alice with 5_000 CRX + 2 * min_base_fee (second instant transfer adds contact funder->alice,
    // wait: use 2_000 CRX to stay instant! Note 2_000 > 1_000 CRX, so split into two or transfer <= 1_000 then large? No: funder has 350M CRX, 10% is 35M CRX, so 5_000 CRX is instant from funder!)
    let fund_alice = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: funder,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: 5_000 * ONE_CRX + 2 * DEFAULT_MIN_BASE_FEE,
            },
        },
        &s.buckets[0].hot,
    );
    run_single_block(
        &store,
        1,
        GENESIS_TS + 1_000,
        funder,
        vec![create_alice, fund_alice],
    );

    // Lock 4_500 CRX (> max(1000 CRX, balance/10)) from Alice to recipient -> Pending
    let alice_acc = store.get_account(&alice).expect("get").expect("alice");
    let lock_amt = alice_acc.balance - DEFAULT_MIN_BASE_FEE; // leaves 0 balance! Tests 0-balance cancel too
    let to_pending = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: recipient,
                amount: lock_amt,
            },
        },
        &alice_actor.hot,
    );
    let outcome = run_single_block(&store, 2, GENESIS_TS + 2_000, funder, vec![to_pending]);
    let pending = match &outcome.receipts[0].effect {
        TxEffect::TransferPending { pending } => *pending,
        other => panic!("expected TransferPending, got {other:?}"),
    };
    assert_eq!(
        store
            .get_account(&alice)
            .expect("get")
            .expect("alice")
            .balance,
        0
    );

    // Reject duplicate guardian or insufficient threshold
    let cancel_tx = Tx {
        chain_id: CHAIN_ID,
        sender: alice,
        nonce: 1,
        fee: DEFAULT_MIN_BASE_FEE,
        kind: TxKind::CancelPending {
            pending_id: pending.id,
        },
    };
    {
        let mut exec = store
            .begin_block(3, GENESIS_TS + 3_000, funder)
            .expect("begin");
        let single_g = sign_guardians(&cancel_tx, &[(g1, &s.buckets[1].hot)]);
        assert_eq!(
            exec.apply_tx(&single_g),
            Err(StateError::InsufficientGuardianApprovals {
                required: 2,
                got: 1
            })
        );
        let dup_g = sign_guardians(
            &cancel_tx,
            &[(g1, &s.buckets[1].hot), (g1, &s.buckets[1].hot)],
        );
        assert_eq!(
            exec.apply_tx(&dup_g),
            Err(StateError::DuplicateGuardian(g1))
        );
    }

    // Valid 2-of-2 guardian approval unlocks pending back to Alice even when liquid balance was 0
    let valid_guardian_cancel = sign_guardians(
        &cancel_tx,
        &[(g1, &s.buckets[1].hot), (g2, &s.buckets[2].hot)],
    );
    let cancel_out = run_single_block(
        &store,
        3,
        GENESIS_TS + 3_000,
        funder,
        vec![valid_guardian_cancel],
    );
    assert!(matches!(
        cancel_out.receipts[0].effect,
        TxEffect::PendingCancelled { .. }
    ));
    let after = store.get_account(&alice).expect("get").expect("alice");
    assert_eq!(after.locked, 0);
    assert_eq!(after.balance, lock_amt - DEFAULT_MIN_BASE_FEE);
    assert!(store.get_pending(&pending.id).expect("get").is_none());

    // Now test Hot cancellation on a second Pending transfer
    let second_amt = 2_000 * ONE_CRX;
    let second_pending_tx = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 2,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: recipient,
                amount: second_amt,
            },
        },
        &alice_actor.hot,
    );
    let out4 = run_single_block(
        &store,
        4,
        GENESIS_TS + 4_000,
        funder,
        vec![second_pending_tx],
    );
    let p2 = match &out4.receipts[0].effect {
        TxEffect::TransferPending { pending } => *pending,
        other => panic!("expected pending, got {other:?}"),
    };
    let hot_cancel = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 3,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CancelPending { pending_id: p2.id },
        },
        &alice_actor.hot,
    );
    run_single_block(&store, 5, GENESIS_TS + 5_000, funder, vec![hot_cancel]);
    assert!(store.get_pending(&p2.id).expect("get").is_none());
}

#[test]
fn pending_matures_at_release_and_cancel_after_release_rejected() {
    let s = suite();
    let (store, ids) = setup_store(2);
    let bob = ids[4];
    let alice = ids[5];
    let proposer = ids[0];

    let bob_acc = store.get_account(&bob).expect("get").expect("bob");
    let large_amt = (bob_acc.balance / 10) + ONE_CRX;
    let pend_tx = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Transfer {
                to: alice,
                amount: large_amt,
            },
        },
        &s.buckets[4].hot,
    );
    let out1 = run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![pend_tx]);
    let pending = match &out1.receipts[0].effect {
        TxEffect::TransferPending { pending } => *pending,
        other => panic!("expected TransferPending, got {other:?}"),
    };
    assert_eq!(pending.release_h, 3);

    // Block 2: still locked (height 2 < release_h 3)
    run_single_block(&store, 2, GENESIS_TS + 2_000, proposer, vec![]);
    assert!(store.get_pending(&pending.id).expect("get").is_some());

    // Block 3 (height == release_h): begin_block matures Pending & adds contact; CancelPending rejected!
    let mut exec = store
        .begin_block(3, GENESIS_TS + 3_000, proposer)
        .expect("begin 3");
    let late_cancel = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: bob,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::CancelPending {
                pending_id: pending.id,
            },
        },
        &s.buckets[4].hot,
    );
    assert_eq!(
        exec.apply_tx(&late_cancel),
        Err(StateError::PendingNotFound(pending.id))
    );
    let out3 = exec.end_block().expect("end 3");
    assert_eq!(out3.matured_pending, vec![pending.id]);
    store.commit_block(&out3).expect("commit 3");

    assert!(store.has_contact(&bob, &alice).expect("contact recorded"));
    assert_eq!(
        store.get_account(&bob).expect("get").expect("bob").locked,
        0
    );
    let alice_before = 50_000_000 * ONE_CRX;
    assert_eq!(
        store
            .get_account(&alice)
            .expect("get")
            .expect("alice")
            .balance,
        alice_before + large_amt
    );
    store.verify_supply_invariant().expect("supply");
}

#[test]
fn frozen_account_cannot_transfer_and_unfreeze_requires_slh_with_cooldown() {
    let s = suite();
    let (store, ids) = setup_store(10);
    let alice = ids[5];
    let bob = ids[4];
    let proposer = ids[0];

    let freeze_tx = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &s.buckets[5].hot,
    );
    run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![freeze_tx]);
    assert!(
        store
            .get_account(&alice)
            .expect("get")
            .expect("alice")
            .frozen
    );

    // Frozen account cannot Transfer, and Hot key cannot Unfreeze
    {
        let mut exec = store
            .begin_block(2, GENESIS_TS + 2_000, proposer)
            .expect("begin");
        let transfer_tx = sign_hot(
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
            &s.buckets[5].hot,
        );
        assert_eq!(
            exec.apply_tx(&transfer_tx),
            Err(StateError::AccountFrozen(alice))
        );

        let bad_unfreeze = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 1,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::Unfreeze { account: alice },
            },
            &s.buckets[5].hot,
        );
        assert_eq!(
            exec.apply_tx(&bad_unfreeze),
            Err(StateError::UnauthorizedSignature)
        );
    }

    // Valid SLH recovery signature unfreezes at height 2 -> cooldown until 2 + 60 = 62
    let unfreeze_tx = sign_recovery(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 1,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Unfreeze { account: alice },
        },
        &s.buckets[5].recovery,
    );
    let out2 = run_single_block(&store, 2, GENESIS_TS + 2_000, proposer, vec![unfreeze_tx]);
    assert!(matches!(
        out2.receipts[0].effect,
        TxEffect::AccountUnfrozen {
            cooldown_until: 62,
            ..
        }
    ));

    // Cooldown rejects Freeze at height 3..=61, allows at 62
    for h in 3..=61 {
        if h == 3 || h == 61 {
            let mut exec = store
                .begin_block(h, GENESIS_TS + h * 1_000, proposer)
                .expect("begin");
            let early_freeze = sign_hot(
                &Tx {
                    chain_id: CHAIN_ID,
                    sender: alice,
                    nonce: 2,
                    fee: DEFAULT_MIN_BASE_FEE,
                    kind: TxKind::Freeze { account: alice },
                },
                &s.buckets[5].hot,
            );
            assert_eq!(
                exec.apply_tx(&early_freeze),
                Err(StateError::FreezeCooldownActive {
                    account: alice,
                    until_height: 62,
                })
            );
        }
        run_single_block(&store, h, GENESIS_TS + h * 1_000, proposer, vec![]);
    }

    let ok_freeze = sign_hot(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 2,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::Freeze { account: alice },
        },
        &s.buckets[5].hot,
    );
    run_single_block(&store, 62, GENESIS_TS + 62_000, proposer, vec![ok_freeze]);
    assert!(
        store
            .get_account(&alice)
            .expect("get")
            .expect("alice")
            .frozen
    );
}

#[test]
fn rotate_key_requires_slh_preserves_account_id_and_rejects_small_order() {
    let s = suite();
    let (store, ids) = setup_store(10);
    let alice = ids[5];
    let bob = ids[4];
    let proposer = ids[0];

    let new_hot_entry = s.extra_hot.public_key().to_key_entry();

    // Hot signature rejected for RotateKey
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        let bad_rot = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::RotateKey {
                    new_hot: new_hot_entry.clone(),
                },
            },
            &s.buckets[5].hot,
        );
        assert_eq!(
            exec.apply_tx(&bad_rot),
            Err(StateError::UnauthorizedSignature)
        );

        let mut small_ed = [0u8; ED25519_PK_LEN];
        small_ed[0] = 1;
        let bad_key = sign_recovery(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::RotateKey {
                    new_hot: KeyEntry::Hybrid {
                        pk_ed: small_ed,
                        pk_mldsa: vec![0x22; MLDSA65_PK_LEN],
                    },
                },
            },
            &s.buckets[5].recovery,
        );
        assert_eq!(
            exec.apply_tx(&bad_key),
            Err(StateError::InvalidKeyRegistration(
                CryptoError::SmallOrderEd25519Key
            ))
        );
    }

    // Valid RotateKey with SLH recovery key updates hot key while preserving AccountId
    let rot_tx = sign_recovery(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::RotateKey {
                new_hot: new_hot_entry.clone(),
            },
        },
        &s.buckets[5].recovery,
    );
    run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![rot_tx]);
    let updated = store.get_account(&alice).expect("get").expect("alice");
    assert_eq!(updated.policy.hot, new_hot_entry);

    // Old hot key rejected, new hot key works
    let transfer_body = Tx {
        chain_id: CHAIN_ID,
        sender: alice,
        nonce: 1,
        fee: DEFAULT_MIN_BASE_FEE,
        kind: TxKind::Transfer {
            to: bob,
            amount: ONE_CRX,
        },
    };
    {
        let mut exec = store
            .begin_block(2, GENESIS_TS + 2_000, proposer)
            .expect("begin");
        assert_eq!(
            exec.apply_tx(&sign_hot(&transfer_body, &s.buckets[5].hot)),
            Err(StateError::UnauthorizedSignature)
        );
    }
    run_single_block(
        &store,
        2,
        GENESIS_TS + 2_000,
        proposer,
        vec![sign_hot(&transfer_body, &s.extra_hot)],
    );
}

#[test]
fn sunset_algorithm_allows_only_migrate_to_self() {
    let s = suite();
    let (store, ids) = setup_store(10);
    let alice = ids[5];
    let bob = ids[4];
    let proposer = ids[0];

    // Sunset Hybrid Ed25519+ML-DSA-65
    let _ = store
        .set_sunset_algs(&[AlgId::HybridEd25519MlDsa65])
        .expect("set sunset");

    // Any tx other than MigrateToSelf (Transfer, Freeze, RotateKey, etc.) MUST fail with AccountAlgorithmSunset
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        let transfer_tx = sign_hot(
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
            &s.buckets[5].hot,
        );
        assert_eq!(
            exec.apply_tx(&transfer_tx),
            Err(StateError::AccountAlgorithmSunset(
                AlgId::HybridEd25519MlDsa65
            ))
        );

        let freeze_tx = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::Freeze { account: alice },
            },
            &s.buckets[5].hot,
        );
        assert_eq!(
            exec.apply_tx(&freeze_tx),
            Err(StateError::AccountAlgorithmSunset(
                AlgId::HybridEd25519MlDsa65
            ))
        );

        // Migrating to another sunset algorithm is rejected
        let bad_migrate = sign_recovery(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::MigrateToSelf {
                    new_hot: s.extra_hot.public_key().to_key_entry(),
                },
            },
            &s.buckets[5].recovery,
        );
        assert_eq!(
            exec.apply_tx(&bad_migrate),
            Err(StateError::TargetAlgorithmSunset(
                AlgId::HybridEd25519MlDsa65
            ))
        );
    }

    // Valid MigrateToSelf onto SLH-DSA-SHA2-192s (not sunset) succeeds with recovery SLH key
    let new_slh_hot = KeyEntry::SlhDsa {
        pk_slh: s.buckets[8].recovery.public_key().as_bytes().to_vec(),
    };
    let migrate_tx = sign_recovery(
        &Tx {
            chain_id: CHAIN_ID,
            sender: alice,
            nonce: 0,
            fee: DEFAULT_MIN_BASE_FEE,
            kind: TxKind::MigrateToSelf {
                new_hot: new_slh_hot,
            },
        },
        &s.buckets[5].recovery,
    );
    let out1 = run_single_block(&store, 1, GENESIS_TS + 1_000, proposer, vec![migrate_tx]);
    assert!(matches!(
        out1.receipts[0].effect,
        TxEffect::MigratedToSelf {
            new_alg: AlgId::SlhDsaSha2_192s,
            ..
        }
    ));

    // Migrated account can now execute Transfer signed with its new SLH-DSA hot key
    let post_migrate_transfer = sign_recovery(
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
        &s.buckets[8].recovery,
    );
    run_single_block(
        &store,
        2,
        GENESIS_TS + 2_000,
        proposer,
        vec![post_migrate_transfer],
    );
}

#[test]
fn lane_order_violation_same_block_freeze_before_transfer_and_execute_block_validation() {
    let s = suite();
    let (store, ids) = setup_store(10);
    let alice = ids[5];
    let bob = ids[4];
    let proposer = ids[0];

    // 1) Lane 1 tx followed by Lane 0 tx MUST fail with InvalidLaneOrder without mutating overlay
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        let l1 = sign_hot(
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
            &s.buckets[4].hot,
        );
        exec.apply_tx(&l1).expect("lane1 ok");

        let l0 = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::Freeze { account: alice },
            },
            &s.buckets[5].hot,
        );
        assert_eq!(exec.apply_tx(&l0), Err(StateError::InvalidLaneOrder));
        assert!(
            !exec
                .get_account(&alice)
                .expect("get")
                .expect("alice")
                .frozen
        );
    }

    // 2) Same-block Freeze (Lane 0) precedes Transfer (Lane 1) from same account -> Transfer rejected!
    {
        let mut exec = store
            .begin_block(1, GENESIS_TS + 1_000, proposer)
            .expect("begin");
        let l0 = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: alice,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE,
                kind: TxKind::Freeze { account: alice },
            },
            &s.buckets[5].hot,
        );
        exec.apply_tx(&l0).expect("freeze ok");

        let l1 = sign_hot(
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
            &s.buckets[5].hot,
        );
        assert_eq!(exec.apply_tx(&l1), Err(StateError::AccountFrozen(alice)));
    }

    // 3) Tampered tx_root / state_root rejected by execute_block
    let good_tx = sign_hot(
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
        &s.buckets[5].hot,
    );
    let mut exec = store
        .begin_block(1, GENESIS_TS + 1_000, proposer)
        .expect("begin");
    exec.apply_tx(&good_tx).expect("apply");
    let outcome = exec.end_block().expect("end");
    let valid_tx_root = centrium_types::merkle_root(&[good_tx.tx_hash()]);

    let bad_tx_root_block = Block {
        header: BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: GENESIS_TS + 1_000,
            state_root: outcome.state_root,
            tx_root: Hash32::ZERO,
            proposer,
        },
        txs: vec![good_tx.clone()],
    };
    assert!(matches!(
        store.execute_block(&bad_tx_root_block),
        Err(StateError::TxRootMismatch { .. })
    ));

    let bad_state_root_block = Block {
        header: BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: GENESIS_TS + 1_000,
            state_root: Hash32::ZERO,
            tx_root: valid_tx_root,
            proposer,
        },
        txs: vec![good_tx],
    };
    assert!(matches!(
        store.execute_block(&bad_state_root_block),
        Err(StateError::StateRootMismatch { .. })
    ));
}
