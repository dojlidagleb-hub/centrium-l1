use std::sync::OnceLock;

use centrium_crypto::{AlgId, HybridKeypair, SlhKeypair};
use centrium_state::{ChainParams, DEFAULT_MIN_BASE_FEE, GenesisConfig, StateStore, TxEffect};
use centrium_types::{
    AccountId, AccountPolicy, GuardianApproval, Hash32, ONE_CRX, SignedTx, TOTAL_SUPPLY, Tx,
    TxKind, TxSignature, create_account_pop_prehash,
};
use proptest::prelude::*;

const CHAIN_ID: u64 = 1;
const GENESIS_TS: u64 = 1_700_000_000_000;

struct PoolActor {
    hot: HybridKeypair,
    recovery: SlhKeypair,
}

struct ProptestPool {
    genesis_actors: Vec<PoolActor>,
    user_actors: Vec<PoolActor>,
    extra_hot: HybridKeypair,
    base_genesis: GenesisConfig,
    genesis_ids: Vec<AccountId>,
}

fn build_actor(seed: u8) -> PoolActor {
    let mut s_ed = [0u8; 32];
    s_ed[0] = seed;
    let mut s_pq = [0u8; 32];
    s_pq[0] = seed.wrapping_add(100);
    let hot = HybridKeypair::from_seeds(s_ed, s_pq).expect("hybrid");
    let recovery = SlhKeypair::from_seeds(
        [seed; 24],
        [seed.wrapping_add(1); 24],
        [seed.wrapping_add(2); 24],
    )
    .expect("slh");
    PoolActor { hot, recovery }
}

fn pool() -> &'static ProptestPool {
    static POOL: OnceLock<ProptestPool> = OnceLock::new();
    POOL.get_or_init(|| {
        let genesis_actors: Vec<PoolActor> = (1u8..=6).map(build_actor).collect();
        let user_actors: Vec<PoolActor> = (7u8..=10).map(build_actor).collect();
        let extra_hot = HybridKeypair::from_seeds([0xdd; 32], [0xee; 32]).expect("extra hybrid");

        let mut policies_vec = Vec::with_capacity(6);
        for actor in &genesis_actors {
            policies_vec.push(
                AccountPolicy::new(
                    actor.hot.public_key().to_key_entry(),
                    *actor.recovery.public_key(),
                    Vec::new(),
                    0,
                )
                .expect("policy"),
            );
        }
        let policies: [AccountPolicy; 6] = policies_vec.try_into().expect("6 policies");
        let genesis_ids: Vec<AccountId> = policies.iter().map(AccountId::from_policy).collect();

        let mut params = ChainParams::default_for_chain(CHAIN_ID);
        params.undo_blocks = 3;
        let base_genesis = GenesisConfig::v01_six_buckets(params, GENESIS_TS, policies);

        ProptestPool {
            genesis_actors,
            user_actors,
            extra_hot,
            base_genesis,
            genesis_ids,
        }
    })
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

fn sign_guardian(tx: &Tx, guardian_id: AccountId, kp: &HybridKeypair) -> SignedTx {
    let pk_hash = kp.public_key().pk_hash().expect("pk_hash");
    let prehash = tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash");
    let sig = kp.sign_chained_deterministic(&prehash).expect("sign");
    SignedTx {
        tx: tx.clone(),
        signature: TxSignature::Guardians(vec![GuardianApproval {
            guardian: guardian_id,
            signature: sig,
        }]),
    }
}

#[derive(Debug, Clone)]
enum Op {
    CreateUser {
        funder_idx: usize,
        user_idx: usize,
        tip: u64,
    },
    Transfer {
        from_idx: usize,
        to_idx: usize,
        large: bool,
        amount_crx: u64,
        tip: u64,
        corrupt_sig: bool,
    },
    CancelLastPending {
        use_guardian: bool,
        tip: u64,
    },
    Freeze {
        actor_idx: usize,
        use_guardian: bool,
        tip: u64,
    },
    AdvanceBlock,
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0usize..6, 0usize..4, 0u64..=5_000).prop_map(|(funder_idx, user_idx, tip)| {
            Op::CreateUser {
                funder_idx,
                user_idx,
                tip,
            }
        }),
        8 => (0usize..10, 0usize..10, any::<bool>(), 1u64..=5_000, 0u64..=5_000, prop::bool::weighted(0.1)).prop_map(
            |(from_idx, to_idx, large, amount_crx, tip, corrupt_sig)| Op::Transfer {
                from_idx,
                to_idx,
                large,
                amount_crx,
                tip,
                corrupt_sig,
            },
        ),
        3 => (any::<bool>(), 0u64..=5_000).prop_map(|(use_guardian, tip)| Op::CancelLastPending {
            use_guardian,
            tip,
        }),
        2 => (0usize..10, any::<bool>(), 0u64..=5_000).prop_map(|(actor_idx, use_guardian, tip)| {
            Op::Freeze {
                actor_idx,
                use_guardian,
                tip,
            }
        }),
        3 => Just(Op::AdvanceBlock),
    ]
}

fn slot_actor(slot: usize) -> (AccountId, &'static PoolActor, Option<usize>) {
    let p = pool();
    if slot < 6 {
        (p.genesis_ids[slot], &p.genesis_actors[slot], None)
    } else {
        let user_i = (slot - 6) % p.user_actors.len();
        let guardian_idx = user_i % 6;
        let g_id = p.genesis_ids[guardian_idx];
        let policy = AccountPolicy::new(
            p.user_actors[user_i].hot.public_key().to_key_entry(),
            *p.user_actors[user_i].recovery.public_key(),
            vec![g_id],
            1,
        )
        .expect("policy");
        (
            AccountId::from_policy(&policy),
            &p.user_actors[user_i],
            Some(guardian_idx),
        )
    }
}

fn user_policy(user_i: usize) -> AccountPolicy {
    let p = pool();
    let g_id = p.genesis_ids[user_i % 6];
    AccountPolicy::new(
        p.user_actors[user_i].hot.public_key().to_key_entry(),
        *p.user_actors[user_i].recovery.public_key(),
        vec![g_id],
        1,
    )
    .expect("policy")
}

fn check_invariants(store: &StateStore, expected_root: Hash32) {
    let committed_root = store.state_root().expect("state_root");
    assert_eq!(committed_root, expected_root);
    let audit = store.verify_supply_invariant().expect("supply invariant");
    assert_eq!(audit.total(), u128::from(TOTAL_SUPPLY));
    assert_eq!(audit.sum_locked, audit.sum_pending);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000))]

    #[test]
    fn prop_thousand_sequences_preserve_supply_invariant(ops in prop::collection::vec(arb_op(), 4..=8)) {
        let p = pool();
        let store = StateStore::in_memory().expect("in-memory store");
        store.init_genesis(&p.base_genesis).expect("init genesis");

        let mut height = 0u64;
        let mut pending_queue: Vec<(Hash32, AccountId, usize)> = Vec::new();
        let mut op_idx = 0usize;

        while op_idx < ops.len() {
            height += 1;
            let ts = GENESIS_TS + height * 1_000;
            let proposer = p.genesis_ids[(height as usize) % 6];
            let mut exec = store.begin_block(height, ts, proposer).expect("begin_block");

            // Drop pendings matured during begin_block
            let current_pendings = store.list_pendings().expect("list_pendings");
            pending_queue.retain(|(id, _, _)| {
                current_pendings.iter().any(|pend| pend.id == *id) && exec.get_pending(id).ok().flatten().is_some()
            });

            // Partition current slice up to next AdvanceBlock into Lane0 followed by Lane1
            let mut slice_end = op_idx;
            while slice_end < ops.len() && !matches!(ops[slice_end], Op::AdvanceBlock) {
                slice_end += 1;
            }
            let block_ops = &ops[op_idx..slice_end];

            // First pass: Lane 0 ops (CancelPending, Freeze)
            for op in block_ops {
                match op {
                    Op::CancelLastPending { use_guardian, tip } => {
                        if let Some((pending_id, owner_id, owner_slot)) =
                            pending_queue.last().cloned()
                            && let Some(acc) = exec.get_account(&owner_id).expect("get")
                        {
                            let (_, actor, maybe_g) = slot_actor(owner_slot);
                            let tx = Tx {
                                chain_id: CHAIN_ID,
                                sender: owner_id,
                                nonce: acc.nonce,
                                fee: DEFAULT_MIN_BASE_FEE + *tip,
                                kind: TxKind::CancelPending { pending_id },
                            };
                            let signed = if *use_guardian {
                                if let Some(g_idx) = maybe_g {
                                    sign_guardian(
                                        &tx,
                                        p.genesis_ids[g_idx],
                                        &p.genesis_actors[g_idx].hot,
                                    )
                                } else {
                                    sign_hot(&tx, &actor.hot)
                                }
                            } else {
                                sign_hot(&tx, &actor.hot)
                            };
                            if exec.apply_tx(&signed).is_ok() {
                                pending_queue.pop();
                            }
                            let _ = exec
                                .verify_supply_invariant()
                                .expect("in-block invariant");
                        }
                    }
                    Op::Freeze { actor_idx, use_guardian, tip } => {
                        let (target_id, actor, maybe_g) = slot_actor(*actor_idx);
                        if let Some(acc) = exec.get_account(&target_id).expect("get") {
                            let tx = Tx {
                                chain_id: CHAIN_ID,
                                sender: target_id,
                                nonce: acc.nonce,
                                fee: DEFAULT_MIN_BASE_FEE + *tip,
                                kind: TxKind::Freeze { account: target_id },
                            };
                            let signed = if *use_guardian {
                                if let Some(g_idx) = maybe_g {
                                    sign_guardian(&tx, p.genesis_ids[g_idx], &p.genesis_actors[g_idx].hot)
                                } else {
                                    sign_hot(&tx, &actor.hot)
                                }
                            } else {
                                sign_hot(&tx, &actor.hot)
                            };
                            let _ = exec.apply_tx(&signed);
                            let _ = exec.verify_supply_invariant().expect("in-block invariant");
                        }
                    }
                    _ => {}
                }
            }

            // Second pass: Lane 1 ops (CreateUser, Transfer)
            for op in block_ops {
                match op {
                    Op::CreateUser { funder_idx, user_idx, tip } => {
                        let (funder_id, funder_actor, _) = slot_actor(*funder_idx);
                        if let Some(acc) = exec.get_account(&funder_id).expect("get") {
                            let pol = user_policy(*user_idx);
                            let pop_m = create_account_pop_prehash(CHAIN_ID, &pol).expect("pop");
                            let pop = p.user_actors[*user_idx]
                                .hot
                                .sign_chained_deterministic(&pop_m)
                                .expect("sign pop");
                            let tx = Tx {
                                chain_id: CHAIN_ID,
                                sender: funder_id,
                                nonce: acc.nonce,
                                fee: DEFAULT_MIN_BASE_FEE + *tip,
                                kind: TxKind::CreateAccount { policy: pol, pop },
                            };
                            let _ = exec.apply_tx(&sign_hot(&tx, &funder_actor.hot));
                            let _ = exec.verify_supply_invariant().expect("in-block invariant");
                        }
                    }
                    Op::Transfer { from_idx, to_idx, large, amount_crx, tip, corrupt_sig } => {
                        let (from_id, from_actor, _) = slot_actor(*from_idx);
                        let (to_id, _, _) = slot_actor(*to_idx);
                        if let Some(acc) = exec.get_account(&from_id).expect("get") {
                            let amount = if *large && acc.balance >= 2 * ONE_CRX {
                                (acc.balance / 5).max(1_500 * ONE_CRX).min(acc.balance.saturating_sub(DEFAULT_MIN_BASE_FEE + *tip))
                            } else {
                                (*amount_crx) * ONE_CRX
                            };
                            if amount > 0 {
                                let tx = Tx {
                                    chain_id: CHAIN_ID,
                                    sender: from_id,
                                    nonce: acc.nonce,
                                    fee: DEFAULT_MIN_BASE_FEE + *tip,
                                    kind: TxKind::Transfer { to: to_id, amount },
                                };
                                let mut signed = sign_hot(&tx, &from_actor.hot);
                                if *corrupt_sig {
                                    signed.tx.nonce = signed.tx.nonce.wrapping_add(99);
                                }
                                if let Ok(receipt) = exec.apply_tx(&signed)
                                    && let TxEffect::TransferPending { pending } = receipt.effect
                                {
                                    pending_queue.push((pending.id, from_id, *from_idx));
                                }
                                let _ = exec.verify_supply_invariant().expect("in-block invariant");
                            }
                        }
                    }
                    _ => {}
                }
            }

            let outcome = exec.end_block().expect("end_block");
            store.commit_block(&outcome).expect("commit_block");
            check_invariants(&store, outcome.state_root);

            op_idx = if slice_end < ops.len() { slice_end + 1 } else { slice_end };
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4))]

    #[test]
    fn prop_recovery_unfreeze_and_rotate_preserve_supply(
        target_idx in 0usize..6,
        tip in 0u64..=10_000,
        transfer_crx in 1u64..=1_000,
    ) {
        let p = pool();
        let store = StateStore::in_memory().expect("store");
        store.init_genesis(&p.base_genesis).expect("genesis");

        let target = p.genesis_ids[target_idx];
        let recipient = p.genesis_ids[(target_idx + 1) % 6];
        let actor = &p.genesis_actors[target_idx];

        // Block 1: Freeze
        let mut exec1 = store.begin_block(1, GENESIS_TS + 1_000, target).expect("b1");
        let freeze_tx = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: target,
                nonce: 0,
                fee: DEFAULT_MIN_BASE_FEE + tip,
                kind: TxKind::Freeze { account: target },
            },
            &actor.hot,
        );
        exec1.apply_tx(&freeze_tx).expect("freeze");
        let o1 = exec1.end_block().expect("e1");
        store.commit_block(&o1).expect("c1");
        check_invariants(&store, o1.state_root);

        // Block 2: Unfreeze (SLH) + RotateKey (SLH) in Lane 0, then Transfer in Lane 1 with new hot key
        let mut exec2 = store.begin_block(2, GENESIS_TS + 2_000, recipient).expect("b2");
        let unfreeze_tx = sign_recovery(
            &Tx {
                chain_id: CHAIN_ID,
                sender: target,
                nonce: 1,
                fee: DEFAULT_MIN_BASE_FEE + tip,
                kind: TxKind::Unfreeze { account: target },
            },
            &actor.recovery,
        );
        exec2.apply_tx(&unfreeze_tx).expect("unfreeze");

        let rotate_tx = sign_recovery(
            &Tx {
                chain_id: CHAIN_ID,
                sender: target,
                nonce: 2,
                fee: DEFAULT_MIN_BASE_FEE + tip,
                kind: TxKind::RotateKey {
                    new_hot: p.extra_hot.public_key().to_key_entry(),
                },
            },
            &actor.recovery,
        );
        exec2.apply_tx(&rotate_tx).expect("rotate");

        let transfer_tx = sign_hot(
            &Tx {
                chain_id: CHAIN_ID,
                sender: target,
                nonce: 3,
                fee: DEFAULT_MIN_BASE_FEE + tip,
                kind: TxKind::Transfer {
                    to: recipient,
                    amount: transfer_crx * ONE_CRX,
                },
            },
            &p.extra_hot,
        );
        exec2.apply_tx(&transfer_tx).expect("transfer after rotate");

        let o2 = exec2.end_block().expect("e2");
        store.commit_block(&o2).expect("c2");
        check_invariants(&store, o2.state_root);
    }
}
