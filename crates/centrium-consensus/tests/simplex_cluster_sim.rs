use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use centrium_consensus::{
    BLOCK_CHANNEL, BlockLimits, BlockStore, SharedTxQueue, SimplexNodeConfig, SimplexNodeHandle,
    spawn_ed25519_simplex_node,
};
use centrium_crypto::{AlgId, HybridKeypair, SlhKeypair};
use centrium_state::{ChainParams, GenesisConfig, StateStore};
use centrium_types::{
    AccountId, AccountPolicy, Hash32, ONE_CRX, Pending, SignedTx, Tx, TxKind, TxSignature,
    create_account_pop_prehash,
};
use commonware_codec::Encode;
use commonware_cryptography::Signer as _;
use commonware_cryptography::ed25519 as cw_ed25519;
use commonware_p2p::simulated::{Config as SimNetConfig, Link, Network, Oracle};
use commonware_runtime::deterministic::{self, Config as DetConfig};
use commonware_runtime::{Clock as _, Quota, Runner as _, Supervisor as _};
use commonware_utils::ordered::Set;
use commonware_utils::{NZU32, NZUsize, probability};

const GENESIS_TS_MS: u64 = 1_765_000_000_000;
const CHAIN_ID: u64 = 777;

struct KeyBundle {
    hot: HybridKeypair,
    recovery: SlhKeypair,
    policy: AccountPolicy,
    id: AccountId,
}

fn make_account(seed: u8) -> KeyBundle {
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
    let policy = AccountPolicy::new(
        hot.public_key().to_key_entry(),
        *recovery.public_key(),
        Vec::new(),
        0,
    )
    .expect("policy");
    let id = AccountId::from_policy(&policy);
    KeyBundle {
        hot,
        recovery,
        policy,
        id,
    }
}

fn sign_hot(bundle: &KeyBundle, tx: Tx) -> SignedTx {
    let pk_hash = bundle.policy.hot.pk_hash().expect("pk_hash");
    let prehash = tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash");
    let sig = bundle
        .hot
        .sign_chained_deterministic(&prehash)
        .expect("sign chained");
    SignedTx {
        tx,
        signature: TxSignature::Hot(sig),
    }
}

fn sign_recovery(bundle: &KeyBundle, tx: Tx) -> SignedTx {
    let pk_hash = bundle.recovery.public_key().pk_hash().expect("pk_hash");
    let prehash = tx
        .signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)
        .expect("prehash");
    let sig = bundle.recovery.sign(&prehash).expect("sign slh");
    SignedTx {
        tx,
        signature: TxSignature::Recovery(sig),
    }
}

struct MixedWorkload {
    txs: Vec<SignedTx>,
    created_account: AccountId,
    sender_account: AccountId,
    recipient_account: AccountId,
    cancelled_pending_id: Hash32,
}

fn build_mixed_crx_txs(
    chain_id: u64,
    params: &ChainParams,
    sender: &KeyBundle,
    recipient_instant: &KeyBundle,
    recipient_pending: &KeyBundle,
) -> MixedWorkload {
    let fresh = make_account(99);
    let pop_prehash = create_account_pop_prehash(chain_id, &fresh.policy).expect("pop prehash");
    let pop = fresh
        .hot
        .sign_chained_deterministic(&pop_prehash)
        .expect("pop sig");

    let tx0 = sign_hot(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 0,
            fee: params.min_base_fee + 50,
            kind: TxKind::CreateAccount {
                policy: fresh.policy.clone(),
                pop,
            },
        },
    );
    let tx1 = sign_hot(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 1,
            fee: params.min_base_fee + 50,
            kind: TxKind::Transfer {
                to: recipient_instant.id,
                amount: 5 * ONE_CRX,
            },
        },
    );
    let tx2 = sign_hot(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 2,
            fee: params.min_base_fee + 50,
            kind: TxKind::Transfer {
                to: recipient_pending.id,
                amount: 50_000_000 * ONE_CRX,
            },
        },
    );
    let pending_id = Pending::compute_id(&tx2.tx_hash());
    let tx3 = sign_hot(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 3,
            fee: params.min_base_fee + 50,
            kind: TxKind::CancelPending { pending_id },
        },
    );
    let tx4 = sign_hot(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 4,
            fee: params.min_base_fee + 50,
            kind: TxKind::Freeze { account: sender.id },
        },
    );
    let tx5 = sign_recovery(
        sender,
        Tx {
            chain_id,
            sender: sender.id,
            nonce: 5,
            fee: params.min_base_fee + 50,
            kind: TxKind::Unfreeze { account: sender.id },
        },
    );

    MixedWorkload {
        txs: vec![tx0, tx1, tx2, tx3, tx4, tx5],
        created_account: fresh.id,
        sender_account: sender.id,
        recipient_account: recipient_instant.id,
        cancelled_pending_id: pending_id,
    }
}

struct SimNode {
    pk: cw_ed25519::PublicKey,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    handle: SimplexNodeHandle,
}

fn default_link() -> Link {
    Link {
        latency: Duration::from_millis(20),
        jitter: Duration::from_millis(5),
        success_rate: probability!(1.0),
    }
}

async fn setup_four_node_cluster(
    context: &deterministic::Context,
    initial_txs: Vec<SignedTx>,
) -> (
    Vec<SimNode>,
    Oracle<cw_ed25519::PublicKey, deterministic::Context>,
    GenesisConfig,
    Vec<KeyBundle>,
) {
    let accounts: Vec<KeyBundle> = (1..=6u8).map(make_account).collect();
    let policies: [AccountPolicy; 6] = [
        accounts[0].policy.clone(),
        accounts[1].policy.clone(),
        accounts[2].policy.clone(),
        accounts[3].policy.clone(),
        accounts[4].policy.clone(),
        accounts[5].policy.clone(),
    ];
    let genesis = GenesisConfig::v01_six_buckets(
        ChainParams::default_for_chain(CHAIN_ID),
        GENESIS_TS_MS,
        policies,
    );

    let privs: Vec<cw_ed25519::PrivateKey> =
        (0..4u64).map(cw_ed25519::PrivateKey::from_seed).collect();
    let pubkeys: Vec<cw_ed25519::PublicKey> = privs.iter().map(|k| k.public_key()).collect();
    let participants = Set::try_from(pubkeys.clone()).expect("participant set");

    let mut proposer_by_pk = BTreeMap::new();
    for (idx, pk) in pubkeys.iter().enumerate() {
        proposer_by_pk.insert(pk.encode().to_vec(), accounts[idx].id);
    }

    let p2p_cfg = SimNetConfig {
        max_size: 4 * 1024 * 1024,
        max_peers_per_set: NZUsize!(4),
        disconnect_on_block: true,
        tracked_peer_sets: NZUsize!(3),
    };
    let (network, oracle) =
        Network::new_with_peers(context.child("sim_net"), p2p_cfg, pubkeys.clone()).await;
    let _net_handle = network.start();

    let link = default_link();
    for (i, src) in pubkeys.iter().enumerate() {
        for (j, dst) in pubkeys.iter().enumerate() {
            if i != j {
                oracle
                    .add_link(src.clone(), dst.clone(), link.clone())
                    .await
                    .expect("add_link");
            }
        }
    }

    let quota = Quota::per_second(NZU32!(10_000));
    let mut nodes = Vec::with_capacity(4);
    for (idx, (pk, priv_key)) in pubkeys.iter().zip(privs).enumerate() {
        let store = StateStore::in_memory().expect("state store");
        let g_state_root = store.init_genesis(&genesis).expect("init state genesis");
        let block_store = BlockStore::in_memory().expect("block store");
        let g_block = BlockStore::genesis_block_for(
            genesis.genesis_timestamp_ms,
            g_state_root,
            accounts[0].id,
        );
        block_store
            .init_genesis(&g_block)
            .expect("init block genesis");

        let store = Arc::new(Mutex::new(store));
        let block_store = Arc::new(Mutex::new(block_store));

        let ctl = oracle.control(pk.clone());
        let vote_net = ctl.register(0, quota).await.expect("register ch 0");
        let cert_net = ctl.register(1, quota).await.expect("register ch 1");
        let resolver_net = ctl.register(2, quota).await.expect("register ch 2");
        let block_net = ctl
            .register(BLOCK_CHANNEL, quota)
            .await
            .expect("register ch 3");

        let cfg = SimplexNodeConfig {
            partition: format!("centrium_sim_node_{idx}"),
            limits: BlockLimits::default(),
            ..Default::default()
        };

        let tx_queue = SharedTxQueue::from_txs(initial_txs.clone());
        let handle = spawn_ed25519_simplex_node(
            context.child("node").with_attribute("index", idx),
            participants.clone(),
            priv_key,
            ctl,
            Arc::clone(&store),
            Arc::clone(&block_store),
            tx_queue,
            proposer_by_pk.clone(),
            cfg,
            vote_net,
            cert_net,
            resolver_net,
            block_net,
        )
        .expect("spawn validator");

        nodes.push(SimNode {
            pk: pk.clone(),
            store,
            block_store,
            handle,
        });
    }

    (nodes, oracle, genesis, accounts)
}

async fn wait_for_height(node: &mut SimNode, target: u64) {
    loop {
        if node.handle.finality_rx.borrow().height >= target {
            return;
        }
        if node.handle.finality_rx.changed().await.is_err() {
            panic!("finality channel closed before height {target}");
        }
    }
}

async fn disconnect_peer(
    oracle: &Oracle<cw_ed25519::PublicKey, deterministic::Context>,
    peers: &[cw_ed25519::PublicKey],
    isolated_idx: usize,
) {
    let target = &peers[isolated_idx];
    for (i, other) in peers.iter().enumerate() {
        if i != isolated_idx {
            let _ = oracle.remove_link(target.clone(), other.clone()).await;
            let _ = oracle.remove_link(other.clone(), target.clone()).await;
        }
    }
}

async fn connect_full_mesh(
    oracle: &Oracle<cw_ed25519::PublicKey, deterministic::Context>,
    peers: &[cw_ed25519::PublicKey],
) {
    let link = default_link();
    for (i, a) in peers.iter().enumerate() {
        for (j, b) in peers.iter().enumerate() {
            if i != j {
                let _ = oracle.add_link(a.clone(), b.clone(), link.clone()).await;
            }
        }
    }
}

fn assert_identical_block_and_state(nodes: &[SimNode], check_heights: &[u64]) {
    let tip_height = nodes[0]
        .block_store
        .lock()
        .expect("bs0")
        .tip()
        .expect("tip")
        .0;
    for h in check_heights {
        assert!(
            *h <= tip_height,
            "requested check height {h} exceeds tip {tip_height}"
        );
        let ref_blk = nodes[0]
            .block_store
            .lock()
            .expect("bs0")
            .get_block_by_height(*h)
            .expect("get blk")
            .expect("blk present");
        let ref_hash = ref_blk.header.block_hash();

        for (idx, node) in nodes.iter().enumerate().skip(1) {
            let blk = node
                .block_store
                .lock()
                .expect("bs")
                .get_block_by_height(*h)
                .expect("get blk")
                .expect("blk present");
            assert_eq!(
                blk.header.block_hash(),
                ref_hash,
                "node {idx} block_hash diverged at height {h}"
            );
            assert_eq!(
                blk.header.state_root, ref_blk.header.state_root,
                "node {idx} state_root diverged at height {h}"
            );
        }
    }

    for (idx, node) in nodes.iter().enumerate() {
        let st = node.store.lock().expect("st");
        st.verify_supply_invariant()
            .unwrap_or_else(|e| panic!("node {idx} supply invariant failed: {e}"));
    }
}

#[test]
fn four_nodes_finalize_10000_blocks_at_1s_cadence_with_identical_state_root() {
    let wall_start = Instant::now();
    let cfg = DetConfig::default()
        .with_seed(42)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(None);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let accounts: Vec<KeyBundle> = (1..=6u8).map(make_account).collect();
        let params = ChainParams::default_for_chain(CHAIN_ID);
        let workload = build_mixed_crx_txs(CHAIN_ID, &params, &accounts[0], &accounts[1], &accounts[2]);

        let (mut nodes, _oracle, _genesis, _) =
            setup_four_node_cluster(&context, workload.txs.clone()).await;

        let target_height = 10_000u64;
        for node in &mut nodes {
            wait_for_height(node, target_height).await;
        }

        let virtual_elapsed_ms = context
            .current()
            .duration_since(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
            .expect("elapsed")
            .as_millis() as u64;
        let avg_block_ms = virtual_elapsed_ms / target_height;
        eprintln!(
            "M5.4 10k-block sim: virtual_elapsed_ms={virtual_elapsed_ms} avg_block_ms={avg_block_ms} wall_secs={:.2}",
            wall_start.elapsed().as_secs_f64()
        );
        assert!(
            (950..=1_150).contains(&avg_block_ms),
            "expected ~1s average block cadence, got {avg_block_ms}ms"
        );

        assert_identical_block_and_state(&nodes, &[1, 2, 100, 5_000, 10_000]);

        // Verify the mixed $CRX transactions actually executed and settled deterministically.
        for (idx, node) in nodes.iter().enumerate() {
            let st = node.store.lock().expect("st");
            assert!(
                st.get_account(&workload.created_account)
                    .expect("get created")
                    .is_some(),
                "node {idx} missing CreateAccount result"
            );
            let sender_acc = st
                .get_account(&workload.sender_account)
                .expect("get sender")
                .expect("sender exists");
            assert_eq!(sender_acc.nonce, 6, "node {idx} did not execute all 6 sender txs");
            assert!(!sender_acc.frozen, "sender should be unfrozen after SLH Unfreeze");
            assert_eq!(sender_acc.locked, 0, "cancelled Pending must unlock balance");
            assert!(
                st.get_pending(&workload.cancelled_pending_id)
                    .expect("get pending")
                    .is_none(),
                "cancelled Pending still present"
            );
            assert!(
                st.has_contact(&workload.sender_account, &workload.recipient_account)
                    .expect("contact"),
                "instant transfer did not record contact"
            );
            assert!(st.burned().expect("burned") >= 6 * params.min_base_fee);
        }
    });
}

#[test]
fn one_node_offline_network_continues_and_rejoin_catches_up() {
    let cfg = DetConfig::default()
        .with_seed(101)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(None);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let (mut nodes, oracle, _, _) = setup_four_node_cluster(&context, Vec::new()).await;
        let peers: Vec<cw_ed25519::PublicKey> = nodes.iter().map(|n| n.pk.clone()).collect();

        for node in &mut nodes {
            wait_for_height(node, 5).await;
        }

        // Isolate validator 3 completely; 3 of 4 remain connected (>= 2f+1).
        disconnect_peer(&oracle, &peers, 3).await;

        for node in &mut nodes[..3] {
            wait_for_height(node, 25).await;
        }

        let isolated_h = nodes[3].handle.finality_rx.borrow().height;
        assert!(
            isolated_h < 10,
            "isolated node unexpectedly advanced to height {isolated_h}"
        );

        // Reconnect validator 3 and verify catch-up + identical state_root.
        connect_full_mesh(&oracle, &peers).await;
        for node in &mut nodes {
            wait_for_height(node, 35).await;
        }

        assert_identical_block_and_state(&nodes, &[5, 25, 35]);
    });
}

#[test]
fn two_nodes_offline_network_halts_and_recovers_on_return() {
    let cfg = DetConfig::default()
        .with_seed(202)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(None);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let (mut nodes, oracle, _, _) = setup_four_node_cluster(&context, Vec::new()).await;
        let peers: Vec<cw_ed25519::PublicKey> = nodes.iter().map(|n| n.pk.clone()).collect();

        for node in &mut nodes {
            wait_for_height(node, 5).await;
        }

        // Isolate both validator 2 and validator 3 -> only 2 of 4 connected (< 2f+1 quorum = 3).
        disconnect_peer(&oracle, &peers, 2).await;
        disconnect_peer(&oracle, &peers, 3).await;

        // Drain any already-in-flight votes/finalizations, then record halted heights.
        context.sleep(Duration::from_secs(3)).await;
        let halted_heights: Vec<u64> = nodes
            .iter()
            .map(|n| n.handle.finality_rx.borrow().height)
            .collect();

        // Advance virtual time for 30 seconds: zero additional finalizations allowed!
        context.sleep(Duration::from_secs(30)).await;
        for (idx, node) in nodes.iter().enumerate() {
            let now_h = node.handle.finality_rx.borrow().height;
            assert_eq!(
                now_h, halted_heights[idx],
                "node {idx} finalized while quorum (<2f+1) was offline: {} -> {now_h}",
                halted_heights[idx]
            );
        }

        // Restore full connectivity and assert cluster resumes and converges cleanly.
        connect_full_mesh(&oracle, &peers).await;
        let max_halted = halted_heights.iter().copied().max().unwrap_or(5);
        let target = max_halted + 15;
        for node in &mut nodes {
            wait_for_height(node, target).await;
        }

        assert_identical_block_and_state(&nodes, &[5, max_halted, target]);
    });
}
