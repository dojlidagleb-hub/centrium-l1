use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use centrium_consensus::{
    BLOCK_CHANNEL, BlockLimits, BlockStore, CheckpointConfig, ConsensusError, FaultKind,
    HybridVoteScheme, SLH_CHECKPOINT_INTERVAL, SharedTxQueue, SimplexNodeConfig, SimplexNodeHandle,
    VALIDATOR_MIN_UNBOND_MS, VALIDATOR_MIN_UNBOND_SECS, ValidatorStakeRegistry,
    spawn_hybrid_pq_simplex_node,
};
use centrium_crypto::{
    AlgId, HybridKeypair, HybridPublicKey, SLH_SEED_PART_LEN, SlhKeypair, SlhPublicKey,
};
use centrium_state::{ChainParams, GenesisConfig, StateStore};
use centrium_types::{
    AccountId, AccountPolicy, Hash32, ONE_CRX, Pending, SignedTx, Tx, TxKind, TxSignature,
    create_account_pop_prehash,
};
use commonware_actor::{Feedback, Unreliable};
use commonware_codec::{Copying, Encode, Read};
use commonware_consensus::simplex::types::{Notarize, Proposal, Vote};
use commonware_cryptography::Signer as _;
use commonware_cryptography::ed25519 as cw_ed25519;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::simulated::{Config as SimNetConfig, Link, Network, Oracle};
use commonware_p2p::{CheckedSender, LimitedSender, Recipients, Sender as _};
use commonware_runtime::deterministic::{self, Config as DetConfig};
use commonware_runtime::{Clock as _, IoBufs, Quota, Runner as _, Supervisor as _};
use commonware_utils::{NZU32, NZUsize, probability};

const GENESIS_TS_MS: u64 = 1_765_000_000_000;
const CHAIN_ID: u64 = 888;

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
        [seed; SLH_SEED_PART_LEN],
        [seed.wrapping_add(1); SLH_SEED_PART_LEN],
        [seed.wrapping_add(2); SLH_SEED_PART_LEN],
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

fn validator_pq_keys(idx: usize) -> (Arc<HybridKeypair>, Arc<SlhKeypair>) {
    let seed = u8::try_from(idx).expect("idx fits u8");
    let mut s_ed = [0u8; 32];
    s_ed[0] = seed.wrapping_add(31);
    let mut s_pq = [0u8; 32];
    s_pq[0] = seed.wrapping_add(131);
    let hybrid = Arc::new(HybridKeypair::from_seeds(s_ed, s_pq).expect("validator hybrid"));
    let slh = Arc::new(
        SlhKeypair::from_seeds(
            [seed.wrapping_add(41); SLH_SEED_PART_LEN],
            [seed.wrapping_add(42); SLH_SEED_PART_LEN],
            [seed.wrapping_add(43); SLH_SEED_PART_LEN],
        )
        .expect("validator slh"),
    );
    (hybrid, slh)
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

struct HybridSimNode {
    pk: cw_ed25519::PublicKey,
    hybrid_pk: HybridPublicKey,
    slh_pk: SlhPublicKey,
    scheme: HybridVoteScheme,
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

#[derive(Clone)]
struct EquivocatingVoteSender<S: LimitedSender> {
    inner: S,
    offender_scheme: HybridVoteScheme,
    min_view: u64,
    triggered: Arc<AtomicBool>,
}

struct EquivocatingCheckedSender<'a, S: LimitedSender> {
    checked: S::Checked<'a>,
    clone_sender: S,
    offender_scheme: HybridVoteScheme,
    min_view: u64,
    triggered: Arc<AtomicBool>,
}

impl<S: LimitedSender> LimitedSender for EquivocatingVoteSender<S> {
    type PublicKey = S::PublicKey;
    type Checked<'a>
        = EquivocatingCheckedSender<'a, S>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let clone_sender = self.inner.clone();
        let checked = self.inner.check(recipients)?;
        Ok(EquivocatingCheckedSender {
            checked,
            clone_sender,
            offender_scheme: self.offender_scheme.clone(),
            min_view: self.min_view,
            triggered: Arc::clone(&self.triggered),
        })
    }
}

impl<S: LimitedSender> CheckedSender for EquivocatingCheckedSender<'_, S> {
    type PublicKey = S::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.checked.recipients()
    }

    fn send(mut self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let bufs: IoBufs = message.into();
        let raw = bufs.coalesce();
        let fb = self.checked.send(raw.clone(), priority);
        if let Ok(Vote::Notarize(honest)) =
            Vote::<HybridVoteScheme, Sha256Digest>::read_cfg(&mut Copying(raw.as_ref()), &())
            && honest.proposal.round.view().get() >= self.min_view
            && !self.triggered.swap(true, Ordering::SeqCst)
        {
            let forged_proposal = Proposal::new(
                honest.proposal.round,
                honest.proposal.parent,
                Sha256Digest([0xEE; 32]),
            );
            if let Some(forged_notarize) = Notarize::sign(&self.offender_scheme, forged_proposal) {
                let forged_bytes =
                    Vote::<HybridVoteScheme, Sha256Digest>::Notarize(forged_notarize).encode();
                let _ = self.clone_sender.send(Recipients::All, forged_bytes, true);
            }
        }
        fb
    }
}

#[derive(Clone, Copy)]
struct SimCheckpointOpts {
    checkpoint_interval: u64,
    epoch_length: Option<u64>,
    auto_prune_certificates: bool,
    equivocate_node_idx: Option<(usize, u64)>,
}

impl Default for SimCheckpointOpts {
    fn default() -> Self {
        Self {
            checkpoint_interval: SLH_CHECKPOINT_INTERVAL,
            epoch_length: None,
            auto_prune_certificates: true,
            equivocate_node_idx: None,
        }
    }
}

async fn setup_four_hybrid_cluster(
    context: &deterministic::Context,
    initial_txs: Vec<SignedTx>,
    opts: SimCheckpointOpts,
) -> (
    Vec<HybridSimNode>,
    Oracle<cw_ed25519::PublicKey, deterministic::Context>,
    GenesisConfig,
    Vec<KeyBundle>,
    Vec<SlhPublicKey>,
) {
    let per_node = [
        initial_txs.clone(),
        initial_txs.clone(),
        initial_txs.clone(),
        initial_txs,
    ];
    setup_four_hybrid_cluster_per_node_txs(context, per_node, opts).await
}

async fn setup_four_hybrid_cluster_per_node_txs(
    context: &deterministic::Context,
    per_node_txs: [Vec<SignedTx>; 4],
    opts: SimCheckpointOpts,
) -> (
    Vec<HybridSimNode>,
    Oracle<cw_ed25519::PublicKey, deterministic::Context>,
    GenesisConfig,
    Vec<KeyBundle>,
    Vec<SlhPublicKey>,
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
    let pq_pairs: Vec<(Arc<HybridKeypair>, Arc<SlhKeypair>)> =
        (0..4).map(validator_pq_keys).collect();

    let mut validators: Vec<(cw_ed25519::PublicKey, HybridPublicKey, SlhPublicKey)> = pubkeys
        .iter()
        .zip(pq_pairs.iter())
        .map(|(p2p, (hyb, slh))| (p2p.clone(), hyb.public_key().clone(), *slh.public_key()))
        .collect();
    validators.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
    let ordered_slh_pks: Vec<SlhPublicKey> = validators.iter().map(|(_, _, s)| *s).collect();
    let hybrid_committee: Vec<(cw_ed25519::PublicKey, HybridPublicKey)> = validators
        .iter()
        .map(|(p2p, h, _)| (p2p.clone(), h.clone()))
        .collect();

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

    for (idx, (pk, (local_hybrid, local_slh))) in pubkeys.iter().zip(pq_pairs).enumerate() {
        let store = StateStore::in_memory().expect("state store");
        let g_state_root = store.init_genesis(&genesis).expect("init state genesis");
        let block_store = BlockStore::in_memory().expect("block store");
        let g_block = BlockStore::genesis_block_for(
            genesis.genesis_timestamp_ms,
            g_state_root,
            accounts[0].id,
        );
        let genesis_hash = block_store
            .init_genesis(&g_block)
            .expect("init block genesis");

        let store = Arc::new(Mutex::new(store));
        let block_store = Arc::new(Mutex::new(block_store));

        let ctl = oracle.control(pk.clone());
        let (vote_tx, vote_rx) = ctl.register(0, quota).await.expect("register ch 0");
        let cert_net = ctl.register(1, quota).await.expect("register ch 1");
        let resolver_net = ctl.register(2, quota).await.expect("register ch 2");
        let block_net = ctl
            .register(BLOCK_CHANNEL, quota)
            .await
            .expect("register ch 3");

        let local_signer_index = u32::try_from(
            validators
                .iter()
                .position(|(p, _, _)| p == pk)
                .expect("validator index"),
        )
        .expect("u32");

        let base_cfg = SimplexNodeConfig::default();
        let cfg = SimplexNodeConfig {
            partition: format!("centrium_pq_sim_node_{idx}"),
            limits: BlockLimits::default(),
            track_historical_votes: true,
            checkpoint: Some(CheckpointConfig {
                chain_id: CHAIN_ID,
                epoch: base_cfg.epoch.get(),
                checkpoint_interval: opts.checkpoint_interval,
                epoch_length: opts.epoch_length,
                local_signer_index,
                local_slh_keypair: Arc::clone(&local_slh),
                validator_slh_keys: ordered_slh_pks.clone(),
                auto_prune_certificates: opts.auto_prune_certificates,
            }),
            ..base_cfg
        };

        let tx_queue = SharedTxQueue::from_txs(per_node_txs[idx].clone());
        let (handle, scheme) = if let Some((eq_idx, min_view)) = opts.equivocate_node_idx
            && eq_idx == idx
        {
            let offender_scheme = HybridVoteScheme::signer(
                CHAIN_ID,
                &cfg.namespace,
                hybrid_committee.clone(),
                pk.clone(),
                Arc::clone(&local_hybrid),
            )
            .expect("offender scheme");
            let wrapped_tx = EquivocatingVoteSender {
                inner: vote_tx,
                offender_scheme,
                min_view,
                triggered: Arc::new(AtomicBool::new(false)),
            };
            spawn_hybrid_pq_simplex_node(
                context.child("node").with_attribute("index", idx),
                CHAIN_ID,
                genesis_hash,
                validators.clone(),
                pk.clone(),
                Arc::clone(&local_hybrid),
                Arc::clone(&local_slh),
                ctl,
                Arc::clone(&store),
                Arc::clone(&block_store),
                tx_queue,
                proposer_by_pk.clone(),
                cfg,
                (wrapped_tx, vote_rx),
                cert_net,
                resolver_net,
                block_net,
            )
            .expect("spawn equivocating validator")
        } else {
            spawn_hybrid_pq_simplex_node(
                context.child("node").with_attribute("index", idx),
                CHAIN_ID,
                genesis_hash,
                validators.clone(),
                pk.clone(),
                Arc::clone(&local_hybrid),
                Arc::clone(&local_slh),
                ctl,
                Arc::clone(&store),
                Arc::clone(&block_store),
                tx_queue,
                proposer_by_pk.clone(),
                cfg,
                (vote_tx, vote_rx),
                cert_net,
                resolver_net,
                block_net,
            )
            .expect("spawn validator")
        };

        nodes.push(HybridSimNode {
            pk: pk.clone(),
            hybrid_pk: local_hybrid.public_key().clone(),
            slh_pk: *local_slh.public_key(),
            scheme,
            store,
            block_store,
            handle,
        });
    }

    (nodes, oracle, genesis, accounts, ordered_slh_pks)
}

async fn wait_for_height(node: &mut HybridSimNode, target: u64) {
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

fn assert_identical_block_and_state(nodes: &[HybridSimNode], check_heights: &[u64]) {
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
fn hybrid_pq_four_nodes_finalize_10000_blocks_with_slh_checkpoints_and_safe_pruning() {
    let wall_start = Instant::now();
    let cfg = DetConfig::default()
        .with_seed(42)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(None);
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let accounts: Vec<KeyBundle> = (1..=6u8).map(make_account).collect();
        let params = ChainParams::default_for_chain(CHAIN_ID);
        let workload =
            build_mixed_crx_txs(CHAIN_ID, &params, &accounts[0], &accounts[1], &accounts[2]);

        let (mut nodes, _oracle, _genesis, _, slh_pks) = setup_four_hybrid_cluster(
            &context,
            workload.txs.clone(),
            SimCheckpointOpts::default(),
        )
        .await;

        let target_height = 10_000u64;
        for node in &mut nodes {
            wait_for_height(node, target_height).await;
        }
        context.sleep(Duration::from_secs(2)).await;

        let virtual_elapsed_ms = context
            .current()
            .duration_since(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
            .expect("elapsed")
            .as_millis() as u64;
        let avg_block_ms = virtual_elapsed_ms / target_height;
        eprintln!(
            "M6.5 hybrid PQ 10k-block sim: virtual_elapsed_ms={virtual_elapsed_ms} avg_block_ms={avg_block_ms} wall_secs={:.2}",
            wall_start.elapsed().as_secs_f64()
        );
        assert!(
            (950..=1_150).contains(&avg_block_ms),
            "expected ~1s average block cadence, got {avg_block_ms}ms"
        );

        assert_identical_block_and_state(&nodes, &[1, 2, 100, 3_600, 7_200, 10_000]);

        for (idx, node) in nodes.iter().enumerate() {
            let stats = node.scheme.stats();
            assert!(
                stats.ed25519_checks > 0 && stats.mldsa_checks > 0,
                "node {idx} missing hybrid PQ vote checks: {stats:?}"
            );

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
            assert_eq!(sender_acc.nonce, 6);
            assert!(!sender_acc.frozen);
            assert_eq!(sender_acc.locked, 0);
            assert!(
                st.get_pending(&workload.cancelled_pending_id)
                    .expect("get pending")
                    .is_none()
            );
            assert!(
                st.has_contact(&workload.sender_account, &workload.recipient_account)
                    .expect("contact")
            );
            assert!(st.burned().expect("burned") >= 6 * params.min_base_fee);
            drop(st);

            let bs = node.block_store.lock().expect("bs");
            assert_eq!(
                bs.last_slh_height().expect("last slh"),
                Some(7_200),
                "node {idx} expected last SLH checkpoint at 7200"
            );
            for ckpt_h in [3_600_u64, 7_200_u64] {
                let ckpt = bs
                    .get_slh_checkpoint(ckpt_h, 4)
                    .expect("get ckpt")
                    .unwrap_or_else(|| panic!("node {idx} missing SLH checkpoint at {ckpt_h}"));
                assert!(ckpt.verify(&slh_pks), "node {idx} invalid ckpt at {ckpt_h}");
                assert!(!ckpt.body.is_epoch_boundary);
            }

            // Pruning must delete < 7_199 and retain >= 7_199.
            for pruned_h in [1_u64, 100, 3_600, 7_198] {
                assert!(
                    bs.get_finalization_by_height(pruned_h)
                        .expect("get cert")
                        .is_none(),
                    "node {idx} cert at {pruned_h} should have been pruned"
                );
            }
            for kept_h in [7_199_u64, 7_200, 7_201, 10_000] {
                assert!(
                    bs.get_finalization_by_height(kept_h)
                        .expect("get cert")
                        .is_some(),
                    "node {idx} cert at {kept_h} must not be pruned"
                );
            }
        }
    });
}

#[test]
fn hybrid_pq_one_node_offline_continues_and_rejoin_catches_up() {
    let cfg = DetConfig::default()
        .with_seed(111)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(Some(Duration::from_secs(60)));
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let (mut nodes, oracle, _, _, _) =
            setup_four_hybrid_cluster(&context, Vec::new(), SimCheckpointOpts::default()).await;
        let peers: Vec<cw_ed25519::PublicKey> = nodes.iter().map(|n| n.pk.clone()).collect();

        for node in &mut nodes {
            wait_for_height(node, 5).await;
        }

        disconnect_peer(&oracle, &peers, 3).await;
        for node in &mut nodes[..3] {
            wait_for_height(node, 20).await;
        }

        let isolated_h = nodes[3].handle.finality_rx.borrow().height;
        assert!(isolated_h < 10, "isolated node reached {isolated_h}");

        connect_full_mesh(&oracle, &peers).await;
        for node in &mut nodes {
            wait_for_height(node, 25).await;
        }

        assert_identical_block_and_state(&nodes, &[5, 20, 25]);
    });
}

#[test]
fn hybrid_pq_two_nodes_offline_halts_and_recovers() {
    let cfg = DetConfig::default()
        .with_seed(222)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(Some(Duration::from_secs(60)));
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let (mut nodes, oracle, _, _, _) =
            setup_four_hybrid_cluster(&context, Vec::new(), SimCheckpointOpts::default()).await;
        let peers: Vec<cw_ed25519::PublicKey> = nodes.iter().map(|n| n.pk.clone()).collect();

        for node in &mut nodes {
            wait_for_height(node, 5).await;
        }

        disconnect_peer(&oracle, &peers, 2).await;
        disconnect_peer(&oracle, &peers, 3).await;

        context.sleep(Duration::from_secs(3)).await;
        let halted_heights: Vec<u64> = nodes
            .iter()
            .map(|n| n.handle.finality_rx.borrow().height)
            .collect();

        context.sleep(Duration::from_secs(15)).await;
        for (idx, node) in nodes.iter().enumerate() {
            assert_eq!(
                node.handle.finality_rx.borrow().height,
                halted_heights[idx],
                "node {idx} did not stay halted with 2 nodes offline"
            );
        }

        connect_full_mesh(&oracle, &peers).await;
        let max_halted = halted_heights.iter().copied().max().unwrap_or(5);
        let target = max_halted + 15;
        for node in &mut nodes {
            wait_for_height(node, target).await;
        }

        assert_identical_block_and_state(&nodes, &[5, max_halted, target]);
    });
}

#[test]
fn hybrid_pq_double_vote_produces_fault_proof_and_slashes_14d_unbonding_stake() {
    let cfg = DetConfig::default()
        .with_seed(333)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(Some(Duration::from_secs(60)));
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let opts = SimCheckpointOpts {
            equivocate_node_idx: Some((3, 4)),
            ..Default::default()
        };
        let (mut nodes, _oracle, _, accounts, _) =
            setup_four_hybrid_cluster(&context, Vec::new(), opts).await;

        for node in &mut nodes[..3] {
            wait_for_height(node, 12).await;
        }
        context.sleep(Duration::from_secs(2)).await;

        let verifier_scheme = nodes[0].scheme.clone();
        let offender_hybrid_pk = nodes[3].hybrid_pk.clone();

        let mut captured_proof = None;
        for (idx, node) in nodes[..3].iter().enumerate() {
            let proofs = node
                .block_store
                .lock()
                .expect("bs")
                .list_fault_proofs()
                .expect("list fault proofs");
            assert!(
                !proofs.is_empty(),
                "honest node {idx} did not persist any FaultProof after equivocation"
            );
            for proof in &proofs {
                assert_eq!(proof.kind, FaultKind::ConflictingNotarize);
                assert_eq!(proof.offender_pubkey, offender_hybrid_pk);
                assert!(
                    proof.verify(&verifier_scheme),
                    "node {idx} stored invalid FaultProof"
                );
            }
            if captured_proof.is_none() {
                captured_proof = Some(proofs[0].clone());
            }
        }
        let proof = captured_proof.expect("captured fault proof");

        // Enforce 14-day unbonding lock and double-vote slashing in ValidatorStakeRegistry.
        let mut registry =
            ValidatorStakeRegistry::new(VALIDATOR_MIN_UNBOND_SECS).expect("stake registry");
        for (idx, node) in nodes.iter().enumerate() {
            registry
                .register_validator(
                    accounts[idx].id,
                    node.hybrid_pk.clone(),
                    node.slh_pk,
                    100 * ONE_CRX,
                )
                .expect("register validator");
        }

        let t0 = GENESIS_TS_MS;
        registry
            .request_unbond(&accounts[3].id, 40 * ONE_CRX, t0)
            .expect("request unbond");

        let too_early = t0 + VALIDATOR_MIN_UNBOND_MS - 1;
        assert!(matches!(
            registry.withdraw_unbonded(&accounts[3].id, too_early),
            Err(ConsensusError::UnbondingLockActive { .. })
        ));

        let outcome = registry
            .apply_fault_proof(&proof, &verifier_scheme, 10_000)
            .expect("apply live fault proof");
        assert_eq!(outcome.offender, accounts[3].id);
        assert_eq!(outcome.slashed_bonded, 60 * ONE_CRX);
        assert_eq!(outcome.slashed_unbonding, 40 * ONE_CRX);

        let offender_record = registry
            .validator(&accounts[3].id)
            .expect("offender record");
        assert!(offender_record.jailed);
        assert_eq!(offender_record.bonded_stake, 0);
        let remaining_unbonding: u64 = offender_record.unbonding.iter().map(|u| u.amount).sum();
        assert_eq!(remaining_unbonding, 0);
        assert_eq!(offender_record.slashed_total, 100 * ONE_CRX);

        // Even after 14 days pass, slashed unbonding balance cannot be withdrawn and proof cannot replay.
        let after_14d = t0 + VALIDATOR_MIN_UNBOND_MS;
        assert_eq!(
            registry
                .withdraw_unbonded(&accounts[3].id, after_14d)
                .expect("withdraw after slash"),
            0
        );
        assert!(
            registry
                .apply_fault_proof(&proof, &verifier_scheme, 10_000)
                .is_err()
        );
    });
}

#[test]
fn slh_checkpoint_epoch_boundary_and_pruning_never_deletes_newer_than_checkpoint() {
    let cfg = DetConfig::default()
        .with_seed(444)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(Some(Duration::from_secs(60)));
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let opts = SimCheckpointOpts {
            checkpoint_interval: SLH_CHECKPOINT_INTERVAL,
            epoch_length: Some(10),
            auto_prune_certificates: true,
            equivocate_node_idx: None,
        };
        let (mut nodes, _oracle, _, _, slh_pks) =
            setup_four_hybrid_cluster(&context, Vec::new(), opts).await;

        for node in &mut nodes {
            wait_for_height(node, 25).await;
        }
        context.sleep(Duration::from_secs(2)).await;

        assert_identical_block_and_state(&nodes, &[10, 20, 25]);

        for (idx, node) in nodes.iter().enumerate() {
            let bs = node.block_store.lock().expect("bs");
            assert_eq!(
                bs.last_slh_height().expect("last slh"),
                Some(20),
                "node {idx} expected last SLH checkpoint at epoch boundary 20"
            );
            for boundary_h in [10_u64, 20_u64] {
                let ckpt = bs
                    .get_slh_checkpoint(boundary_h, 4)
                    .expect("get ckpt")
                    .unwrap_or_else(|| panic!("node {idx} missing ckpt at {boundary_h}"));
                assert!(ckpt.body.is_epoch_boundary);
                assert!(ckpt.verify(&slh_pks));
            }

            // Explicit extreme prune request must never remove >= last_slh_height - 1 (19).
            let _ = bs.prune_certificates_below(u64::MAX).expect("safe prune");
            for h in 1_u64..=18 {
                assert!(
                    bs.get_finalization_by_height(h)
                        .expect("get cert")
                        .is_none(),
                    "node {idx} cert at {h} should be pruned (< 19)"
                );
            }
            for h in 19_u64..=25 {
                assert!(
                    bs.get_finalization_by_height(h)
                        .expect("get cert")
                        .is_some(),
                    "node {idx} cert at {h} must be retained (>= 19)"
                );
            }
        }
    });
}

fn build_500_mixed_crx_txs(
    chain_id: u64,
    params: &ChainParams,
    accounts: &[KeyBundle],
) -> (Vec<SignedTx>, Vec<KeyBundle>, Vec<AccountPolicy>) {
    let mut txs = Vec::with_capacity(500);
    let mut users = Vec::with_capacity(20);
    for idx in 0_u8..20_u8 {
        users.push(make_account(50 + idx));
    }

    // 20 CreateAccount transactions from genesis bucket 0 (nonces 0..20).
    for (idx, user) in users.iter().enumerate() {
        let pop_prehash = create_account_pop_prehash(chain_id, &user.policy).expect("pop prehash");
        let pop = user
            .hot
            .sign_chained_deterministic(&pop_prehash)
            .expect("pop sig");
        txs.push(sign_hot(
            &accounts[0],
            Tx {
                chain_id,
                sender: accounts[0].id,
                nonce: u64::try_from(idx).expect("u64"),
                fee: params.min_base_fee + 300,
                kind: TxKind::CreateAccount {
                    policy: user.policy.clone(),
                    pop,
                },
            },
        ));
    }

    // 20 funding transfers to users[0..20] from genesis bucket 0 (nonces 20..40).
    for (idx, user) in users.iter().enumerate() {
        txs.push(sign_hot(
            &accounts[0],
            Tx {
                chain_id,
                sender: accounts[0].id,
                nonce: u64::try_from(20 + idx).expect("u64"),
                fee: params.min_base_fee + 300,
                kind: TxKind::Transfer {
                    to: user.id,
                    amount: 10_000 * ONE_CRX,
                },
            },
        ));
    }

    // 360 instant transfers from genesis buckets 1..=4 (90 per bucket).
    for sender_idx in 1..=4usize {
        let peer_bucket_idx = (sender_idx % 4) + 1;
        for n in 0_u64..90_u64 {
            let to = if n < 45 {
                accounts[5].id
            } else {
                accounts[peer_bucket_idx].id
            };
            txs.push(sign_hot(
                &accounts[sender_idx],
                Tx {
                    chain_id,
                    sender: accounts[sender_idx].id,
                    nonce: n,
                    fee: params.min_base_fee + 100,
                    kind: TxKind::Transfer {
                        to,
                        amount: (n + 1) * ONE_CRX,
                    },
                },
            ));
        }
    }

    // 40 large non-contact Pending transfers + 40 CancelPending txs across users[0..20].
    for (u_idx, user) in users.iter().enumerate() {
        let to1 = users[(u_idx + 1) % users.len()].id;
        let tx_p1 = sign_hot(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 0,
                fee: params.min_base_fee + 200,
                kind: TxKind::Transfer {
                    to: to1,
                    amount: 2_000 * ONE_CRX,
                },
            },
        );
        let p1_id = Pending::compute_id(&tx_p1.tx_hash());
        let tx_c1 = sign_hot(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 1,
                fee: params.min_base_fee + 200,
                kind: TxKind::CancelPending { pending_id: p1_id },
            },
        );

        let to2 = users[(u_idx + 2) % users.len()].id;
        let tx_p2 = sign_hot(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 2,
                fee: params.min_base_fee + 150,
                kind: TxKind::Transfer {
                    to: to2,
                    amount: 2_000 * ONE_CRX,
                },
            },
        );
        let p2_id = Pending::compute_id(&tx_p2.tx_hash());
        let tx_c2 = sign_hot(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 3,
                fee: params.min_base_fee + 150,
                kind: TxKind::CancelPending { pending_id: p2_id },
            },
        );

        txs.push(tx_p1);
        txs.push(tx_c1);
        txs.push(tx_p2);
        txs.push(tx_c2);
    }

    // 20 Lane 0 control/recovery + post-rotate txs on users[0..5] (4 per user).
    let mut rotated_policies = Vec::with_capacity(5);
    for (u_idx, user) in users.iter().take(5).enumerate() {
        let tx_freeze = sign_hot(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 4,
                fee: params.min_base_fee + 120,
                kind: TxKind::Freeze { account: user.id },
            },
        );
        let tx_unfreeze = sign_recovery(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 5,
                fee: params.min_base_fee + 120,
                kind: TxKind::Unfreeze { account: user.id },
            },
        );

        let rot_seed = 150 + u8::try_from(u_idx).expect("u8");
        let rotated = make_account(rot_seed);
        let new_hot_entry = rotated.policy.hot.clone();
        let tx_rotate = sign_recovery(
            user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 6,
                fee: params.min_base_fee + 120,
                kind: TxKind::RotateKey {
                    new_hot: new_hot_entry.clone(),
                },
            },
        );

        let mut rotated_user = KeyBundle {
            hot: rotated.hot,
            recovery: make_account(50 + u8::try_from(u_idx).expect("u8")).recovery,
            policy: user.policy.clone(),
            id: user.id,
        };
        rotated_user.policy.hot = new_hot_entry;
        rotated_policies.push(rotated_user.policy.clone());

        let tx_post_rotate = sign_hot(
            &rotated_user,
            Tx {
                chain_id,
                sender: user.id,
                nonce: 7,
                fee: params.min_base_fee + 100,
                kind: TxKind::Transfer {
                    to: accounts[5].id,
                    amount: 50 * ONE_CRX,
                },
            },
        );

        txs.push(tx_freeze);
        txs.push(tx_unfreeze);
        txs.push(tx_rotate);
        txs.push(tx_post_rotate);
    }

    assert_eq!(txs.len(), 500, "workload must contain exact 500 mixed txs");
    (txs, users, rotated_policies)
}

#[test]
fn hybrid_pq_determinism_4_nodes_500_mixed_txs_identical_state_root() {
    let cfg = DetConfig::default()
        .with_seed(777)
        .with_start_time(UNIX_EPOCH + Duration::from_millis(GENESIS_TS_MS))
        .with_timeout(Some(Duration::from_secs(120)));
    let executor = deterministic::Runner::new(cfg);

    executor.start(|context| async move {
        let accounts: Vec<KeyBundle> = (1..=6u8).map(make_account).collect();
        let params = ChainParams::default_for_chain(CHAIN_ID);
        let (txs, users, rotated_policies) = build_500_mixed_crx_txs(CHAIN_ID, &params, &accounts);

        // Give each node a different permutation of the 500 transactions.
        let perm0 = txs.clone();
        let mut perm1 = txs.clone();
        perm1.reverse();
        let perm2: Vec<SignedTx> = (0..500).map(|i| txs[(i * 7) % 500].clone()).collect();
        let perm3: Vec<SignedTx> = (0..500).map(|i| txs[(i * 13) % 500].clone()).collect();

        let (mut nodes, _oracle, _, _, _) = setup_four_hybrid_cluster_per_node_txs(
            &context,
            [perm0, perm1, perm2, perm3],
            SimCheckpointOpts::default(),
        )
        .await;

        let drain_height;
        loop {
            let cur_h = nodes[0].handle.finality_rx.borrow().height;
            let committed_total: usize = {
                let bs = nodes[0].block_store.lock().expect("bs0");
                (1..=cur_h)
                    .map(|h| {
                        bs.get_block_by_height(h)
                            .expect("get blk")
                            .map_or(0, |b| b.txs.len())
                    })
                    .sum()
            };
            if committed_total >= 500 {
                drain_height = cur_h;
                break;
            }
            assert!(
                cur_h < 60,
                "500 mixed txs failed to drain within 60 blocks (committed={committed_total} at h={cur_h})"
            );
            if nodes[0].handle.finality_rx.changed().await.is_err() {
                panic!("node0 finality channel closed while draining 500 mixed txs");
            }
        }

        let target_height = drain_height + 2;
        for node in &mut nodes {
            wait_for_height(node, target_height).await;
        }
        context.sleep(Duration::from_secs(2)).await;

        let heights: Vec<u64> = (1..=target_height).collect();
        assert_identical_block_and_state(&nodes, &heights);

        for (idx, node) in nodes.iter().enumerate() {
            let total_txs: usize = {
                let bs = node.block_store.lock().expect("bs");
                (1..=target_height)
                    .map(|h| {
                        bs.get_block_by_height(h)
                            .expect("get blk")
                            .map_or(0, |b| b.txs.len())
                    })
                    .sum()
            };
            assert_eq!(
                total_txs, 500,
                "node {idx} committed {total_txs} txs instead of 500"
            );

            let st = node.store.lock().expect("st");
            assert!(
                st.list_pendings().expect("pendings").is_empty(),
                "node {idx} still has active pendings after cancellations"
            );
            for (u_idx, user) in users.iter().enumerate() {
                let acc = st
                    .get_account(&user.id)
                    .expect("get user")
                    .unwrap_or_else(|| panic!("node {idx} missing user {u_idx}"));
                if u_idx < 5 {
                    assert_eq!(acc.nonce, 8, "node {idx} user {u_idx} nonce mismatch");
                    assert!(!acc.frozen, "node {idx} user {u_idx} remained frozen");
                    assert_eq!(acc.locked, 0, "node {idx} user {u_idx} locked != 0");
                    assert_eq!(
                        acc.policy.hot, rotated_policies[u_idx].hot,
                        "node {idx} user {u_idx} rotated hot key mismatch"
                    );
                } else {
                    assert_eq!(acc.nonce, 4, "node {idx} user {u_idx} nonce mismatch");
                    assert_eq!(acc.locked, 0, "node {idx} user {u_idx} locked != 0");
                }
            }
        }
    });
}
