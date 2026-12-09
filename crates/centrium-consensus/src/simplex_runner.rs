use std::collections::BTreeMap;
use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use centrium_crypto::{HybridKeypair, HybridPublicKey, SlhKeypair, SlhPublicKey};
use centrium_state::StateStore;
use centrium_types::{AccountId, Hash32, SignedTx};
use commonware_consensus::simplex::config::{Config as SimplexConfig, SkipBudget, SkipPolicy};
use commonware_consensus::simplex::scheme::{self, ed25519 as simplex_ed25519};
use commonware_consensus::simplex::{Engine, ForwardPolicy, elector};
use commonware_consensus::types::{Epoch, ViewDelta};
use commonware_cryptography::ed25519 as cw_ed25519;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_cryptography::{Sha256, Signer as _};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Storage};
use commonware_utils::NonZeroDuration;
use commonware_utils::channel::{mpsc, watch};
use commonware_utils::ordered::Set;
use rand_core::CryptoRng;

use crate::block_store::BlockStore;
use crate::checkpoint::SLH_CHECKPOINT_INTERVAL;
use crate::elector::FisherYatesRoundRobin;
use crate::error::ConsensusError;
use crate::limits::BlockLimits;
use crate::pq_scheme::HybridVoteScheme;
use crate::simplex_app::{
    CentriumApp, CentriumAppConfig, CheckpointConfig, FaultExtractor, FinalitySnapshot,
    HybridFaultExtractor, TxPool,
};
use crate::wire::hash32_to_digest;

/// Configuration for running a Centrium L1 Simplex consensus validator node.
#[derive(Debug, Clone)]
pub struct SimplexNodeConfig {
    /// Scheme cryptographic namespace (must match identically across all validators).
    pub namespace: Vec<u8>,
    /// Epoch identifier for Simplex journal partitioning and vote scoping.
    pub epoch: Epoch,
    /// Persistent journal partition prefix for Simplex voter storage.
    pub partition: String,
    /// Target block cadence in milliseconds (`1_000` = 1s block time).
    pub block_interval_ms: u64,
    /// Timeout waiting for leader proposal before nullifying a view.
    pub leader_timeout: Duration,
    /// Timeout waiting for view certification (must exceed `leader_timeout`).
    pub certification_timeout: Duration,
    /// Delay before retrying nullify broadcasts in a stalled view.
    pub timeout_retry: Duration,
    /// Skip timeout for inactive leaders (must exceed `certification_timeout` and `timeout_retry`).
    pub skip_timeout: Duration,
    /// Certificate resolver request timeout.
    pub fetch_timeout: Duration,
    /// Delay before retrying unresolved certificate fetches.
    pub fetch_retry_delay: Duration,
    /// Number of views behind finalized tip retained in Simplex journal/memory.
    pub view_retention: ViewDelta,
    /// Bounded mailbox capacity for Simplex actor queues.
    pub mailbox_size: usize,
    /// Deterministic block gas/byte limits enforcing `Lane0` reserves.
    pub limits: BlockLimits,
    /// Whether Simplex keeps historical vote tracking enabled (`true` for M6 equivocation attribution).
    pub track_historical_votes: bool,
    /// Optional `SLH-DSA` finality checkpointing and safe certificate pruning configuration.
    pub checkpoint: Option<CheckpointConfig>,
}

impl Default for SimplexNodeConfig {
    fn default() -> Self {
        Self {
            namespace: b"CENTRIUM-SIMPLEX-V01".to_vec(),
            epoch: Epoch::zero(),
            partition: "centrium_simplex_v01".to_owned(),
            block_interval_ms: 1_000,
            leader_timeout: Duration::from_millis(2_500),
            certification_timeout: Duration::from_millis(4_000),
            timeout_retry: Duration::from_millis(2_000),
            skip_timeout: Duration::from_millis(6_000),
            fetch_timeout: Duration::from_millis(1_500),
            fetch_retry_delay: Duration::from_millis(250),
            view_retention: ViewDelta::new(256),
            mailbox_size: 1_024,
            limits: BlockLimits::default(),
            track_historical_votes: true,
            checkpoint: None,
        }
    }
}

/// Running Simplex node tasks and finalized state observer.
pub struct SimplexNodeHandle {
    /// Background task handle for [`CentriumApp`].
    pub app_handle: Handle<()>,
    /// Background task handle for Commonware Simplex [`Engine`].
    pub engine_handle: Handle<()>,
    /// Live watch receiver updated on every finalized block commit.
    pub finality_rx: watch::Receiver<FinalitySnapshot>,
    /// Snapshot at engine startup.
    pub initial_snapshot: FinalitySnapshot,
    /// Outbound transaction gossip channel broadcasted on `BLOCK_CHANNEL`.
    pub tx_broadcaster: mpsc::UnboundedSender<SignedTx>,
}

/// Spawns [`CentriumApp`] and Commonware Simplex [`Engine`] for any [`scheme::Scheme`].
///
/// Channel `3` ([`crate::wire::BLOCK_CHANNEL`]) carries full blocks; channels `0..=2` serve
/// Simplex votes, certificates, and certificate resolution.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn spawn_simplex_node<E, S, L, B, T, VS, VR, CS, CR, RS, RR, BS, BR>(
    context: E,
    scheme: S,
    elector: L,
    blocker: B,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    tx_pool: T,
    proposer_by_pk: BTreeMap<Vec<u8>, AccountId>,
    cfg: SimplexNodeConfig,
    vote_net: (VS, VR),
    cert_net: (CS, CR),
    resolver_net: (RS, RR),
    block_net: (BS, BR),
) -> Result<SimplexNodeHandle, ConsensusError>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: scheme::Scheme<Sha256Digest>,
    L: elector::Config<S>,
    B: Blocker<PublicKey = S::PublicKey>,
    T: TxPool,
    VS: Sender<PublicKey = S::PublicKey>,
    VR: Receiver<PublicKey = S::PublicKey>,
    CS: Sender<PublicKey = S::PublicKey>,
    CR: Receiver<PublicKey = S::PublicKey>,
    RS: Sender<PublicKey = S::PublicKey>,
    RR: Receiver<PublicKey = S::PublicKey>,
    BS: Sender<PublicKey = S::PublicKey>,
    BR: Receiver<PublicKey = S::PublicKey>,
{
    spawn_simplex_node_internal(
        context,
        scheme,
        elector,
        blocker,
        store,
        block_store,
        tx_pool,
        proposer_by_pk,
        cfg,
        vote_net,
        cert_net,
        resolver_net,
        block_net,
        None,
    )
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn spawn_simplex_node_internal<E, S, L, B, T, VS, VR, CS, CR, RS, RR, BS, BR>(
    context: E,
    scheme: S,
    elector: L,
    blocker: B,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    tx_pool: T,
    proposer_by_pk: BTreeMap<Vec<u8>, AccountId>,
    cfg: SimplexNodeConfig,
    vote_net: (VS, VR),
    cert_net: (CS, CR),
    resolver_net: (RS, RR),
    block_net: (BS, BR),
    fault_extractor: Option<Arc<dyn FaultExtractor<S>>>,
) -> Result<SimplexNodeHandle, ConsensusError>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    S: scheme::Scheme<Sha256Digest>,
    L: elector::Config<S>,
    B: Blocker<PublicKey = S::PublicKey>,
    T: TxPool,
    VS: Sender<PublicKey = S::PublicKey>,
    VR: Receiver<PublicKey = S::PublicKey>,
    CS: Sender<PublicKey = S::PublicKey>,
    CR: Receiver<PublicKey = S::PublicKey>,
    RS: Sender<PublicKey = S::PublicKey>,
    RR: Receiver<PublicKey = S::PublicKey>,
    BS: Sender<PublicKey = S::PublicKey>,
    BR: Receiver<PublicKey = S::PublicKey>,
{
    let mailbox_size = NonZeroUsize::new(cfg.mailbox_size).ok_or_else(|| {
        ConsensusError::InvalidBlockStore("mailbox_size must be non-zero".to_owned())
    })?;
    let fetch_timeout = NonZeroDuration::new(cfg.fetch_timeout).ok_or_else(|| {
        ConsensusError::InvalidBlockStore("fetch_timeout must be non-zero".to_owned())
    })?;
    let replay_buffer = NonZeroUsize::new(1024 * 1024)
        .ok_or_else(|| ConsensusError::InvalidBlockStore("invalid replay_buffer".to_owned()))?;
    let write_buffer = NonZeroUsize::new(1024 * 1024)
        .ok_or_else(|| ConsensusError::InvalidBlockStore("invalid write_buffer".to_owned()))?;
    let page_size = NonZeroU16::new(4096)
        .ok_or_else(|| ConsensusError::InvalidBlockStore("invalid page_size".to_owned()))?;
    let page_capacity = NonZeroUsize::new(64)
        .ok_or_else(|| ConsensusError::InvalidBlockStore("invalid page_capacity".to_owned()))?;

    let genesis_hash = {
        let bs = block_store
            .lock()
            .map_err(|_| ConsensusError::Storage("block_store mutex poisoned".to_owned()))?;
        bs.genesis_hash()?
    };

    let mut app_cfg = CentriumAppConfig::new(proposer_by_pk, cfg.limits);
    app_cfg.block_interval_ms = cfg.block_interval_ms;
    app_cfg.checkpoint = cfg.checkpoint;

    let (app, mailbox, finality_rx, initial_snapshot) = CentriumApp::new_with_fault_extractor::<S>(
        context.child("centrium_app"),
        store,
        block_store,
        tx_pool,
        block_net,
        app_cfg,
        fault_extractor,
    )?;
    let tx_broadcaster = app.tx_broadcaster();
    let app_handle = app.start();

    let engine_cfg = SimplexConfig {
        scheme,
        elector,
        blocker,
        automaton: mailbox.clone(),
        relay: mailbox.clone(),
        reporter: mailbox,
        strategy: Sequential,
        partition: cfg.partition,
        mailbox_size,
        epoch: cfg.epoch,
        floor: commonware_consensus::simplex::config::Floor::Genesis(hash32_to_digest(
            genesis_hash,
        )),
        replay_buffer,
        write_buffer,
        page_cache: CacheRef::new(page_size, page_capacity),
        leader_timeout: cfg.leader_timeout,
        certification_timeout: cfg.certification_timeout,
        timeout_retry: cfg.timeout_retry,
        view_retention: cfg.view_retention,
        skip: SkipPolicy::Enabled {
            timeout: cfg.skip_timeout,
            budget: SkipBudget::Participants,
        },
        fetch_timeout,
        fetch_retry_delay: cfg.fetch_retry_delay,
        forward: ForwardPolicy::Disabled,
        track_historical_votes: cfg.track_historical_votes,
    };

    let engine = Engine::new(context.child("simplex"), engine_cfg);
    let engine_handle = engine.start(vote_net, cert_net, resolver_net);

    Ok(SimplexNodeHandle {
        app_handle,
        engine_handle,
        finality_rx,
        initial_snapshot,
        tx_broadcaster,
    })
}

/// Production launcher for M6 Stage 2 using [`HybridVoteScheme`], [`FisherYatesRoundRobin`],
/// `SLH-DSA` checkpoints, safe certificate pruning, and attributable `FaultProof` extraction.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn spawn_hybrid_pq_simplex_node<E, B, T, VS, VR, CS, CR, RS, RR, BS, BR>(
    context: E,
    chain_id: u64,
    prev_epoch_finalized_hash: Hash32,
    mut validators: Vec<(cw_ed25519::PublicKey, HybridPublicKey, SlhPublicKey)>,
    local_id: cw_ed25519::PublicKey,
    local_hybrid: Arc<HybridKeypair>,
    local_slh: Arc<SlhKeypair>,
    blocker: B,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    tx_pool: T,
    proposer_by_pk: BTreeMap<Vec<u8>, AccountId>,
    mut cfg: SimplexNodeConfig,
    vote_net: (VS, VR),
    cert_net: (CS, CR),
    resolver_net: (RS, RR),
    block_net: (BS, BR),
) -> Result<(SimplexNodeHandle, HybridVoteScheme), ConsensusError>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<PublicKey = cw_ed25519::PublicKey>,
    T: TxPool,
    VS: Sender<PublicKey = cw_ed25519::PublicKey>,
    VR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    CS: Sender<PublicKey = cw_ed25519::PublicKey>,
    CR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    RS: Sender<PublicKey = cw_ed25519::PublicKey>,
    RR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    BS: Sender<PublicKey = cw_ed25519::PublicKey>,
    BR: Receiver<PublicKey = cw_ed25519::PublicKey>,
{
    validators.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));
    let local_idx = validators
        .iter()
        .position(|(pk, _, _)| pk == &local_id)
        .ok_or_else(|| {
            ConsensusError::InvalidScheme(
                "local validator P2P public key is not in committee".to_owned(),
            )
        })?;
    if &validators[local_idx].2 != local_slh.public_key() {
        return Err(ConsensusError::InvalidScheme(
            "local SlhKeypair public key does not match validator committee entry".to_owned(),
        ));
    }
    let local_signer_index = u32::try_from(local_idx)
        .map_err(|_| ConsensusError::InvalidScheme("validator index overflow".to_owned()))?;

    let hybrid_committee: Vec<(cw_ed25519::PublicKey, HybridPublicKey)> = validators
        .iter()
        .map(|(p2p, hybrid, _)| (p2p.clone(), hybrid.clone()))
        .collect();
    let validator_slh_keys: Vec<SlhPublicKey> = validators.iter().map(|(_, _, slh)| *slh).collect();

    let scheme = HybridVoteScheme::signer(
        chain_id,
        &cfg.namespace,
        hybrid_committee,
        local_id,
        local_hybrid,
    )?;

    if cfg.checkpoint.is_none() {
        cfg.checkpoint = Some(CheckpointConfig {
            chain_id,
            epoch: cfg.epoch.get(),
            checkpoint_interval: SLH_CHECKPOINT_INTERVAL,
            epoch_length: None,
            local_signer_index,
            local_slh_keypair: local_slh,
            validator_slh_keys,
            auto_prune_certificates: true,
        });
    }

    let elector = FisherYatesRoundRobin::new(cfg.epoch.get(), prev_epoch_finalized_hash);
    let fault_extractor = Arc::new(HybridFaultExtractor::new(scheme.clone()));
    let handle = spawn_simplex_node_internal(
        context,
        scheme.clone(),
        elector,
        blocker,
        store,
        block_store,
        tx_pool,
        proposer_by_pk,
        cfg,
        vote_net,
        cert_net,
        resolver_net,
        block_net,
        Some(fault_extractor),
    )?;

    Ok((handle, scheme))
}

/// Convenience launcher for M5 Stage 1 using Commonware's built-in Ed25519 scheme and RoundRobin.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn spawn_ed25519_simplex_node<E, B, T, VS, VR, CS, CR, RS, RR, BS, BR>(
    context: E,
    participants: Set<cw_ed25519::PublicKey>,
    private_key: cw_ed25519::PrivateKey,
    blocker: B,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    tx_pool: T,
    proposer_by_pk: BTreeMap<Vec<u8>, AccountId>,
    cfg: SimplexNodeConfig,
    vote_net: (VS, VR),
    cert_net: (CS, CR),
    resolver_net: (RS, RR),
    block_net: (BS, BR),
) -> Result<SimplexNodeHandle, ConsensusError>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<PublicKey = cw_ed25519::PublicKey>,
    T: TxPool,
    VS: Sender<PublicKey = cw_ed25519::PublicKey>,
    VR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    CS: Sender<PublicKey = cw_ed25519::PublicKey>,
    CR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    RS: Sender<PublicKey = cw_ed25519::PublicKey>,
    RR: Receiver<PublicKey = cw_ed25519::PublicKey>,
    BS: Sender<PublicKey = cw_ed25519::PublicKey>,
    BR: Receiver<PublicKey = cw_ed25519::PublicKey>,
{
    let my_pk = private_key.public_key();
    let scheme = simplex_ed25519::Scheme::signer(&cfg.namespace, participants, private_key)
        .ok_or_else(|| {
            ConsensusError::InvalidBlockStore(format!(
                "local validator public key {my_pk:?} is not in participant set"
            ))
        })?;

    spawn_simplex_node(
        context,
        scheme,
        elector::RoundRobin::<Sha256>::default(),
        blocker,
        store,
        block_store,
        tx_pool,
        proposer_by_pk,
        cfg,
        vote_net,
        cert_net,
        resolver_net,
        block_net,
    )
}
