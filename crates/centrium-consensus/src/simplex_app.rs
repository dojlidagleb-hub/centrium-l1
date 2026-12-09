use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use centrium_crypto::{SlhKeypair, SlhPublicKey, verify_slh};
use centrium_state::{BlockOutcome, StateBatch, StateStore};
use centrium_types::{AccountId, Block, Hash32, SignedTx};
use commonware_actor::Feedback;
use commonware_codec::Encode;
use commonware_consensus::simplex::{self, Plan, types::Activity, types::Context};
use commonware_consensus::types::{Round, View};
use commonware_consensus::{Automaton, CertifiableAutomaton, Relay, Reporter};
use commonware_cryptography::PublicKey;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, IoBuf, Metrics, Spawner, spawn_cell};
use commonware_utils::channel::fallible::OneshotExt;
use commonware_utils::channel::{mpsc, oneshot, watch};
use commonware_utils::{Faults, N3f1};
use futures::FutureExt;
use tracing::{debug, info, trace, warn};

use crate::block_store::BlockStore;
use crate::builder::{build_block_with_base, verify_block, verify_block_with_base};
use crate::checkpoint::{
    SlhCheckpoint, SlhCheckpointBody, SlhCheckpointSignature, should_checkpoint,
};
use crate::error::ConsensusError;
use crate::fault_proof::FaultProof;
use crate::limits::BlockLimits;
use crate::pq_scheme::HybridVoteScheme;
use crate::wire::{BlockNetMsg, digest_to_hash32, hash32_to_digest};

const MAX_PENDING_CHECKPOINT_BODIES: usize = 32;

/// Abstraction over transaction candidate selection and post-commit pruning.
pub trait TxPool: Clone + Send + Sync + 'static {
    /// Returns candidate signed transactions in deterministic priority order.
    fn candidates(&self) -> Vec<SignedTx>;

    /// Removes committed and now-stale transactions after committing a block.
    fn prune_committed(&self, store: &StateStore, committed_hashes: &[Hash32]);

    /// Admits a transaction received via P2P gossip from another validator.
    fn insert_remote(&self, _store: &StateStore, _stx: SignedTx) {}
}

/// Empty transaction pool useful for consensus-only tests.
#[derive(Debug, Clone, Default)]
pub struct NoopTxPool;

impl TxPool for NoopTxPool {
    fn candidates(&self) -> Vec<SignedTx> {
        Vec::new()
    }

    fn prune_committed(&self, _store: &StateStore, _committed_hashes: &[Hash32]) {}
}

/// Simple mutex-guarded transaction queue implementing [`TxPool`] for cluster tests.
#[derive(Debug, Clone, Default)]
pub struct SharedTxQueue {
    inner: Arc<Mutex<Vec<SignedTx>>>,
}

impl SharedTxQueue {
    /// Wraps an initial slice of signed transactions.
    pub fn from_txs(txs: Vec<SignedTx>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(txs)),
        }
    }

    /// Appends a signed transaction to the queue.
    pub fn push(&self, stx: SignedTx) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.push(stx);
        }
    }
}

impl TxPool for SharedTxQueue {
    fn candidates(&self) -> Vec<SignedTx> {
        self.inner.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn prune_committed(&self, _store: &StateStore, committed_hashes: &[Hash32]) {
        if committed_hashes.is_empty() {
            return;
        }
        let committed: BTreeSet<Hash32> = committed_hashes.iter().copied().collect();
        if let Ok(mut guard) = self.inner.lock() {
            guard.retain(|stx| !committed.contains(&stx.tx_hash()));
        }
    }
}

/// Snapshot emitted every time the node advances its finalized chain tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalitySnapshot {
    /// Latest finalized block height (`0` at genesis).
    pub height: u64,
    /// Canonical hash of the latest finalized block.
    pub block_hash: Hash32,
    /// Post-block binary SHA-256 Merkle `state_root`.
    pub state_root: Hash32,
    /// Consensus timestamp of the latest finalized block (Unix ms).
    pub timestamp_ms: u64,
    /// Number of transactions included in this finalized block.
    pub tx_count: usize,
}

/// Extracts an attributable [`FaultProof`] from Simplex equivocation activity.
pub trait FaultExtractor<S: simplex::scheme::Scheme<Sha256Digest>>: Send + Sync + 'static {
    /// Converts a conflicting vote `Activity` into a verified [`FaultProof`] when supported by `S`.
    fn extract(&self, activity: &Activity<S, Sha256Digest>) -> Option<FaultProof>;
}

/// Fault extractor for [`HybridVoteScheme`] (`Ed25519 + ML-DSA-65` double-vote proofs).
#[derive(Clone)]
pub struct HybridFaultExtractor {
    scheme: HybridVoteScheme,
}

impl HybridFaultExtractor {
    /// Wraps a validator committee [`HybridVoteScheme`] to authenticate equivocation evidence.
    pub fn new(scheme: HybridVoteScheme) -> Self {
        Self { scheme }
    }
}

impl FaultExtractor<HybridVoteScheme> for HybridFaultExtractor {
    fn extract(&self, activity: &Activity<HybridVoteScheme, Sha256Digest>) -> Option<FaultProof> {
        FaultProof::from_activity(activity, &self.scheme)
    }
}

/// Configuration for periodic and epoch-boundary `2f+1` `SLH-DSA-SHA2-192s` finality checkpoints.
#[derive(Clone)]
pub struct CheckpointConfig {
    /// Network chain identifier bound into checkpoint prehashes.
    pub chain_id: u64,
    /// Base consensus epoch index.
    pub epoch: u64,
    /// Periodic checkpoint cadence in blocks (`SLH_CHECKPOINT_INTERVAL = 3_600` in v0.1).
    pub checkpoint_interval: u64,
    /// Optional fixed epoch length; heights divisible by `len > 0` trigger epoch-boundary checkpoints.
    pub epoch_length: Option<u64>,
    /// Index of this validator inside `validator_slh_keys`.
    pub local_signer_index: u32,
    /// Local validator `SLH-DSA-SHA2-192s` signing keypair.
    pub local_slh_keypair: Arc<SlhKeypair>,
    /// Ordered validator `SLH-DSA-SHA2-192s` public keys matching committee order.
    pub validator_slh_keys: Vec<SlhPublicKey>,
    /// Whether storing an SLH checkpoint automatically prunes old finalization certs `< last_slh_height - 1`.
    pub auto_prune_certificates: bool,
}

impl std::fmt::Debug for CheckpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointConfig")
            .field("chain_id", &self.chain_id)
            .field("epoch", &self.epoch)
            .field("checkpoint_interval", &self.checkpoint_interval)
            .field("epoch_length", &self.epoch_length)
            .field("local_signer_index", &self.local_signer_index)
            .field("validator_count", &self.validator_slh_keys.len())
            .field("auto_prune_certificates", &self.auto_prune_certificates)
            .finish_non_exhaustive()
    }
}

/// Configuration for [`CentriumApp`].
#[derive(Debug, Clone)]
pub struct CentriumAppConfig {
    /// Target block pacing interval in milliseconds (~1,000 ms for 1s cadence).
    pub block_interval_ms: u64,
    /// Protocol gas/byte limits enforcing `Lane0` reserves.
    pub limits: BlockLimits,
    /// Interval between missing-block sync retries on `BLOCK_CHANNEL`.
    pub sync_retry_interval: Duration,
    /// Soft cap on cached unfinalized blocks held above `finalized_height`.
    pub max_pending_blocks: usize,
    /// Hard cap on decoded inbound `BlockNetMsg` payload bytes.
    pub max_block_msg_bytes: usize,
    /// Deterministic map from encoded consensus validator `PublicKey` bytes to on-chain `AccountId`.
    pub proposer_by_pk: BTreeMap<Vec<u8>, AccountId>,
    /// Optional `SLH-DSA` checkpointing and safe certificate pruning configuration.
    pub checkpoint: Option<CheckpointConfig>,
}

impl CentriumAppConfig {
    /// Builds a configuration with default limits and 1s cadence from validator key mappings.
    pub fn new(proposer_by_pk: BTreeMap<Vec<u8>, AccountId>, limits: BlockLimits) -> Self {
        let max_block_msg_bytes = limits
            .max_block_bytes
            .saturating_add(16 * 1024)
            .max(512 * 1024);
        Self {
            block_interval_ms: 1_000,
            limits,
            sync_retry_interval: Duration::from_millis(150),
            max_pending_blocks: 16_384,
            max_block_msg_bytes,
            proposer_by_pk,
            checkpoint: None,
        }
    }
}

enum AppCommand<P: PublicKey> {
    Propose {
        context: Context<Sha256Digest, P>,
        reply: oneshot::Sender<Sha256Digest>,
    },
    Verify {
        context: Context<Sha256Digest, P>,
        payload: Sha256Digest,
        reply: oneshot::Sender<bool>,
    },
    Certify {
        round: Round,
        payload: Sha256Digest,
        reply: oneshot::Sender<bool>,
    },
    Relay {
        hash: Hash32,
        plan: Plan<P>,
    },
    Finalized {
        hash: Hash32,
        view: View,
        cert_bytes: Vec<u8>,
    },
    FaultDetected(FaultProof),
}

/// Mailbox implementing Simplex [`Automaton`], [`CertifiableAutomaton`], [`Relay`], and [`Reporter`].
pub struct CentriumMailbox<S: simplex::scheme::Scheme<Sha256Digest>> {
    sender: mpsc::UnboundedSender<AppCommand<S::PublicKey>>,
    fault_extractor: Option<Arc<dyn FaultExtractor<S>>>,
    _scheme: PhantomData<fn() -> S>,
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> Clone for CentriumMailbox<S> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            fault_extractor: self.fault_extractor.clone(),
            _scheme: PhantomData,
        }
    }
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> CentriumMailbox<S> {
    fn send_cmd(&self, cmd: AppCommand<S::PublicKey>) -> Feedback {
        if self.sender.send(cmd).is_ok() {
            Feedback::Ok
        } else {
            Feedback::Closed
        }
    }
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> Automaton for CentriumMailbox<S> {
    type Context = Context<Sha256Digest, S::PublicKey>;
    type Digest = Sha256Digest;

    #[allow(clippy::async_yields_async)]
    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        let sender = self.sender.clone();
        async move {
            let (reply, rx) = oneshot::channel();
            let _ = sender.send(AppCommand::Propose { context, reply });
            rx
        }
    }

    #[allow(clippy::async_yields_async)]
    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        let sender = self.sender.clone();
        async move {
            let (reply, rx) = oneshot::channel();
            let _ = sender.send(AppCommand::Verify {
                context,
                payload,
                reply,
            });
            rx
        }
    }
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> CertifiableAutomaton for CentriumMailbox<S> {
    #[allow(clippy::async_yields_async)]
    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        let sender = self.sender.clone();
        async move {
            let (reply, rx) = oneshot::channel();
            let _ = sender.send(AppCommand::Certify {
                round,
                payload,
                reply,
            });
            rx
        }
    }
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> Relay for CentriumMailbox<S> {
    type Digest = Sha256Digest;
    type PublicKey = S::PublicKey;
    type Plan = Plan<S::PublicKey>;

    fn broadcast(&mut self, payload: Self::Digest, plan: Self::Plan) -> Feedback {
        self.send_cmd(AppCommand::Relay {
            hash: digest_to_hash32(payload),
            plan,
        })
    }
}

impl<S: simplex::scheme::Scheme<Sha256Digest>> Reporter for CentriumMailbox<S> {
    type Activity = Activity<S, Sha256Digest>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        match activity {
            Activity::Finalization(fin) => {
                let hash = digest_to_hash32(fin.proposal.payload);
                let view = fin.proposal.round.view();
                let cert_bytes = fin.encode().to_vec();
                self.send_cmd(AppCommand::Finalized {
                    hash,
                    view,
                    cert_bytes,
                })
            }
            ev @ (Activity::ConflictingNotarize(_)
            | Activity::ConflictingFinalize(_)
            | Activity::NullifyFinalize(_)) => {
                if let Some(extractor) = &self.fault_extractor
                    && let Some(proof) = extractor.extract(&ev)
                {
                    return self.send_cmd(AppCommand::FaultDetected(proof));
                }
                warn!("simplex reported equivocation conflict");
                Feedback::Ok
            }
            other => {
                trace!(?other, "simplex activity");
                Feedback::Ok
            }
        }
    }
}

struct PendingPropose<P: PublicKey> {
    context: Context<Sha256Digest, P>,
    reply: oneshot::Sender<Sha256Digest>,
}

struct PendingVerify<P: PublicKey> {
    context: Context<Sha256Digest, P>,
    hash: Hash32,
    reply: oneshot::Sender<bool>,
}

struct PendingCertify {
    round: Round,
    hash: Hash32,
    reply: oneshot::Sender<bool>,
}

enum AncestryState {
    Ready {
        parent_height: u64,
        parent_ts_ms: u64,
        base_batch: StateBatch,
    },
    Missing(Vec<Hash32>),
    SupersededFinalized,
    Invalid,
}

struct CachedOutcome {
    parent_hash: Hash32,
    outcome: BlockOutcome,
}

/// Application actor bridging Simplex BFT consensus with `$CRX v3` execution and block sync.
pub struct CentriumApp<E, P, T, Snd, Rcv>
where
    E: Clock + Spawner + Metrics,
    P: PublicKey,
    T: TxPool,
    Snd: Sender<PublicKey = P>,
    Rcv: Receiver<PublicKey = P>,
{
    context: ContextCell<E>,
    store: Arc<Mutex<StateStore>>,
    block_store: Arc<Mutex<BlockStore>>,
    tx_pool: T,
    block_tx: Snd,
    block_rx: Rcv,
    cmd_rx: mpsc::UnboundedReceiver<AppCommand<P>>,
    tx_gossip_tx: mpsc::UnboundedSender<SignedTx>,
    tx_gossip_rx: mpsc::UnboundedReceiver<SignedTx>,
    finality_tx: watch::Sender<FinalitySnapshot>,
    config: CentriumAppConfig,
    valid_proposers: BTreeSet<AccountId>,

    finalized_height: u64,
    finalized_hash: Hash32,
    finalized_ts_ms: u64,

    blocks_by_hash: BTreeMap<Hash32, Block>,
    verified_outcomes: BTreeMap<Hash32, CachedOutcome>,
    missing_requests: BTreeSet<Hash32>,
    finalized_certs: BTreeMap<Hash32, Vec<u8>>,
    finalized_targets: Vec<Hash32>,

    pending_proposes: Vec<PendingPropose<P>>,
    pending_verifies: Vec<PendingVerify<P>>,
    pending_certifies: Vec<PendingCertify>,
    propose_wake_at_ms: Option<u64>,

    checkpoint_partials: BTreeMap<SlhCheckpointBody, BTreeMap<u32, SlhCheckpointSignature>>,
    completed_checkpoints: BTreeSet<u64>,
}

impl<E, P, T, Snd, Rcv> CentriumApp<E, P, T, Snd, Rcv>
where
    E: Clock + Spawner + Metrics,
    P: PublicKey,
    T: TxPool,
    Snd: Sender<PublicKey = P>,
    Rcv: Receiver<PublicKey = P>,
{
    /// Creates a [`CentriumApp`] actor, its [`CentriumMailbox`], and a finality `watch::Receiver`.
    #[allow(clippy::type_complexity)]
    pub fn new<S: simplex::scheme::Scheme<Sha256Digest, PublicKey = P>>(
        context: E,
        store: Arc<Mutex<StateStore>>,
        block_store: Arc<Mutex<BlockStore>>,
        tx_pool: T,
        block_net: (Snd, Rcv),
        config: CentriumAppConfig,
    ) -> Result<
        (
            Self,
            CentriumMailbox<S>,
            watch::Receiver<FinalitySnapshot>,
            FinalitySnapshot,
        ),
        ConsensusError,
    > {
        Self::new_with_fault_extractor(
            context,
            store,
            block_store,
            tx_pool,
            block_net,
            config,
            None,
        )
    }

    /// Creates a [`CentriumApp`] actor with an optional attributable [`FaultExtractor`].
    #[allow(clippy::type_complexity)]
    pub fn new_with_fault_extractor<S: simplex::scheme::Scheme<Sha256Digest, PublicKey = P>>(
        context: E,
        store: Arc<Mutex<StateStore>>,
        block_store: Arc<Mutex<BlockStore>>,
        tx_pool: T,
        block_net: (Snd, Rcv),
        config: CentriumAppConfig,
        fault_extractor: Option<Arc<dyn FaultExtractor<S>>>,
    ) -> Result<
        (
            Self,
            CentriumMailbox<S>,
            watch::Receiver<FinalitySnapshot>,
            FinalitySnapshot,
        ),
        ConsensusError,
    > {
        let (
            finalized_height,
            finalized_hash,
            finalized_state_root,
            finalized_ts_ms,
            tx_count,
            last_slh_height,
        ) = {
            let bs = block_store
                .lock()
                .map_err(|_| ConsensusError::Storage("block_store mutex poisoned".to_owned()))?;
            let (h, hash) = bs.tip()?;
            let blk = bs
                .get_block_by_hash(&hash)?
                .ok_or_else(|| ConsensusError::InvalidBlockStore("missing tip block".to_owned()))?;
            let last_slh = bs.last_slh_height()?;
            (
                h,
                hash,
                blk.header.state_root,
                blk.header.timestamp_ms,
                blk.txs.len(),
                last_slh,
            )
        };
        {
            let st = store
                .lock()
                .map_err(|_| ConsensusError::Storage("state_store mutex poisoned".to_owned()))?;
            let st_height = st.height()?;
            if st_height != finalized_height {
                return Err(ConsensusError::InvalidBlockStore(format!(
                    "state height {st_height} != block store tip height {finalized_height}"
                )));
            }
        }

        let initial_snapshot = FinalitySnapshot {
            height: finalized_height,
            block_hash: finalized_hash,
            state_root: finalized_state_root,
            timestamp_ms: finalized_ts_ms,
            tx_count,
        };
        let valid_proposers: BTreeSet<AccountId> =
            config.proposer_by_pk.values().copied().collect();
        let mut completed_checkpoints = BTreeSet::new();
        if let Some(h) = last_slh_height {
            completed_checkpoints.insert(h);
        }
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (tx_gossip_tx, tx_gossip_rx) = mpsc::unbounded_channel();
        let (finality_tx, finality_rx) = watch::channel(initial_snapshot);
        let mailbox = CentriumMailbox {
            sender: cmd_tx,
            fault_extractor,
            _scheme: PhantomData,
        };

        let app = Self {
            context: ContextCell::new(context),
            store,
            block_store,
            tx_pool,
            block_tx: block_net.0,
            block_rx: block_net.1,
            cmd_rx,
            tx_gossip_tx,
            tx_gossip_rx,
            finality_tx,
            config,
            valid_proposers,
            finalized_height,
            finalized_hash,
            finalized_ts_ms,
            blocks_by_hash: BTreeMap::new(),
            verified_outcomes: BTreeMap::new(),
            missing_requests: BTreeSet::new(),
            finalized_certs: BTreeMap::new(),
            finalized_targets: Vec::new(),
            pending_proposes: Vec::new(),
            pending_verifies: Vec::new(),
            pending_certifies: Vec::new(),
            propose_wake_at_ms: None,
            checkpoint_partials: BTreeMap::new(),
            completed_checkpoints,
        };

        Ok((app, mailbox, finality_rx, initial_snapshot))
    }

    /// Returns an unbounded sender for gossiping newly submitted transactions to peers.
    pub fn tx_broadcaster(&self) -> mpsc::UnboundedSender<SignedTx> {
        self.tx_gossip_tx.clone()
    }

    /// Spawns the [`CentriumApp`] event loop on the Commonware runtime.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        enum LoopEvent<P: PublicKey, Err> {
            Cmd(Option<AppCommand<P>>),
            GossipTx(Option<Box<SignedTx>>),
            Net(Result<(P, IoBuf), Err>),
            ProposeTimer,
            SyncTimer,
        }

        let mut sync_retry_timer: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(futures::future::pending());
        let mut sync_armed = false;
        let mut propose_timer: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(futures::future::pending());
        let mut armed_propose_deadline_ms: Option<u64> = None;

        loop {
            if self.missing_requests.is_empty() {
                if sync_armed {
                    sync_retry_timer = Box::pin(futures::future::pending());
                    sync_armed = false;
                }
            } else if !sync_armed {
                sync_retry_timer = Box::pin(self.context.sleep(self.config.sync_retry_interval));
                sync_armed = true;
            }

            match self.propose_wake_at_ms {
                None => {
                    if armed_propose_deadline_ms.is_some() {
                        propose_timer = Box::pin(futures::future::pending());
                        armed_propose_deadline_ms = None;
                    }
                }
                Some(deadline_ms) => {
                    if armed_propose_deadline_ms != Some(deadline_ms) {
                        let target_time = UNIX_EPOCH + Duration::from_millis(deadline_ms);
                        propose_timer = Box::pin(self.context.sleep_until(target_time));
                        armed_propose_deadline_ms = Some(deadline_ms);
                    }
                }
            }

            let event = {
                let mut cmd_fut = std::pin::pin!(self.cmd_rx.recv().fuse());
                let mut gossip_fut = std::pin::pin!(self.tx_gossip_rx.recv().fuse());
                let mut recv_fut = std::pin::pin!(self.block_rx.recv().fuse());
                let mut sync_fut = sync_retry_timer.as_mut().fuse();
                let mut prop_fut = propose_timer.as_mut().fuse();

                futures::select! {
                    maybe_cmd = cmd_fut => LoopEvent::Cmd(maybe_cmd),
                    maybe_tx = gossip_fut => LoopEvent::GossipTx(maybe_tx.map(Box::new)),
                    recv_res = recv_fut => LoopEvent::Net(recv_res),
                    _ = prop_fut => LoopEvent::ProposeTimer,
                    _ = sync_fut => LoopEvent::SyncTimer,
                }
            };

            match event {
                LoopEvent::Cmd(Some(cmd)) => self.handle_command(cmd),
                LoopEvent::Cmd(None) => break,
                LoopEvent::GossipTx(Some(stx)) => {
                    let encoded = BlockNetMsg::TxGossip(*stx).encode();
                    let _ = self.block_tx.send(Recipients::All, encoded, false);
                }
                LoopEvent::GossipTx(None) => {}
                LoopEvent::Net(Ok((peer, buf))) => {
                    self.handle_network_msg(peer, buf.as_ref());
                }
                LoopEvent::Net(Err(err)) => {
                    debug!(?err, "block_rx closed");
                    break;
                }
                LoopEvent::ProposeTimer => {
                    propose_timer = Box::pin(futures::future::pending());
                    armed_propose_deadline_ms = None;
                    self.propose_wake_at_ms = None;
                    self.try_resolve_proposes();
                }
                LoopEvent::SyncTimer => {
                    sync_retry_timer = Box::pin(futures::future::pending());
                    sync_armed = false;
                    self.broadcast_missing_requests();
                }
            }
        }
    }

    fn handle_command(&mut self, cmd: AppCommand<P>) {
        match cmd {
            AppCommand::Propose { context, reply } => {
                self.pending_proposes
                    .push(PendingPropose { context, reply });
            }
            AppCommand::Verify {
                context,
                payload,
                reply,
            } => {
                self.pending_verifies.push(PendingVerify {
                    context,
                    hash: digest_to_hash32(payload),
                    reply,
                });
            }
            AppCommand::Certify {
                round,
                payload,
                reply,
            } => {
                self.pending_certifies.push(PendingCertify {
                    round,
                    hash: digest_to_hash32(payload),
                    reply,
                });
            }
            AppCommand::Relay { hash, plan } => {
                self.handle_relay(hash, plan);
            }
            AppCommand::Finalized {
                hash,
                view,
                cert_bytes,
            } => {
                trace!(height_hint = view.get(), %hash, "simplex finalization reported");
                self.finalized_certs.insert(hash, cert_bytes);
                if hash != self.finalized_hash && !self.finalized_targets.contains(&hash) {
                    self.finalized_targets.push(hash);
                }
            }
            AppCommand::FaultDetected(proof) => {
                if let Ok(bs) = self.block_store.lock() {
                    match bs.put_fault_proof(&proof) {
                        Ok(seq) => info!(
                            seq,
                            offender = proof.offender,
                            epoch = proof.epoch,
                            view = proof.view,
                            "persisted double-vote fault proof"
                        ),
                        Err(err) => warn!(?err, "failed persisting double-vote fault proof"),
                    }
                }
            }
        }
        self.try_advance();
    }

    fn handle_relay(&mut self, hash: Hash32, plan: Plan<P>) {
        let block = if let Some(b) = self.blocks_by_hash.get(&hash) {
            Some(b.clone())
        } else if let Ok(bs) = self.block_store.lock() {
            bs.get_block_by_hash(&hash).ok().flatten()
        } else {
            None
        };
        let Some(block) = block else {
            trace!(%hash, "relay requested for unknown block");
            return;
        };
        let recipients = match plan {
            Plan::Prepare { .. } | Plan::Propose { .. } => Recipients::All,
            Plan::Forward { recipients, .. } => recipients,
        };
        let msg = BlockNetMsg::BlockAnnounce(block).encode();
        let _ = self.block_tx.send(recipients, msg, true);
    }

    fn handle_network_msg(&mut self, peer: P, bytes: &[u8]) {
        if bytes.len() > self.config.max_block_msg_bytes {
            warn!(bytes = bytes.len(), "dropping oversized block network msg");
            return;
        }
        let Ok(msg) = BlockNetMsg::decode_bytes(bytes) else {
            warn!("dropping malformed BlockNetMsg");
            return;
        };
        match msg {
            BlockNetMsg::BlockRequestByHash(hash) => {
                let found = if let Some(b) = self.blocks_by_hash.get(&hash) {
                    Some(b.clone())
                } else if let Ok(bs) = self.block_store.lock() {
                    bs.get_block_by_hash(&hash).ok().flatten()
                } else {
                    None
                };
                if let Some(block) = found {
                    let encoded = BlockNetMsg::BlockAnnounce(block).encode();
                    let _ = self.block_tx.send(Recipients::One(peer), encoded, true);
                }
            }
            BlockNetMsg::BlockAnnounce(block) => {
                let hash = block.header.block_hash();
                self.missing_requests.remove(&hash);
                if block.header.height <= self.finalized_height {
                    return;
                }
                if self.blocks_by_hash.contains_key(&hash) {
                    return;
                }
                let parent = block.header.parent;
                let height = block.header.height;
                self.blocks_by_hash.insert(hash, block);
                self.enforce_pending_cache_limit();

                if height > self.finalized_height + 1 && !self.has_block_local(&parent) {
                    self.request_missing_block(parent);
                }
                self.try_advance();
            }
            BlockNetMsg::SlhCheckpointPartial { body, signature } => {
                self.handle_slh_checkpoint_partial(body, signature);
            }
            BlockNetMsg::SlhCheckpoint(checkpoint) => {
                self.handle_slh_checkpoint(checkpoint);
            }
            BlockNetMsg::TxGossip(stx) => {
                if let Ok(st) = self.store.lock() {
                    self.tx_pool.insert_remote(&st, stx);
                }
            }
        }
    }

    fn maybe_emit_slh_checkpoint(&mut self, height: u64, block_hash: Hash32, state_root: Hash32) {
        let Some(cfg) = self.config.checkpoint.as_ref() else {
            return;
        };
        if height == 0 || self.completed_checkpoints.contains(&height) {
            return;
        }
        let is_epoch_boundary = cfg
            .epoch_length
            .is_some_and(|len| len > 0 && height.is_multiple_of(len));
        if !should_checkpoint(height, cfg.checkpoint_interval, is_epoch_boundary) {
            return;
        }
        let epoch = match cfg.epoch_length {
            Some(len) if len > 0 => cfg.epoch.saturating_add(height / len),
            _ => cfg.epoch,
        };
        let body = SlhCheckpointBody {
            chain_id: cfg.chain_id,
            epoch,
            height,
            block_hash,
            state_root,
            is_epoch_boundary,
        };
        let sig = match SlhCheckpoint::sign_partial(
            &body,
            cfg.local_signer_index,
            &cfg.local_slh_keypair,
        ) {
            Ok(sig) => sig,
            Err(err) => {
                warn!(?err, height, "failed signing SLH checkpoint partial");
                return;
            }
        };
        let wire_msg = BlockNetMsg::SlhCheckpointPartial {
            body,
            signature: sig.clone(),
        }
        .encode();
        let _ = self.block_tx.send(Recipients::All, wire_msg, true);
        self.record_checkpoint_partial(body, sig);
    }

    fn handle_slh_checkpoint_partial(
        &mut self,
        body: SlhCheckpointBody,
        signature: SlhCheckpointSignature,
    ) {
        let Some(cfg) = self.config.checkpoint.as_ref() else {
            return;
        };
        if body.chain_id != cfg.chain_id
            || body.height == 0
            || self.completed_checkpoints.contains(&body.height)
        {
            return;
        }
        let Ok(idx) = usize::try_from(signature.signer) else {
            return;
        };
        let Some(pk) = cfg.validator_slh_keys.get(idx) else {
            return;
        };
        if self
            .checkpoint_partials
            .get(&body)
            .is_some_and(|m| m.contains_key(&signature.signer))
        {
            return;
        }
        let Ok(m_prime) = body.signing_prehash(pk) else {
            return;
        };
        if verify_slh(pk, &m_prime, &signature.signature).is_err() {
            warn!(
                signer = signature.signer,
                height = body.height,
                "dropping invalid SLH checkpoint partial signature"
            );
            return;
        }
        self.record_checkpoint_partial(body, signature);
    }

    fn record_checkpoint_partial(
        &mut self,
        body: SlhCheckpointBody,
        signature: SlhCheckpointSignature,
    ) {
        let Some(cfg) = self.config.checkpoint.as_ref() else {
            return;
        };
        if cfg.validator_slh_keys.is_empty() || self.completed_checkpoints.contains(&body.height) {
            return;
        }
        let quorum = N3f1::quorum(cfg.validator_slh_keys.len() as u32) as usize;
        let partials: Vec<SlhCheckpointSignature> = {
            let entry = self.checkpoint_partials.entry(body).or_default();
            entry.insert(signature.signer, signature);
            if entry.len() < quorum {
                while self.checkpoint_partials.len() > MAX_PENDING_CHECKPOINT_BODIES {
                    let Some(oldest) = self.checkpoint_partials.keys().next().copied() else {
                        break;
                    };
                    self.checkpoint_partials.remove(&oldest);
                }
                return;
            }
            entry.values().cloned().collect()
        };

        let ckpt = match SlhCheckpoint::assemble(body, &partials, &cfg.validator_slh_keys) {
            Ok(ckpt) => ckpt,
            Err(err) => {
                warn!(
                    ?err,
                    height = body.height,
                    "failed assembling SLH checkpoint"
                );
                return;
            }
        };

        if let Ok(bs) = self.block_store.lock() {
            if let Err(err) = bs.put_slh_checkpoint(&ckpt) {
                warn!(
                    ?err,
                    height = body.height,
                    "failed persisting SLH checkpoint"
                );
                return;
            }
            if cfg.auto_prune_certificates {
                let _ = bs.prune_certificates_below(body.height);
            }
        }
        self.completed_checkpoints.insert(body.height);
        self.checkpoint_partials
            .retain(|k, _| k.height > body.height);
        let wire_msg = BlockNetMsg::SlhCheckpoint(ckpt).encode();
        let _ = self.block_tx.send(Recipients::All, wire_msg, true);
    }

    fn handle_slh_checkpoint(&mut self, checkpoint: SlhCheckpoint) {
        let Some(cfg) = self.config.checkpoint.as_ref() else {
            return;
        };
        let height = checkpoint.body.height;
        if checkpoint.body.chain_id != cfg.chain_id
            || height == 0
            || self.completed_checkpoints.contains(&height)
        {
            return;
        }
        if !checkpoint.verify(&cfg.validator_slh_keys) {
            warn!(height, "dropping invalid SLH checkpoint certificate");
            return;
        }
        if let Ok(bs) = self.block_store.lock() {
            if let Err(err) = bs.put_slh_checkpoint(&checkpoint) {
                warn!(?err, height, "failed storing remote SLH checkpoint");
                return;
            }
            if cfg.auto_prune_certificates {
                let _ = bs.prune_certificates_below(height);
            }
        }
        self.completed_checkpoints.insert(height);
        self.checkpoint_partials.retain(|k, _| k.height > height);
    }

    fn has_block_local(&self, hash: &Hash32) -> bool {
        if *hash == self.finalized_hash || self.blocks_by_hash.contains_key(hash) {
            return true;
        }
        if let Ok(bs) = self.block_store.lock() {
            return matches!(bs.get_block_by_hash(hash), Ok(Some(_)));
        }
        false
    }

    fn request_missing_block(&mut self, hash: Hash32) {
        if hash == self.finalized_hash || self.has_block_local(&hash) {
            return;
        }
        if self.missing_requests.insert(hash) {
            let msg = BlockNetMsg::BlockRequestByHash(hash).encode();
            let _ = self.block_tx.send(Recipients::All, msg, true);
        }
    }

    fn broadcast_missing_requests(&mut self) {
        let hashes: Vec<Hash32> = self.missing_requests.iter().take(16).copied().collect();
        for hash in hashes {
            if self.has_block_local(&hash) {
                self.missing_requests.remove(&hash);
                continue;
            }
            let msg = BlockNetMsg::BlockRequestByHash(hash).encode();
            let _ = self.block_tx.send(Recipients::All, msg, true);
        }
    }

    fn try_advance(&mut self) {
        self.try_commit_finalizations();
        self.try_resolve_verifies();
        self.try_resolve_certifies();
        self.try_resolve_proposes();
    }

    fn try_commit_finalizations(&mut self) {
        if self.finalized_targets.is_empty() {
            return;
        }
        loop {
            let mut progressed = false;
            let targets = self.finalized_targets.clone();
            let mut still_pending = Vec::with_capacity(targets.len());

            for target in targets {
                if target == self.finalized_hash {
                    self.finalized_certs.remove(&target);
                    continue;
                }
                if let Ok(bs) = self.block_store.lock()
                    && matches!(bs.get_block_by_hash(&target), Ok(Some(_)))
                {
                    self.finalized_certs.remove(&target);
                    continue;
                }

                // Walk backward from target back to finalized_hash through blocks_by_hash.
                let mut chain = Vec::new();
                let mut cursor = target;
                let mut missing_hash = None;
                let mut unreachable = false;

                while cursor != self.finalized_hash {
                    if let Some(blk) = self.blocks_by_hash.get(&cursor) {
                        if blk.header.height <= self.finalized_height {
                            unreachable = true;
                            break;
                        }
                        let parent = blk.header.parent;
                        chain.push((cursor, blk.clone()));
                        cursor = parent;
                    } else {
                        missing_hash = Some(cursor);
                        break;
                    }
                }

                if unreachable {
                    warn!(%target, "dropping unreachable finalization target below finalized tip");
                    self.finalized_certs.remove(&target);
                    continue;
                }

                if let Some(miss) = missing_hash {
                    self.request_missing_block(miss);
                    still_pending.push(target);
                    continue;
                }

                chain.reverse();
                for (blk_hash, blk) in chain {
                    if blk.header.height <= self.finalized_height {
                        continue;
                    }
                    if blk.header.height != self.finalized_height + 1
                        || blk.header.parent != self.finalized_hash
                    {
                        warn!(
                            expected_height = self.finalized_height + 1,
                            got_height = blk.header.height,
                            "non-contiguous finalized chain"
                        );
                        break;
                    }

                    let outcome = if let Some(cached) = self.verified_outcomes.remove(&blk_hash)
                        && cached.parent_hash == self.finalized_hash
                        && cached.outcome.height == blk.header.height
                        && cached.outcome.state_root == blk.header.state_root
                    {
                        cached.outcome
                    } else {
                        let Ok(st) = self.store.lock() else {
                            break;
                        };
                        match verify_block(&st, &blk, self.finalized_hash, &self.config.limits) {
                            Ok(v) => v.outcome,
                            Err(err) => {
                                warn!(?err, %blk_hash, "failed finalized block verification");
                                break;
                            }
                        }
                    };

                    let commit_res = {
                        let Ok(st) = self.store.lock() else {
                            break;
                        };
                        st.commit_block(&outcome)
                    };
                    if let Err(err) = commit_res {
                        warn!(?err, %blk_hash, "failed committing finalized state batch");
                        break;
                    }

                    let cert_bytes = self.finalized_certs.remove(&blk_hash);
                    let bs_res = {
                        let Ok(bs) = self.block_store.lock() else {
                            break;
                        };
                        bs.put_finalized_block(&blk, cert_bytes.as_deref())
                    };
                    if let Err(err) = bs_res {
                        warn!(?err, %blk_hash, "failed persisting finalized block");
                        break;
                    }

                    if !blk.txs.is_empty()
                        && let Ok(st) = self.store.lock()
                    {
                        let hashes: Vec<Hash32> = blk.txs.iter().map(SignedTx::tx_hash).collect();
                        self.tx_pool.prune_committed(&st, &hashes);
                    }

                    self.finalized_height = blk.header.height;
                    self.finalized_hash = blk_hash;
                    self.finalized_ts_ms = blk.header.timestamp_ms;
                    self.missing_requests.remove(&blk_hash);
                    self.blocks_by_hash.remove(&blk_hash);
                    self.verified_outcomes.remove(&blk_hash);
                    let _ = self.finality_tx.send(FinalitySnapshot {
                        height: blk.header.height,
                        block_hash: blk_hash,
                        state_root: outcome.state_root,
                        timestamp_ms: blk.header.timestamp_ms,
                        tx_count: blk.txs.len(),
                    });
                    self.maybe_emit_slh_checkpoint(blk.header.height, blk_hash, outcome.state_root);
                    if self
                        .config
                        .checkpoint
                        .as_ref()
                        .is_some_and(|c| c.auto_prune_certificates)
                        && let Ok(bs) = self.block_store.lock()
                        && let Ok(Some(last_slh)) = bs.last_slh_height()
                        && blk.header.height.saturating_add(1) < last_slh
                    {
                        let _ = bs.prune_certificates_below(last_slh);
                    }
                    progressed = true;
                }
            }

            self.finalized_targets = still_pending;
            if progressed {
                self.prune_below_finalized();
            }
            if !progressed || self.finalized_targets.is_empty() {
                break;
            }
        }
    }

    fn resolve_ancestry(&self, parent_hash: Hash32) -> AncestryState {
        if parent_hash == self.finalized_hash {
            return AncestryState::Ready {
                parent_height: self.finalized_height,
                parent_ts_ms: self.finalized_ts_ms,
                base_batch: StateBatch::default(),
            };
        }

        if let Ok(bs) = self.block_store.lock()
            && matches!(bs.get_block_by_hash(&parent_hash), Ok(Some(_)))
        {
            return AncestryState::SupersededFinalized;
        }

        let mut chain = Vec::new();
        let mut cursor = parent_hash;
        while cursor != self.finalized_hash {
            let Some(blk) = self.blocks_by_hash.get(&cursor) else {
                return AncestryState::Missing(vec![cursor]);
            };
            if blk.header.height <= self.finalized_height {
                return AncestryState::Invalid;
            }
            chain.push(blk);
            cursor = blk.header.parent;
        }
        chain.reverse();

        let Some(top) = chain.last().copied() else {
            return AncestryState::Invalid;
        };

        let mut base_batch = StateBatch::default();
        let mut expected_parent = self.finalized_hash;

        for (expected_height, blk) in (self.finalized_height + 1..).zip(chain.iter()) {
            if blk.header.height != expected_height || blk.header.parent != expected_parent {
                return AncestryState::Invalid;
            }
            let h = blk.header.block_hash();
            if let Some(cached) = self.verified_outcomes.get(&h)
                && cached.outcome.state_root == blk.header.state_root
            {
                base_batch.apply_batch(&cached.outcome.batch);
            } else {
                let Ok(st) = self.store.lock() else {
                    return AncestryState::Missing(Vec::new());
                };
                match verify_block_with_base(
                    &st,
                    &base_batch,
                    blk,
                    expected_parent,
                    &self.config.limits,
                ) {
                    Ok(v) => base_batch.apply_batch(&v.outcome.batch),
                    Err(err) => {
                        warn!(?err, %h, "ancestor block invalid during pipelined resolution");
                        return AncestryState::Invalid;
                    }
                }
            }
            expected_parent = h;
        }

        AncestryState::Ready {
            parent_height: top.header.height,
            parent_ts_ms: top.header.timestamp_ms,
            base_batch,
        }
    }

    fn try_resolve_verifies(&mut self) {
        let mut remaining = Vec::new();
        let pending = std::mem::take(&mut self.pending_verifies);

        for item in pending {
            if item.reply.is_closed() {
                continue;
            }

            // Already finalized at exact hash?
            if let Ok(bs) = self.block_store.lock()
                && let Ok(Some(fin_blk)) = bs.get_block_by_hash(&item.hash)
            {
                let parent_hash = digest_to_hash32(item.context.parent.1);
                let ok = fin_blk.header.parent == parent_hash;
                let _ = item.reply.send_lossy(ok);
                continue;
            }

            let Some(block) = self.blocks_by_hash.get(&item.hash).cloned() else {
                self.request_missing_block(item.hash);
                remaining.push(item);
                continue;
            };

            let parent_hash = digest_to_hash32(item.context.parent.1);
            if block.header.parent != parent_hash {
                let _ = item.reply.send_lossy(false);
                continue;
            }
            let leader_pk = item.context.leader.encode();
            let Some(&expected_proposer) = self.config.proposer_by_pk.get(leader_pk.as_ref())
            else {
                let _ = item.reply.send_lossy(false);
                continue;
            };
            if block.header.proposer != expected_proposer {
                let _ = item.reply.send_lossy(false);
                continue;
            }

            if block.header.height <= self.finalized_height {
                // Different block was finalized at this height.
                let _ = item.reply.send_lossy(false);
                continue;
            }

            match self.resolve_ancestry(parent_hash) {
                AncestryState::Missing(misses) => {
                    for m in misses {
                        self.request_missing_block(m);
                    }
                    remaining.push(item);
                }
                AncestryState::Invalid | AncestryState::SupersededFinalized => {
                    let _ = item.reply.send_lossy(false);
                }
                AncestryState::Ready {
                    parent_height,
                    base_batch,
                    ..
                } => {
                    if block.header.height != parent_height + 1 {
                        let _ = item.reply.send_lossy(false);
                        continue;
                    }
                    if let Some(cached) = self.verified_outcomes.get(&item.hash)
                        && cached.outcome.state_root == block.header.state_root
                        && cached.outcome.height == block.header.height
                    {
                        let _ = item.reply.send_lossy(true);
                        continue;
                    }
                    let verify_res = {
                        let Ok(st) = self.store.lock() else {
                            remaining.push(item);
                            continue;
                        };
                        verify_block_with_base(
                            &st,
                            &base_batch,
                            &block,
                            parent_hash,
                            &self.config.limits,
                        )
                    };
                    match verify_res {
                        Ok(verified) => {
                            self.verified_outcomes.insert(
                                item.hash,
                                CachedOutcome {
                                    parent_hash,
                                    outcome: verified.outcome,
                                },
                            );
                            let _ = item.reply.send_lossy(true);
                        }
                        Err(err) => {
                            warn!(?err, hash = %item.hash, "proposed block verification failed");
                            let _ = item.reply.send_lossy(false);
                        }
                    }
                }
            }
        }
        self.pending_verifies = remaining;
    }

    fn try_resolve_certifies(&mut self) {
        let mut remaining = Vec::new();
        let pending = std::mem::take(&mut self.pending_certifies);

        for item in pending {
            if item.reply.is_closed() {
                continue;
            }
            if item.hash == self.finalized_hash {
                let _ = item.reply.send_lossy(true);
                continue;
            }
            if let Ok(bs) = self.block_store.lock()
                && matches!(bs.get_block_by_hash(&item.hash), Ok(Some(_)))
            {
                let _ = item.reply.send_lossy(true);
                continue;
            }
            if self.verified_outcomes.contains_key(&item.hash) {
                let _ = item.reply.send_lossy(true);
                continue;
            }

            let Some(block) = self.blocks_by_hash.get(&item.hash).cloned() else {
                self.request_missing_block(item.hash);
                remaining.push(item);
                continue;
            };
            if !self.valid_proposers.contains(&block.header.proposer) {
                let _ = item.reply.send_lossy(false);
                continue;
            }
            if block.header.height <= self.finalized_height {
                let _ = item.reply.send_lossy(false);
                continue;
            }

            let parent_hash = block.header.parent;
            match self.resolve_ancestry(parent_hash) {
                AncestryState::Missing(misses) => {
                    for m in misses {
                        self.request_missing_block(m);
                    }
                    remaining.push(item);
                }
                AncestryState::Invalid | AncestryState::SupersededFinalized => {
                    let _ = item.reply.send_lossy(false);
                }
                AncestryState::Ready {
                    parent_height,
                    base_batch,
                    ..
                } => {
                    if block.header.height != parent_height + 1 {
                        let _ = item.reply.send_lossy(false);
                        continue;
                    }
                    let verify_res = {
                        let Ok(st) = self.store.lock() else {
                            remaining.push(item);
                            continue;
                        };
                        verify_block_with_base(
                            &st,
                            &base_batch,
                            &block,
                            parent_hash,
                            &self.config.limits,
                        )
                    };
                    match verify_res {
                        Ok(verified) => {
                            trace!(round = ?item.round, hash = %item.hash, "certified missing block");
                            self.verified_outcomes.insert(
                                item.hash,
                                CachedOutcome {
                                    parent_hash,
                                    outcome: verified.outcome,
                                },
                            );
                            let _ = item.reply.send_lossy(true);
                        }
                        Err(err) => {
                            warn!(?err, hash = %item.hash, "certify verification failed");
                            let _ = item.reply.send_lossy(false);
                        }
                    }
                }
            }
        }
        self.pending_certifies = remaining;
    }

    fn try_resolve_proposes(&mut self) {
        let mut remaining = Vec::new();
        let mut earliest_wake_ms: Option<u64> = None;
        let now_ms = system_time_to_unix_ms(self.context.current());
        let pending = std::mem::take(&mut self.pending_proposes);

        for item in pending {
            if item.reply.is_closed() {
                continue;
            }
            let leader_pk = item.context.leader.encode();
            let Some(&proposer) = self.config.proposer_by_pk.get(leader_pk.as_ref()) else {
                warn!("propose called for unknown consensus public key; declining");
                drop(item.reply);
                continue;
            };
            let parent_hash = digest_to_hash32(item.context.parent.1);

            let (parent_height, parent_ts_ms, base_batch) = match self.resolve_ancestry(parent_hash)
            {
                AncestryState::Ready {
                    parent_height,
                    parent_ts_ms,
                    base_batch,
                    ..
                } => (parent_height, parent_ts_ms, base_batch),
                AncestryState::Missing(misses) => {
                    for m in misses {
                        self.request_missing_block(m);
                    }
                    remaining.push(item);
                    continue;
                }
                AncestryState::SupersededFinalized | AncestryState::Invalid => {
                    drop(item.reply);
                    continue;
                }
            };

            let target_ts_ms = parent_ts_ms.saturating_add(self.config.block_interval_ms);
            if now_ms < target_ts_ms {
                earliest_wake_ms = Some(match earliest_wake_ms {
                    Some(prev) => prev.min(target_ts_ms),
                    None => target_ts_ms,
                });
                remaining.push(item);
                continue;
            }

            let block_ts_ms = now_ms.max(target_ts_ms);
            let candidates = self.tx_pool.candidates();
            let built_res = {
                let Ok(st) = self.store.lock() else {
                    remaining.push(item);
                    continue;
                };
                build_block_with_base(
                    &st,
                    &base_batch,
                    parent_hash,
                    parent_height + 1,
                    block_ts_ms,
                    proposer,
                    &candidates,
                    &self.config.limits,
                )
            };

            match built_res {
                Ok(built) => {
                    let block_hash = built.block.header.block_hash();
                    self.blocks_by_hash.insert(block_hash, built.block);
                    self.verified_outcomes.insert(
                        block_hash,
                        CachedOutcome {
                            parent_hash,
                            outcome: built.outcome,
                        },
                    );
                    self.enforce_pending_cache_limit();
                    let _ = item.reply.send_lossy(hash32_to_digest(block_hash));
                }
                Err(err) => {
                    warn!(?err, "build_block_with_base failed; declining proposal");
                    drop(item.reply);
                }
            }
        }

        self.pending_proposes = remaining;
        self.propose_wake_at_ms = earliest_wake_ms;
    }

    fn prune_below_finalized(&mut self) {
        let finalized_height = self.finalized_height;
        self.blocks_by_hash
            .retain(|_, blk| blk.header.height > finalized_height);
        self.verified_outcomes
            .retain(|_, cached| cached.outcome.height > finalized_height);
    }

    fn enforce_pending_cache_limit(&mut self) {
        if self.blocks_by_hash.len() <= self.config.max_pending_blocks {
            return;
        }
        self.prune_below_finalized();
        while self.blocks_by_hash.len() > self.config.max_pending_blocks {
            let highest = self
                .blocks_by_hash
                .iter()
                .max_by_key(|(_, blk)| blk.header.height)
                .map(|(h, _)| *h);
            let Some(evict_hash) = highest else {
                break;
            };
            self.blocks_by_hash.remove(&evict_hash);
            self.verified_outcomes.remove(&evict_hash);
        }
    }
}

fn system_time_to_unix_ms(time: SystemTime) -> u64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        Err(_) => 0,
    }
}
