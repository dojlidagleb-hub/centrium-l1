use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use centrium_consensus::{
    BLOCK_CHANNEL, BlockLimits, BlockStore, SimplexNodeConfig, spawn_hybrid_pq_simplex_node,
};
use centrium_crypto::{
    HybridKeypair, HybridPublicKey, SLH_SEED_PART_LEN, SlhKeypair, SlhPublicKey,
};
use centrium_rpc::{RpcContext, ServerHandle, TxSubmitter, start_rpc_server};
use centrium_state::StateStore;
use centrium_types::{AccountId, Hash32, SignedTx};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::ed25519 as cw_ed25519;
use commonware_cryptography::{ChaCha20Poly1305, Signer as _};
use commonware_p2p::authenticated::lookup;
use commonware_p2p::{Address, AddressableManager as _};
use commonware_runtime::tokio::{Config as TokioConfig, Runner as TokioRunner};
use commonware_runtime::{Quota, Runner as _, Supervisor as _};
use commonware_stream::cups::{self, Cups};
use commonware_stream::sake::{self, Sake};
use commonware_utils::channel::mpsc;
use commonware_utils::ordered::Map;
use tracing::info;

use crate::genesis::{GenesisFile, NodeConfig, decode_hex, decode_hex_32, encode_hex};
use crate::mempool::{MempoolConfig, SharedMempool};

const P2P_NAMESPACE: &[u8] = b"CENTRIUM-P2P-V01";
const MAX_P2P_MESSAGE_BYTES: u32 = 4 * 1024 * 1024;

struct NodeTxSubmitter {
    store: Arc<Mutex<StateStore>>,
    mempool: SharedMempool,
    tx_broadcaster: mpsc::UnboundedSender<SignedTx>,
}

impl TxSubmitter for NodeTxSubmitter {
    fn submit_tx(&self, tx: SignedTx) -> Result<Hash32, String> {
        let outcome = {
            let guard = self
                .store
                .lock()
                .map_err(|_| "state store mutex poisoned".to_owned())?;
            self.mempool
                .insert(tx.clone(), &guard)
                .map_err(|e| format!("{e:?}"))?
        };
        let _ = self.tx_broadcaster.send(tx);
        Ok(outcome.tx_hash)
    }
}

/// Runs a production Centrium L1 validator node over TCP `authenticated::lookup` P2P and Simplex.
pub fn run_node(config: NodeConfig, max_height: Option<u64>) -> Result<(), String> {
    let genesis_file = GenesisFile::load(&config.genesis_path)?;
    if config.validator_index >= genesis_file.validators.len() {
        return Err(format!(
            "validator_index {} out of bounds ({} validators in genesis)",
            config.validator_index,
            genesis_file.validators.len()
        ));
    }

    let sk_bytes = decode_hex_32(&config.consensus_key_hex)?;
    let priv_key = cw_ed25519::PrivateKey::decode(Copying(sk_bytes.as_slice()))
        .map_err(|e| format!("invalid consensus private key bytes: {e}"))?;
    let expected_pk_hex = &genesis_file.validators[config.validator_index].consensus_pubkey_hex;
    let actual_pk_hex = encode_hex(priv_key.public_key().encode().as_ref());
    if &actual_pk_hex != expected_pk_hex {
        return Err(format!(
            "node consensus public key {actual_pk_hex} != genesis validator[{idx}] {expected_pk_hex}",
            idx = config.validator_index
        ));
    }

    let hybrid_ed_seed = decode_hex_32(&config.hybrid_ed_seed_hex)?;
    let hybrid_pq_seed = decode_hex_32(&config.hybrid_pq_seed_hex)?;
    let local_hybrid = Arc::new(
        HybridKeypair::from_seeds(hybrid_ed_seed, hybrid_pq_seed)
            .map_err(|e| format!("invalid validator hybrid keypair seeds: {e}"))?,
    );
    let expected_hybrid_hex = &genesis_file.validators[config.validator_index].hybrid_pubkey_hex;
    let actual_hybrid_hex = encode_hex(&local_hybrid.public_key().to_bytes());
    if &actual_hybrid_hex != expected_hybrid_hex {
        return Err(format!(
            "node hybrid public key != genesis validator[{idx}]",
            idx = config.validator_index
        ));
    }

    let slh_seed_raw = decode_hex(&config.slh_seed_hex)?;
    if slh_seed_raw.len() != SLH_SEED_PART_LEN * 3 {
        return Err(format!(
            "invalid slh_seed_hex length {}, expected {}",
            slh_seed_raw.len(),
            SLH_SEED_PART_LEN * 3
        ));
    }
    let mut slh_a = [0_u8; SLH_SEED_PART_LEN];
    let mut slh_b = [0_u8; SLH_SEED_PART_LEN];
    let mut slh_c = [0_u8; SLH_SEED_PART_LEN];
    slh_a.copy_from_slice(&slh_seed_raw[..SLH_SEED_PART_LEN]);
    slh_b.copy_from_slice(&slh_seed_raw[SLH_SEED_PART_LEN..SLH_SEED_PART_LEN * 2]);
    slh_c.copy_from_slice(&slh_seed_raw[SLH_SEED_PART_LEN * 2..]);
    let local_slh = Arc::new(
        SlhKeypair::from_seeds(slh_a, slh_b, slh_c)
            .map_err(|e| format!("invalid validator SLH keypair seeds: {e}"))?,
    );
    let expected_slh_hex = &genesis_file.validators[config.validator_index].slh_pubkey_hex;
    let actual_slh_hex = encode_hex(local_slh.public_key().as_bytes());
    if &actual_slh_hex != expected_slh_hex {
        return Err(format!(
            "node SLH public key != genesis validator[{idx}]",
            idx = config.validator_index
        ));
    }

    let listen_addr: SocketAddr = config
        .listen_addr
        .parse()
        .map_err(|e| format!("invalid listen_addr '{}': {e}", config.listen_addr))?;

    let mut validators = Vec::with_capacity(genesis_file.validators.len());
    let mut peer_addrs = Vec::with_capacity(genesis_file.validators.len());
    let mut proposer_by_pk: BTreeMap<Vec<u8>, AccountId> = BTreeMap::new();
    for val in &genesis_file.validators {
        let pk_bytes = decode_hex_32(&val.consensus_pubkey_hex)?;
        let pk = cw_ed25519::PublicKey::decode(Copying(pk_bytes.as_slice()))
            .map_err(|e| format!("invalid validator pubkey '{}': {e}", val.name))?;
        let hybrid_pk_bytes = decode_hex(&val.hybrid_pubkey_hex)?;
        let hybrid_pk = HybridPublicKey::from_bytes(&hybrid_pk_bytes)
            .map_err(|e| format!("invalid validator hybrid pubkey '{}': {e}", val.name))?;
        let slh_pk_bytes = decode_hex(&val.slh_pubkey_hex)?;
        let slh_pk = SlhPublicKey::from_bytes(&slh_pk_bytes)
            .map_err(|e| format!("invalid validator slh pubkey '{}': {e}", val.name))?;
        let addr: SocketAddr = val
            .address
            .parse()
            .map_err(|e| format!("invalid peer address '{}': {e}", val.address))?;
        proposer_by_pk.insert(pk.encode().to_vec(), val.proposer);
        validators.push((pk.clone(), hybrid_pk, slh_pk));
        peer_addrs.push((pk, Address::Symmetric(addr)));
    }

    let peer_map = Map::try_from(peer_addrs).map_err(|e| format!("peer map: {e}"))?;

    let data_dir = Path::new(&config.data_dir);
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("failed to create data_dir {}: {e}", data_dir.display()))?;
    let simplex_dir = data_dir.join("simplex");
    fs::create_dir_all(&simplex_dir).map_err(|e| format!("failed to create simplex dir: {e}"))?;

    let store = StateStore::open_or_create(data_dir.join("state.redb"))
        .map_err(|e| format!("open state.redb: {e}"))?;
    let block_store = BlockStore::open_or_create(data_dir.join("blocks.redb"))
        .map_err(|e| format!("open blocks.redb: {e}"))?;

    if !store
        .is_initialized()
        .map_err(|e| format!("state init check: {e}"))?
    {
        let g_root = store
            .init_genesis(&genesis_file.genesis)
            .map_err(|e| format!("init state genesis: {e}"))?;
        let g_block = BlockStore::genesis_block_for(
            genesis_file.genesis.genesis_timestamp_ms,
            g_root,
            genesis_file.validators[0].proposer,
        );
        let _ = block_store
            .init_genesis(&g_block)
            .map_err(|e| format!("init block genesis: {e}"))?;
    } else if !block_store
        .is_initialized()
        .map_err(|e| format!("block init check: {e}"))?
    {
        return Err("state store initialized without block store genesis".to_owned());
    }

    let genesis_hash = block_store
        .genesis_hash()
        .map_err(|e| format!("read genesis hash: {e}"))?;
    let chain_id = genesis_file.genesis.params.chain_id;

    let store = Arc::new(Mutex::new(store));
    let block_store = Arc::new(Mutex::new(block_store));
    let mempool = SharedMempool::new(MempoolConfig::default());

    let max_peers = NonZeroUsize::new(genesis_file.validators.len().max(4))
        .ok_or_else(|| "invalid max_peers".to_owned())?;
    let mailbox_cap =
        NonZeroUsize::new(1_024).ok_or_else(|| "invalid mailbox capacity".to_owned())?;
    let quota_rate = NonZeroU32::new(2_000).ok_or_else(|| "invalid quota".to_owned())?;
    let quota = Quota::per_second(quota_rate);

    let node_name = config.name.clone();
    let rpc_addr_cfg = config.rpc_addr.clone();
    let partition = format!("centrium_{}", config.name);
    let block_interval_ms = genesis_file.block_interval_ms;
    let max_validators = validators.len();

    let runtime_cfg = TokioConfig::default().with_storage_directory(simplex_dir);
    let executor = TokioRunner::new(runtime_cfg);

    executor.start(|context| async move {
        let handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                signer: priv_key.clone(),
                synchrony_bound: Duration::from_secs(5),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        );
        let p2p_cfg = lookup::Config::local(
            handshake,
            P2P_NAMESPACE,
            listen_addr,
            max_peers,
            MAX_P2P_MESSAGE_BYTES,
            mailbox_cap,
        );
        let (mut network, mut oracle) = lookup::Network::new(context.child("p2p"), p2p_cfg);

        let vote_net = network.register(0, quota);
        let cert_net = network.register(1, quota);
        let resolver_net = network.register(2, quota);
        let block_net = network.register(BLOCK_CHANNEL, quota);

        let _ = oracle.track(0, peer_map);
        let _net_handle = network.start();

        let simplex_cfg = SimplexNodeConfig {
            partition,
            block_interval_ms,
            limits: BlockLimits::default(),
            ..Default::default()
        };

        let store_for_rpc = Arc::clone(&store);
        let block_store_for_rpc = Arc::clone(&block_store);
        let mempool_for_rpc = mempool.clone();

        let (mut handle, scheme) = spawn_hybrid_pq_simplex_node(
            context
                .child("validator")
                .with_attribute("idx", config.validator_index),
            chain_id,
            genesis_hash,
            validators,
            priv_key.public_key(),
            local_hybrid,
            local_slh,
            oracle,
            store,
            block_store,
            mempool,
            proposer_by_pk,
            simplex_cfg,
            vote_net,
            cert_net,
            resolver_net,
            block_net,
        )
        .map_err(|e| format!("failed spawning Hybrid PQ Simplex node: {e}"))?;

        let init = handle.initial_snapshot;
        println!(
            "FINALIZED node={node_name} height={} block_hash={} state_root={} txs={}",
            init.height,
            encode_hex(init.block_hash.as_bytes()),
            encode_hex(init.state_root.as_bytes()),
            init.tx_count
        );
        info!(
            node = %node_name,
            height = init.height,
            state_root = %init.state_root,
            "node started"
        );

        if let Some(target) = max_height
            && init.height >= target
        {
            return Ok(());
        }

        let rpc_handle: Option<ServerHandle> = if let Some(ref raw_rpc_addr) = rpc_addr_cfg {
            let rpc_addr: SocketAddr = raw_rpc_addr
                .parse()
                .map_err(|e| format!("invalid rpc_addr '{raw_rpc_addr}': {e}"))?;
            let submitter = Arc::new(NodeTxSubmitter {
                store: Arc::clone(&store_for_rpc),
                mempool: mempool_for_rpc,
                tx_broadcaster: handle.tx_broadcaster.clone(),
            });
            let proof_committee = scheme.proof_committee();
            if let Some(committee) = &proof_committee {
                println!(
                    "FRONTIER_COMMITTEE node={node_name} pin={}",
                    encode_hex(&committee.fingerprint())
                );
            }
            let rpc_ctx = RpcContext {
                proof_committee,
                store: store_for_rpc,
                block_store: block_store_for_rpc,
                submitter,
                max_validators,
            };
            let (bound_addr, server_handle) = start_rpc_server(rpc_addr, rpc_ctx).await?;
            println!("RPC_LISTENING node={node_name} addr={bound_addr}");
            let _ = std::io::stdout().flush();
            info!(node = %node_name, addr = %bound_addr, "JSON-RPC server listening");
            Some(server_handle)
        } else {
            None
        };

        while handle.finality_rx.changed().await.is_ok() {
            let snap = *handle.finality_rx.borrow();
            println!(
                "FINALIZED node={node_name} height={} block_hash={} state_root={} txs={}",
                snap.height,
                encode_hex(snap.block_hash.as_bytes()),
                encode_hex(snap.state_root.as_bytes()),
                snap.tx_count
            );
            info!(
                node = %node_name,
                height = snap.height,
                block_hash = %snap.block_hash,
                state_root = %snap.state_root,
                txs = snap.tx_count,
                "block finalized"
            );
            if let Some(target) = max_height
                && snap.height >= target
            {
                break;
            }
        }

        if let Some(h) = rpc_handle {
            let _ = h.stop();
        }

        Ok(())
    })
}
