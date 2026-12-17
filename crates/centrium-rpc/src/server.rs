use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use centrium_consensus::{BlockStore, SlhCheckpoint};
use centrium_state::StateStore;
use centrium_types::{AccountId, Hash32, Lane, Pending, SignedTx, TxKind};
use commonware_codec::{Copying, DecodeExt};
use jsonrpsee::RpcModule;
use jsonrpsee::server::{Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;
use serde_json::Value;

use crate::types::{
    AccountView, BlockView, FinalityView, FrontierView, PendingView, SendTxResponse,
    SlhCheckpointView, decode_hex, decode_hex_32, encode_hex,
};

const MAX_RPC_TX_BYTES: usize = 64 * 1024;
const ERR_INVALID_PARAMS: i32 = -32602;
const ERR_INTERNAL: i32 = -32603;
const ERR_TX_REJECTED: i32 = -32000;
const ERR_NOT_FOUND: i32 = -32001;

/// Submission hook connecting `crx_sendTx` to the local node mempool and P2P gossip.
pub trait TxSubmitter: Send + Sync + 'static {
    /// Validates and submits `tx` into the mempool and broadcasts it to peers.
    fn submit_tx(&self, tx: SignedTx) -> Result<Hash32, String>;
}

/// Shared state and storage dependencies exposed over the Centrium JSON-RPC API.
#[derive(Clone)]
pub struct RpcContext {
    /// Persistent `$CRX v3` ledger store.
    pub store: Arc<Mutex<StateStore>>,
    /// Persistent finalized blocks, BFT certificates, and SLH checkpoints store.
    pub block_store: Arc<Mutex<BlockStore>>,
    /// Transaction submission sink (local mempool + P2P gossip).
    pub submitter: Arc<dyn TxSubmitter>,
    /// Upper bound on committee size for bounded `SlhCheckpoint` decoding.
    pub max_validators: usize,
    /// Static public voting keys for portable finality proofs.
    pub proof_committee: Option<centrium_consensus::witness::ProofCommittee>,
}

fn rpc_err(code: i32, msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(code, msg.into(), None::<()>)
}

/// Builds the `jsonrpsee` [`RpcModule`] exposing `crx_sendTx`, `crx_getAccount`,
/// `crx_getPending`, `crx_getBlock`, and `crx_getFinality`.
pub fn build_rpc_module(ctx: RpcContext) -> Result<RpcModule<RpcContext>, String> {
    let mut module = RpcModule::new(ctx);
    crate::attestation::register(&mut module)?;
    register_proof(&mut module)?;

    module
        .register_method("crx_sendTx", |params, ctx, _| {
            let tx_hex: String = params
                .one()
                .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid params: {e}")))?;
            if tx_hex.len() > MAX_RPC_TX_BYTES * 2 + 2 {
                return Err(rpc_err(ERR_INVALID_PARAMS, "encoded transaction too long"));
            }
            let raw = decode_hex(&tx_hex)
                .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid tx hex: {e}")))?;
            if raw.len() > MAX_RPC_TX_BYTES {
                return Err(rpc_err(
                    ERR_INVALID_PARAMS,
                    format!("tx size {} exceeds limit {MAX_RPC_TX_BYTES}", raw.len()),
                ));
            }
            let stx = SignedTx::decode(Copying(raw.as_slice())).map_err(|e| {
                rpc_err(ERR_INVALID_PARAMS, format!("malformed SignedTx codec: {e}"))
            })?;
            let lane = match stx.tx.lane() {
                Lane::Lane0 => 0,
                Lane::Lane1 => 1,
            };
            let is_transfer = matches!(stx.tx.kind, TxKind::Transfer { .. });
            let tx_hash = ctx
                .submitter
                .submit_tx(stx)
                .map_err(|e| rpc_err(ERR_TX_REJECTED, e))?;
            let pending_id = if is_transfer {
                Some(encode_hex(Pending::compute_id(&tx_hash).as_bytes()))
            } else {
                None
            };
            Ok::<_, ErrorObjectOwned>(SendTxResponse {
                tx_hash: encode_hex(tx_hash.as_bytes()),
                lane,
                pending_id,
            })
        })
        .map_err(|e| format!("failed registering crx_sendTx: {e}"))?;

    module
        .register_method("crx_getFrontier", |params, ctx, _| {
            let input: String = params
                .one()
                .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("plan id: {e}")))?;
            let id = Hash32(decode_hex_32(&input).map_err(|e| rpc_err(ERR_INVALID_PARAMS, e))?);
            let st = ctx
                .store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "state lock"))?;
            let height = st
                .height()
                .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?;
            let book = st
                .frontier_book(&id)
                .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?;
            Ok::<_, ErrorObjectOwned>(book.map(|b| FrontierView::from_book(&b, height)))
        })
        .map_err(|e| format!("register crx_getFrontier: {e}"))?;

    module
        .register_method("crx_getAccount", |params, ctx, _| {
            let acc_hex: String = params
                .one()
                .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid params: {e}")))?;
            let raw_id = decode_hex_32(&acc_hex)
                .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid account id: {e}")))?;
            let id = AccountId(raw_id);
            let st = ctx
                .store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "state store lock poisoned"))?;
            let height = st
                .height()
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("state height read failed: {e}")))?;
            let account = st
                .get_account(&id)
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("account read failed: {e}")))?;
            Ok::<_, ErrorObjectOwned>(
                account.map(|acc| AccountView::from_account(&id, &acc, height)),
            )
        })
        .map_err(|e| format!("failed registering crx_getAccount: {e}"))?;

    module
        .register_method("crx_getPending", |params, ctx, _| {
            let query_opt: Option<String> = if params.as_str().is_none() {
                None
            } else {
                params
                    .one()
                    .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid params: {e}")))?
            };
            let st = ctx
                .store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "state store lock poisoned"))?;
            let current_height = st
                .height()
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("state height read failed: {e}")))?;

            let out = match query_opt {
                None => st
                    .list_pendings()
                    .map_err(|e| rpc_err(ERR_INTERNAL, format!("list pendings failed: {e}")))?
                    .into_iter()
                    .map(|p| PendingView::from_pending(&p, current_height))
                    .collect(),
                Some(hex_str) => {
                    let target = decode_hex_32(&hex_str).map_err(|e| {
                        rpc_err(ERR_INVALID_PARAMS, format!("invalid query hex: {e}"))
                    })?;
                    if let Some(exact) = st
                        .get_pending(&Hash32(target))
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("pending read failed: {e}")))?
                    {
                        vec![PendingView::from_pending(&exact, current_height)]
                    } else {
                        let account = AccountId(target);
                        st.list_pendings()
                            .map_err(|e| {
                                rpc_err(ERR_INTERNAL, format!("list pendings failed: {e}"))
                            })?
                            .into_iter()
                            .filter(|p| p.from == account || p.to == account)
                            .map(|p| PendingView::from_pending(&p, current_height))
                            .collect()
                    }
                }
            };
            Ok::<_, ErrorObjectOwned>(out)
        })
        .map_err(|e| format!("failed registering crx_getPending: {e}"))?;

    module
        .register_method("crx_getTxHeight", |params, ctx, _| {
            let input: String = params
                .one()
                .map_err(|_| rpc_err(ERR_INVALID_PARAMS, "expected tx hash"))?;
            if input.len() != 64 {
                return Err(rpc_err(ERR_INVALID_PARAMS, "expected 32-byte tx hash"));
            }
            let hash = Hash32(decode_hex_32(&input).map_err(|e| rpc_err(ERR_INVALID_PARAMS, e))?);
            ctx.block_store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "block store lock"))?
                .transaction_height(&hash)
                .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))
        })
        .map_err(|e| format!("failed registering crx_getTxHeight: {e}"))?;

    module
        .register_method("crx_getBlock", |params, ctx, _| {
            let selector: Value = if params.as_str().is_none() {
                Value::String("latest".to_owned())
            } else {
                params
                    .one()
                    .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid params: {e}")))?
            };
            let bs = ctx
                .block_store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "block store lock poisoned"))?;
            let block = match selector {
                Value::Null => {
                    let (tip_h, _) = bs
                        .tip()
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("tip read failed: {e}")))?;
                    bs.get_block_by_height(tip_h)
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("block read failed: {e}")))?
                }
                Value::Number(num) => {
                    let height = num.as_u64().ok_or_else(|| {
                        rpc_err(ERR_INVALID_PARAMS, "block height must be non-negative u64")
                    })?;
                    bs.get_block_by_height(height)
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("block read failed: {e}")))?
                }
                Value::String(s) if s.eq_ignore_ascii_case("latest") => {
                    let (tip_h, _) = bs
                        .tip()
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("tip read failed: {e}")))?;
                    bs.get_block_by_height(tip_h)
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("block read failed: {e}")))?
                }
                Value::String(hash_hex) => {
                    let hash = Hash32(decode_hex_32(&hash_hex).map_err(|e| {
                        rpc_err(ERR_INVALID_PARAMS, format!("invalid block hash: {e}"))
                    })?);
                    bs.get_block_by_hash(&hash)
                        .map_err(|e| rpc_err(ERR_INTERNAL, format!("block read failed: {e}")))?
                }
                _ => {
                    return Err(rpc_err(
                        ERR_INVALID_PARAMS,
                        "expected block height (u64), 'latest', or 32-byte hash hex",
                    ));
                }
            };
            Ok::<_, ErrorObjectOwned>(block.map(|b| BlockView::from_block(&b)))
        })
        .map_err(|e| format!("failed registering crx_getBlock: {e}"))?;

    module
        .register_method("crx_getFinality", |params, ctx, _| {
            let req_height: Option<u64> = if params.as_str().is_none() {
                None
            } else {
                params
                    .one()
                    .map_err(|e| rpc_err(ERR_INVALID_PARAMS, format!("invalid params: {e}")))?
            };

            let chain_params = {
                let st = ctx
                    .store
                    .lock()
                    .map_err(|_| rpc_err(ERR_INTERNAL, "state store lock poisoned"))?;
                st.chain_params()
                    .map_err(|e| rpc_err(ERR_INTERNAL, format!("chain params read failed: {e}")))?
            };

            let bs = ctx
                .block_store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "block store lock poisoned"))?;
            let (tip_h, _) = bs
                .tip()
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("tip read failed: {e}")))?;
            let target_h = req_height.unwrap_or(tip_h);
            let block = bs
                .get_block_by_height(target_h)
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("block read failed: {e}")))?
                .ok_or_else(|| {
                    rpc_err(ERR_NOT_FOUND, format!("block height {target_h} not found"))
                })?;
            let finalization_cert_hex = bs
                .get_finalization_by_height(target_h)
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("cert read failed: {e}")))?
                .map(|bytes| encode_hex(&bytes));
            let last_slh_checkpoint = match bs
                .last_slh_checkpoint_bytes()
                .map_err(|e| rpc_err(ERR_INTERNAL, format!("SLH checkpoint read failed: {e}")))?
            {
                Some(raw) => {
                    let ckpt =
                        SlhCheckpoint::decode_bytes(&raw, ctx.max_validators).map_err(|e| {
                            rpc_err(ERR_INTERNAL, format!("SLH checkpoint decode failed: {e}"))
                        })?;
                    Some(SlhCheckpointView::from_checkpoint(&ckpt, &raw))
                }
                None => None,
            };

            Ok::<_, ErrorObjectOwned>(FinalityView {
                chain_id: chain_params.chain_id,
                min_base_fee: chain_params.min_base_fee,
                undo_blocks: chain_params.undo_blocks,
                create_account_deposit: chain_params.create_account_deposit,
                finalized_height: block.header.height,
                finalized_block_hash: encode_hex(block.header.block_hash().as_bytes()),
                finalized_state_root: encode_hex(block.header.state_root.as_bytes()),
                finalized_timestamp_ms: block.header.timestamp_ms,
                finalization_cert_hex,
                last_slh_checkpoint,
            })
        })
        .map_err(|e| format!("failed registering crx_getFinality: {e}"))?;

    Ok(module)
}

/// Starts the HTTP JSON-RPC server on `addr` and returns the bound socket address and handle.
pub async fn start_rpc_server(
    addr: SocketAddr,
    ctx: RpcContext,
) -> Result<(SocketAddr, ServerHandle), String> {
    let module = build_rpc_module(ctx)?;
    let server = Server::builder()
        .build(addr)
        .await
        .map_err(|e| format!("failed binding RPC server on {addr}: {e}"))?;
    let local_addr = server
        .local_addr()
        .map_err(|e| format!("failed reading RPC local_addr: {e}"))?;
    let handle = server.start(module);
    Ok((local_addr, handle))
}

// One scan per service at a time. Locks never span the tree traversal,
// certificate checks or serialization. A commit in flight is retryable.
fn register_proof(module: &mut RpcModule<RpcContext>) -> Result<(), String> {
    let gate = Arc::new(Mutex::new(()));
    module
        .register_blocking_method("crx_getFrontierProof", move |params, ctx, _| {
            let input: String = params
                .one()
                .map_err(|_| rpc_err(ERR_INVALID_PARAMS, "plan id"))?;
            if input.len() != 64 {
                return Err(rpc_err(ERR_INVALID_PARAMS, "expected 32-byte plan id"));
            }
            let id = Hash32(decode_hex_32(&input).map_err(|e| rpc_err(ERR_INVALID_PARAMS, e))?);
            let committee = ctx
                .proof_committee
                .as_ref()
                .ok_or_else(|| rpc_err(-32003, "unsupported committee"))?;
            let _guard = gate
                .try_lock()
                .map_err(|_| rpc_err(-32002, "proof builder busy"))?;
            let reader = ctx
                .store
                .lock()
                .map_err(|_| rpc_err(ERR_INTERNAL, "state lock"))?
                .witness_reader()
                .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?;
            let Some(proof) = reader
                .prove(&id)
                .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?
            else {
                return Ok::<Option<String>, ErrorObjectOwned>(None);
            };
            let (header, cert) = {
                let bs = ctx
                    .block_store
                    .lock()
                    .map_err(|_| rpc_err(ERR_INTERNAL, "block lock"))?;
                let header = bs
                    .get_block_by_height(proof.height)
                    .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?
                    .ok_or_else(|| rpc_err(-32002, "pending block persistence"))?
                    .header;
                let cert = bs
                    .get_finalization_by_height(proof.height)
                    .map_err(|e| rpc_err(ERR_INTERNAL, e.to_string()))?
                    .ok_or_else(|| rpc_err(-32002, "pending direct finality certificate"))?;
                (header, cert)
            };
            let bytes = committee
                .export(&header, &cert, proof)
                .map_err(|e| rpc_err(ERR_INTERNAL, e))?;
            Ok(Some(encode_hex(&bytes)))
        })
        .map_err(|e| format!("register crx_getFrontierProof: {e}"))?;
    Ok(())
}
