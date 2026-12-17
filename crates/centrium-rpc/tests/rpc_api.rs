use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use centrium_consensus::{BlockLimits, BlockStore, SlhCheckpoint, SlhCheckpointBody, build_block};
use centrium_crypto::{AlgId, HybridKeypair, SLH_SEED_PART_LEN, SlhKeypair};
use centrium_rpc::{CrxRpcClient, RpcContext, TxSubmitter, encode_hex, start_rpc_server};
use centrium_state::{ChainParams, GenesisConfig, StateStore};
use centrium_types::{
    AccountId, AccountPolicy, Hash32, ONE_CRX, Pending, SignedTx, Tx, TxKind, TxSignature,
};

struct MockSubmitter {
    submitted: Arc<Mutex<Vec<SignedTx>>>,
    reject_nonce: Option<u64>,
}

impl TxSubmitter for MockSubmitter {
    fn submit_tx(&self, tx: SignedTx) -> Result<Hash32, String> {
        if self.reject_nonce == Some(tx.tx.nonce) {
            return Err("rejected by mock mempool".to_owned());
        }
        let h = tx.tx_hash();
        self.submitted.lock().expect("submitted").push(tx);
        Ok(h)
    }
}

fn mk_bundle(seed: u8) -> (HybridKeypair, SlhKeypair, AccountPolicy, AccountId) {
    let mut s_ed = [0u8; 32];
    s_ed[0] = seed;
    let mut s_pq = [0u8; 32];
    s_pq[0] = seed.wrapping_add(100);
    let hot = HybridKeypair::from_seeds(s_ed, s_pq).expect("hybrid");
    let rec = SlhKeypair::from_seeds(
        [seed; SLH_SEED_PART_LEN],
        [seed.wrapping_add(1); SLH_SEED_PART_LEN],
        [seed.wrapping_add(2); SLH_SEED_PART_LEN],
    )
    .expect("slh");
    let policy = AccountPolicy::new(
        hot.public_key().to_key_entry(),
        *rec.public_key(),
        Vec::new(),
        0,
    )
    .expect("policy");
    let id = AccountId::from_policy(&policy);
    (hot, rec, policy, id)
}

#[tokio::test]
async fn rpc_server_serves_all_five_crx_methods_over_http() {
    let b1 = mk_bundle(1);
    let b2 = mk_bundle(2);
    let b3 = mk_bundle(3);
    let b4 = mk_bundle(4);
    let b5 = mk_bundle(5);
    let b6 = mk_bundle(6);
    let recipient = mk_bundle(77);

    let chain_id = 42_u64;
    let params = ChainParams::default_for_chain(chain_id);
    let genesis = GenesisConfig::v01_six_buckets(
        params.clone(),
        1_765_000_000_000,
        [
            b1.2.clone(),
            b2.2.clone(),
            b3.2.clone(),
            b4.2.clone(),
            b5.2.clone(),
            b6.2.clone(),
        ],
    );

    let store = StateStore::in_memory().expect("state store");
    let g_root = store.init_genesis(&genesis).expect("init genesis");
    let block_store = BlockStore::in_memory().expect("block store");
    let genesis_block = BlockStore::genesis_block_for(1_765_000_000_000, g_root, b1.3);
    let g_hash = block_store
        .init_genesis(&genesis_block)
        .expect("init block genesis");

    // Execute block 1 with a large non-contact transfer so Pending is populated on-chain.
    let pk_hash = b1.2.hot.pk_hash().expect("pk_hash");
    let transfer_tx = Tx {
        chain_id,
        sender: b1.3,
        nonce: 0,
        fee: params.min_base_fee,
        kind: TxKind::Transfer {
            to: b2.3,
            amount: 50_000_000 * ONE_CRX,
        },
    };
    let transfer_prehash = transfer_tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash");
    let transfer_sig =
        b1.0.sign_chained_deterministic(&transfer_prehash)
            .expect("sig");
    let signed_transfer = SignedTx {
        tx: transfer_tx,
        signature: TxSignature::Hot(transfer_sig),
    };
    let expected_pending_id = Pending::compute_id(&signed_transfer.tx_hash());
    let included_hash = signed_transfer.tx_hash();

    let built = build_block(
        &store,
        g_hash,
        1,
        1_765_000_001_000,
        b1.3,
        &[signed_transfer],
        &BlockLimits::default(),
    )
    .expect("build block 1");
    store.commit_block(&built.outcome).expect("commit block 1");

    let block1 = built.block;
    let block1_hash = block1.header.block_hash();
    block_store
        .put_finalized_block(&block1, Some(&[0xaa, 0xbb, 0xcc, 0xdd]))
        .expect("put block 1");

    // Attach a verified 3-of-4 SLH checkpoint at height 1.
    let slh_kps = [&b1.1, &b2.1, &b3.1, &b4.1];
    let slh_pks: Vec<_> = slh_kps.iter().map(|kp| *kp.public_key()).collect();
    let cp_body = SlhCheckpointBody {
        chain_id,
        epoch: 0,
        height: 1,
        block_hash: block1_hash,
        state_root: built.outcome.state_root,
        is_epoch_boundary: true,
    };
    let partials: Vec<_> = (0..3_u32)
        .map(|i| SlhCheckpoint::sign_partial(&cp_body, i, slh_kps[i as usize]).expect("partial"))
        .collect();
    let ckpt = SlhCheckpoint::assemble(cp_body, &partials, &slh_pks).expect("assemble ckpt");
    block_store.put_slh_checkpoint(&ckpt).expect("put ckpt");

    let submitted = Arc::new(Mutex::new(Vec::new()));
    let submitter = Arc::new(MockSubmitter {
        submitted: Arc::clone(&submitted),
        reject_nonce: Some(99),
    });

    let ctx = RpcContext {
        store: Arc::new(Mutex::new(store)),
        block_store: Arc::new(Mutex::new(block_store)),
        submitter,
        max_validators: 4,
        proof_committee: None,
    };
    let (addr, server_handle) =
        start_rpc_server(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), ctx)
            .await
            .expect("start rpc server");

    let client = CrxRpcClient::connect(&format!("http://{addr}")).expect("connect client");

    // 1. crx_getAccount (existing & missing)
    let acc1 = client
        .get_account(&b1.3)
        .await
        .expect("get_account")
        .expect("b1 exists");
    assert_eq!(acc1.nonce, 1);
    assert_eq!(acc1.locked, 50_000_000 * ONE_CRX);
    assert_eq!(acc1.chain_height, 1);
    assert!(
        client
            .get_account(&recipient.3)
            .await
            .expect("missing")
            .is_none()
    );

    // 2. crx_getPending (all, by pending_id, by account_id)
    assert_eq!(client.get_tx_height(&included_hash).await.unwrap(), Some(1));
    assert_eq!(client.get_tx_height(&Hash32::ZERO).await.unwrap(), None);
    let all_pendings = client.get_pending(None).await.expect("all pendings");
    assert_eq!(all_pendings.len(), 1);
    let pid_hex = encode_hex(expected_pending_id.as_bytes());
    assert_eq!(all_pendings[0].id, pid_hex);
    assert_eq!(all_pendings[0].amount, 50_000_000 * ONE_CRX);
    let by_pid = client.get_pending(Some(&pid_hex)).await.expect("by pid");
    assert_eq!(by_pid, all_pendings);
    let by_acc = client
        .get_pending(Some(&encode_hex(b2.3.as_bytes())))
        .await
        .expect("by to account");
    assert_eq!(by_acc, all_pendings);
    let by_other = client
        .get_pending(Some(&encode_hex(b5.3.as_bytes())))
        .await
        .expect("by unrelated");
    assert!(by_other.is_empty());

    // 3. crx_getBlock (by height, latest, by hash, missing)
    let blk_h1 = client
        .get_block_by_height(Some(1))
        .await
        .expect("blk h1")
        .expect("exists");
    let blk_latest = client
        .get_block_by_height(None)
        .await
        .expect("blk latest")
        .expect("exists");
    let blk_hash = client
        .get_block_by_hash(&block1_hash)
        .await
        .expect("blk hash")
        .expect("exists");
    assert_eq!(blk_h1, blk_latest);
    assert_eq!(blk_h1, blk_hash);
    assert_eq!(blk_h1.tx_count, 1);
    assert!(
        client
            .get_block_by_height(Some(999))
            .await
            .expect("missing")
            .is_none()
    );

    // 4. crx_getFinality
    let finality = client.get_finality(None).await.expect("get_finality");
    assert_eq!(finality.chain_id, chain_id);
    assert_eq!(finality.finalized_height, 1);
    assert_eq!(finality.finalization_cert_hex.as_deref(), Some("aabbccdd"));
    let slh_view = finality
        .last_slh_checkpoint
        .expect("slh checkpoint view present");
    assert_eq!(slh_view.height, 1);
    assert_eq!(slh_view.signer_count, 3);
    assert!(slh_view.is_epoch_boundary);

    // 5. crx_sendTx (accepted + rejected)
    let next_tx = Tx {
        chain_id,
        sender: b1.3,
        nonce: 1,
        fee: params.min_base_fee,
        kind: TxKind::Freeze { account: b1.3 },
    };
    let next_prehash = next_tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash2");
    let next_sig =
        b1.0.sign_chained_deterministic(&next_prehash)
            .expect("sig2");
    let next_signed = SignedTx {
        tx: next_tx,
        signature: TxSignature::Hot(next_sig),
    };
    let resp = client.send_tx(&next_signed).await.expect("send_tx");
    assert_eq!(resp.lane, 0);
    assert!(resp.pending_id.is_none());
    assert_eq!(submitted.lock().expect("sub").len(), 1);

    let rejected_tx = Tx {
        chain_id,
        sender: b1.3,
        nonce: 99,
        fee: params.min_base_fee,
        kind: TxKind::Freeze { account: b1.3 },
    };
    let rej_prehash = rejected_tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .expect("prehash3");
    let rej_sig = b1.0.sign_chained_deterministic(&rej_prehash).expect("sig3");
    let rej_signed = SignedTx {
        tx: rejected_tx,
        signature: TxSignature::Hot(rej_sig),
    };
    assert!(client.send_tx(&rej_signed).await.is_err());

    server_handle.stop().expect("stop server");
    server_handle.stopped().await;
}
