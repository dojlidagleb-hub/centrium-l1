//! Integration with real PQ signatures, proposer fees, mempool, block overlays and redb.
use centrium_consensus::{BlockLimits, build_block, verify_block};
use centrium_frontier::{Binding, Book, Operation, Path, Plan, Vertex};
use centrium_node::Mempool;
use centrium_rpc::{WalletFile, build_freeze_tx, build_frontier_tx, build_transfer_tx};
use centrium_state::{ChainParams, GenesisConfig, StateStore};
use centrium_types::{AccountId, Hash32, ONE_CRX, SignedTx, TOTAL_SUPPLY, TxKind};
use commonware_codec::Encode;
use p256::ecdsa::SigningKey;

const FEE: u64 = 1000;
const CHAIN: u64 = 17;

struct Lab {
    wallets: [WalletFile; 6],
    ids: [AccountId; 6],
    plan: Plan,
    rows: Vec<Binding>,
    via_a: Path,
    direct_b: Path,
    via_b: Path,
}

fn random() -> [u8; 32] {
    let mut x = [0; 32];
    getrandom::fill(&mut x).unwrap();
    x
}

impl Lab {
    fn init(store: &StateStore) -> Self {
        let wallets = std::array::from_fn(|_| WalletFile::generate_random().unwrap());
        let ids = wallets.each_ref().map(|w| w.account_id().unwrap());
        let policies = wallets.each_ref().map(|w| w.policy().unwrap());
        store
            .init_genesis(&GenesisConfig::v01_six_buckets(
                ChainParams::default_for_chain(CHAIN),
                0,
                policies,
            ))
            .unwrap();
        let vertices = (0..4)
            .map(|i| Vertex {
                account: ids[i].0,
                weight: [0, 9, 7, 4][i] * ONE_CRX,
                outgoing: [6, 8, 8, 0][i],
            })
            .collect();
        let plan = Plan::new(CHAIN, 0, 10, vertices).unwrap();
        let mut book = Book::new(plan.clone());
        let mut rows = Vec::new();
        let mut secrets = Vec::new();
        for index in 0..4 {
            let device = SigningKey::from_slice(&random()).unwrap();
            let x = random();
            let row = Binding::from_key(&plan, index, &device, &x).unwrap();
            book.bind(row.clone()).unwrap();
            rows.push(row);
            secrets.push(x);
        }
        let direct_a = Path::issue(&book, None, 1, &secrets[0]).unwrap();
        let direct_b = Path::issue(&book, None, 2, &secrets[0]).unwrap();
        let via_a = Path::issue(&book, Some(&direct_a), 3, &secrets[1]).unwrap();
        let via_b = Path::issue(&book, Some(&direct_b), 3, &secrets[2]).unwrap();
        Self {
            wallets,
            ids,
            plan,
            rows,
            via_a,
            direct_b,
            via_b,
        }
    }
    fn tx(&self, i: usize, nonce: u64, op: Operation, fee: u64) -> SignedTx {
        build_frontier_tx(&self.wallets[i], &op, CHAIN, nonce, fee).unwrap()
    }
    fn open(&self) -> SignedTx {
        self.tx(0, 0, Operation::Open(self.plan.clone()), 5 * FEE)
    }
    fn bindings(&self) -> Vec<SignedTx> {
        self.rows
            .iter()
            .enumerate()
            .map(|(i, b)| self.tx(i, u64::from(i == 0), Operation::Bind(b.clone()), FEE))
            .collect()
    }
    fn read(&self, store: &StateStore) -> Book {
        store
            .frontier_book(&Hash32(self.plan.id()))
            .unwrap()
            .unwrap()
    }
    fn commit(&self, store: &StateStore, txs: Vec<SignedTx>) {
        let h = store.height().unwrap() + 1;
        let parent = Hash32([h as u8; 32]);
        let mut pool = Mempool::default();
        for tx in &txs {
            let bytes = tx.encode();
            assert_eq!(bytes.len(), tx.encode_size());
            assert_eq!(SignedTx::decode_bytes(&bytes).unwrap(), *tx);
            pool.insert(tx.clone(), store).unwrap();
        }
        let limits = BlockLimits::default();
        let block = build_block(
            store,
            parent,
            h,
            h,
            self.ids[5],
            &pool.candidates(),
            &limits,
        )
        .unwrap();
        assert_eq!(block.lane1_count + block.lane0_count, txs.len());
        let verified = verify_block(store, &block.block, parent, &limits).unwrap();
        assert_eq!(verified.outcome.state_root, block.outcome.state_root);
        store.commit_block(&block.outcome).unwrap();
        assert_eq!(
            store.verify_supply_invariant().unwrap().total(),
            u128::from(TOTAL_SUPPLY)
        );
        pool.prune_committed(store, &[]).unwrap();
        assert!(pool.is_empty());
    }
    fn reject(&self, store: &StateStore, tx: SignedTx) {
        let mut pool = Mempool::default();
        assert!(pool.insert(tx.clone(), store).is_err());
        let h = store.height().unwrap() + 1;
        let mut exec = store.begin_block(h, h, self.ids[5]).unwrap();
        assert!(exec.apply_tx(&tx).is_err());
        let empty = store
            .begin_block(h, h, self.ids[5])
            .unwrap()
            .end_block()
            .unwrap();
        assert_eq!(exec.end_block().unwrap().state_root, empty.state_root);
    }
}

use commonware_codec::EncodeSize;

#[test]
fn cloned_forks_persist_and_close_under_relay_and_recipient_fee_aliases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.redb");
    let store = StateStore::open_or_create(&path).unwrap();
    let lab = Lab::init(&store);
    let balances = lab
        .ids
        .map(|a| store.get_account(&a).unwrap().unwrap().balance);
    let open = lab.open();
    let TxKind::Frontier { payload } = &open.tx.kind else {
        panic!()
    };
    assert_eq!(open.encode_size(), 3433 + payload.len());
    lab.commit(&store, vec![open]);
    assert_eq!(lab.read(&store).locked(), 16 * ONE_CRX);
    lab.reject(
        &store,
        lab.tx(0, 1, Operation::Bind(lab.rows[1].clone()), FEE),
    );
    lab.reject(
        &store,
        lab.tx(4, 0, Operation::Present(lab.via_a.clone()), FEE),
    );
    lab.commit(&store, lab.bindings());
    assert!(lab.read(&store).ready());
    lab.reject(
        &store,
        lab.tx(2, 1, Operation::Bind(lab.rows[2].clone()), FEE),
    );
    // Sink pays its own fee. Proposal tip for the opener has gone to bucket 5.
    let first = lab.tx(3, 1, Operation::Present(lab.via_a.clone()), FEE);
    lab.commit(&store, vec![first.clone()]);
    assert_eq!(
        store.get_account(&lab.ids[3]).unwrap().unwrap().balance,
        balances[3] + 4 * ONE_CRX - 2 * FEE
    );
    assert_eq!(
        store.get_account(&lab.ids[5]).unwrap().unwrap().balance,
        balances[5] + 4 * FEE
    );
    lab.reject(&store, first);
    lab.reject(
        &store,
        lab.tx(4, 0, Operation::Present(lab.via_a.clone()), FEE),
    );
    assert_eq!(
        store.verify_supply_invariant().unwrap().sum_frontier,
        7 * u128::from(ONE_CRX)
    );
    let root = store.state_root().unwrap();
    drop(store);
    let store = StateStore::open_or_create(&path).unwrap();
    assert_eq!(store.state_root().unwrap(), root);
    assert_eq!(lab.read(&store).refunded(), 5 * ONE_CRX);
    lab.commit(
        &store,
        vec![lab.tx(4, 0, Operation::Present(lab.direct_b.clone()), FEE)],
    );
    assert_eq!(lab.read(&store).forks(), 1);
    // Sponsor pays to relay a second path. The sink must not be paid twice.
    lab.commit(
        &store,
        vec![lab.tx(0, 2, Operation::Present(lab.via_b.clone()), FEE)],
    );
    assert_eq!(lab.read(&store).refunded(), 12 * ONE_CRX);
    assert_eq!(
        store.get_account(&lab.ids[0]).unwrap().unwrap().balance,
        balances[0] - 4 * ONE_CRX - 7 * FEE
    );
    while store.height().unwrap() < 10 {
        lab.commit(&store, vec![]);
    }
    assert!(lab.read(&store).closed());
    assert_eq!(lab.read(&store).paid(), 8);
    assert_eq!(
        store.get_account(&lab.ids[3]).unwrap().unwrap().balance,
        balances[3] + 4 * ONE_CRX - 2 * FEE
    );
    assert_eq!(store.burned().unwrap(), 8 * FEE);
    assert_eq!(store.verify_supply_invariant().unwrap().sum_locked, 0);
}

#[test]
fn invalid_authority_censorship_expiry_and_lane_zero_are_not_bypassed() {
    let store = StateStore::in_memory().unwrap();
    let lab = Lab::init(&store);
    lab.reject(&store, lab.tx(0, 0, Operation::Open(lab.plan.clone()), FEE));
    lab.reject(
        &store,
        lab.tx(1, 0, Operation::Open(lab.plan.clone()), 5 * FEE),
    );
    let mut forged = lab.open();
    forged.tx.fee += 1;
    lab.reject(&store, forged);
    let bad_time = Plan::new(CHAIN, 0, 8, lab.plan.vertices().to_vec()).unwrap();
    lab.reject(&store, lab.tx(0, 0, Operation::Open(bad_time), 5 * FEE));
    let mut pool = Mempool::default();
    pool.insert(lab.open(), &store).unwrap();
    let freeze = build_freeze_tx(&lab.wallets[0], lab.ids[0], CHAIN, 0, FEE).unwrap();
    assert!(
        pool.insert(freeze.clone(), &store)
            .unwrap()
            .preempted
            .is_some()
    );
    lab.commit(&store, vec![freeze]);
    let frozen_plan = Plan::new(CHAIN, 1, 11, lab.plan.vertices().to_vec()).unwrap();
    lab.reject(&store, lab.tx(0, 1, Operation::Open(frozen_plan), 5 * FEE));
}

#[test]
fn speculative_overlay_deadline_keeps_existing_pending_and_pays_honest_leaf() {
    let store = StateStore::in_memory().unwrap();
    let lab = Lab::init(&store);
    let mut one = store.begin_block(1, 1, lab.ids[5]).unwrap();
    one.apply_tx(&lab.open()).unwrap();
    let first = one.end_block().unwrap();
    let mut two = store
        .begin_block_with_base(&first.batch, 2, 2, lab.ids[5])
        .unwrap();
    for tx in lab.bindings() {
        two.apply_tx(&tx).unwrap();
    }
    let second = two.end_block().unwrap();
    assert!(
        store
            .frontier_book(&Hash32(lab.plan.id()))
            .unwrap()
            .is_none()
    );
    store.commit_block(&first).unwrap();
    store.commit_block(&second).unwrap();
    let prior = store.get_account(&lab.ids[2]).unwrap().unwrap().balance;
    let pending = build_transfer_tx(
        &lab.wallets[0],
        lab.ids[4],
        50_000_000 * ONE_CRX,
        CHAIN,
        2,
        FEE,
    )
    .unwrap();
    lab.commit(&store, vec![pending]);
    let freeze = build_freeze_tx(&lab.wallets[0], lab.ids[0], CHAIN, 3, FEE).unwrap();
    lab.commit(&store, vec![freeze]);
    lab.commit(
        &store,
        vec![lab.tx(4, 0, Operation::Present(lab.direct_b.clone()), FEE)],
    );
    while store.height().unwrap() < 9 {
        lab.commit(&store, vec![]);
    }
    // The path is valid but block H is too late, even before Lane 0.
    lab.reject(
        &store,
        lab.tx(4, 1, Operation::Present(lab.via_b.clone()), FEE),
    );
    lab.commit(&store, vec![]);
    let book = lab.read(&store);
    assert_eq!(
        (book.closed(), book.paid(), book.locked(), book.refunded()),
        (true, 4, 0, 9 * ONE_CRX)
    );
    assert_eq!(
        store.get_account(&lab.ids[2]).unwrap().unwrap().balance,
        prior + 7 * ONE_CRX
    );
    let audit = store.verify_supply_invariant().unwrap();
    assert_eq!(audit.sum_locked, u128::from(50_000_000 * ONE_CRX));
    assert_eq!(
        (audit.sum_frontier, audit.sum_pending),
        (0, audit.sum_locked)
    );
}

#[test]
fn missing_participant_causes_full_refund_without_a_claim() {
    let store = StateStore::in_memory().unwrap();
    let lab = Lab::init(&store);
    lab.commit(&store, vec![lab.open()]);
    let other = Plan::new(CHAIN, 1, 15, lab.plan.vertices().to_vec()).unwrap();
    lab.reject(&store, lab.tx(0, 1, Operation::Open(other), 5 * FEE));
    while store.height().unwrap() < 10 {
        lab.commit(&store, vec![]);
    }
    let b = lab.read(&store);
    assert_eq!(
        (b.refunded(), b.paid(), b.locked()),
        (b.plan().reserve(), 0, 0)
    );
    let next = Plan::new(CHAIN, 1, 22, lab.plan.vertices().to_vec()).unwrap();
    lab.commit(&store, vec![lab.tx(0, 1, Operation::Open(next), 5 * FEE)]);
}

#[test]
fn prune_rechecks_changed_plans_and_expires_unchanged_agenda() {
    let store = StateStore::in_memory().unwrap();
    let lab = Lab::init(&store);
    let mut pool = Mempool::default();
    let last_open = Plan::new(CHAIN, 0, 9, lab.plan.vertices().to_vec()).unwrap();
    pool.insert(lab.tx(0, 0, Operation::Open(last_open), 5 * FEE), &store)
        .unwrap();
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 0);
    lab.commit(&store, vec![]);
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 1);
    lab.commit(&store, vec![lab.open()]);
    lab.commit(&store, lab.bindings());
    let relay = lab.tx(4, 0, Operation::Present(lab.via_a.clone()), FEE);
    pool.insert(relay, &store).unwrap();
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 0);
    lab.commit(
        &store,
        vec![lab.tx(0, 2, Operation::Present(lab.direct_b.clone()), FEE)],
    );
    // The dependency changed, but the cached path still contributes new edges.
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 0);
    lab.commit(
        &store,
        vec![lab.tx(3, 1, Operation::Present(lab.via_a.clone()), FEE)],
    );
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 1);
    pool.insert(
        lab.tx(4, 0, Operation::Present(lab.via_b.clone()), FEE),
        &store,
    )
    .unwrap();
    while store.height().unwrap() < 8 {
        lab.commit(&store, vec![]);
    }
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 0);
    lab.commit(&store, vec![]);
    assert_eq!(pool.prune_committed(&store, &[]).unwrap(), 1);
}

#[test]
fn authentication_precedes_inner_evidence_work() {
    let store = StateStore::in_memory().unwrap();
    let lab = Lab::init(&store);
    let mut bad = lab.open();
    bad.tx.kind = TxKind::Frontier {
        payload: b"CFB1".to_vec(),
    };
    let mut pool = Mempool::default();
    assert!(matches!(
        pool.insert(bad, &store),
        Err(centrium_node::MempoolError::InvalidSignature(_))
    ));
    assert_eq!(pool.stats().sig_verify_attempts, 1);
    assert!(pool.is_empty());
}
