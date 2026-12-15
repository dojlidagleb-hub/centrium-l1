//! Run with `cargo run --release --locked -p centrium-node --example frontier_bench`.
//! JSON Lines, durations in microseconds per sample. No network or consensus votes.
use std::hint::black_box;
use std::time::Instant;

use centrium_consensus::{BlockLimits, build_block, verify_block};
use centrium_frontier::{Binding, Book, Operation, Path, Plan, Vertex, transport::*};
use centrium_rpc::{WalletFile, build_frontier_tx};
use centrium_state::{ChainParams, GenesisConfig, StateStore, verify::verify_hot_signature};
use centrium_types::{AccountId, Hash32, ONE_CRX, SignedTx, TOTAL_SUPPLY};
use commonware_codec::EncodeSize;
use p256::ecdsa::SigningKey;
use serde_json::json;

fn random<const N: usize>() -> [u8; N] {
    let mut x = [0; N];
    getrandom::fill(&mut x).unwrap();
    x
}

fn report(name: &str, items: usize, mut samples: Vec<f64>) {
    samples.sort_by(f64::total_cmp);
    let count = samples.len();
    let mean = samples.iter().sum::<f64>() / count as f64;
    let pct = |p: usize| samples[(count * p).div_ceil(100) - 1];
    println!(
        "{}",
        json!({"stage":name,"samples":count,"items_per_sample":items,
       "p50_us":pct(50),"p95_us":pct(95),"mean_us":mean,"items_per_second":items as f64 * 1e6 / mean})
    );
}

fn measure<T>(name: &str, samples: usize, batch: usize, items: usize, f: impl Fn() -> T) {
    for _ in 0..5 {
        black_box(f());
    }
    let mut times = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..batch {
            black_box(f());
        }
        times.push(start.elapsed().as_secs_f64() * 1e6 / batch as f64);
    }
    report(name, items, times);
}

struct Network {
    book: Book,
    keys: Vec<SigningKey>,
    secrets: Vec<[u8; 32]>,
}

impl Network {
    fn new(accounts: Vec<[u8; 32]>) -> Self {
        let n = accounts.len();
        let vertices = accounts
            .into_iter()
            .enumerate()
            .map(|(i, account)| Vertex {
                account,
                weight: if i == 0 { 0 } else { ONE_CRX },
                outgoing: (1 << n) - (1 << (i + 1)),
            })
            .collect();
        let mut book = Book::new(Plan::new(17, 0, 9, vertices).unwrap());
        let keys = (0..n)
            .map(|_| SigningKey::from_slice(&random::<32>()).unwrap())
            .collect::<Vec<_>>();
        let secrets = (0..n).map(|_| random()).collect::<Vec<_>>();
        for i in 0..n {
            book.bind(Binding::from_key(book.plan(), i as u8, &keys[i], &secrets[i]).unwrap())
                .unwrap();
        }
        Self {
            book,
            keys,
            secrets,
        }
    }
    fn route(&self, targets: &[u8]) -> Path {
        let mut previous = None;
        let mut index = 0;
        for &to in targets {
            previous =
                Some(Path::issue(&self.book, previous.as_ref(), to, &self.secrets[index]).unwrap());
            index = to as usize;
        }
        previous.unwrap()
    }
}

fn wire() {
    let lab = Network::new((0..12).map(|_| random()).collect());
    let bytes = lab.book.encode();
    println!(
        "{}",
        json!({"dense_n":12,"plan_bytes":lab.book.plan().encode().len(),"book_bytes":bytes.len()})
    );
    measure("dense12_envelope", 500, 4, 1, || {
        lab.book.plan().envelope(black_box(1)).unwrap()
    });
    measure("dense12_decode_all_rows", 100, 1, 1, || {
        Book::decode(black_box(&bytes)).unwrap()
    });
    for h in [1u8, 3, 11] {
        let route = lab.route(&(1..=h).collect::<Vec<_>>());
        let ask = invoice(&lab.book, h, random(), &lab.keys[h as usize]).unwrap();
        let packet = payment(&lab.book, &route, &ask, &lab.keys[(h - 1) as usize]).unwrap();
        let ack = acknowledgement(&packet, &lab.keys[h as usize]).unwrap();
        let counts = [23, 185, 247, 517].map(|mtu| {
            let frames = fragment(&packet, mtu).unwrap();
            let total = frames.iter().map(|f| f.len()).sum::<usize>() + ask.len() + ack.len();
            json!({"mtu":mtu,"writes":frames.len(),"attribute_bytes":total})
        });
        println!(
            "{}",
            json!({"hops":h,"path":route.encode().len(),"invoice":ask.len(),"pay":packet.len(),"ack":ack.len(),"transport":counts})
        );
        measure(&format!("h{h}_path_verify"), 400, 50, 1, || {
            route.verify(black_box(&lab.book)).unwrap()
        });
        measure(
            &format!("h{h}_receiver_invoice_pay_verify"),
            300,
            1,
            1,
            || verify_payment(&lab.book, h, &ask, black_box(&packet)).unwrap(),
        );
        measure(&format!("h{h}_ack_verify"), 250, 1, 1, || {
            verify_ack(&lab.book, h, &packet, black_box(&ack)).unwrap()
        });
        measure(&format!("h{h}_clone_present_dense12"), 350, 2, 1, || {
            lab.book.clone().present(black_box(&route)).unwrap()
        });
    }
}

struct Batch {
    genesis: GenesisConfig,
    proposer: AccountId,
    open: Vec<SignedTx>,
    bind: Vec<SignedTx>,
    present: Vec<SignedTx>,
}

impl Batch {
    fn new() -> Self {
        let wallets: [WalletFile; 6] =
            std::array::from_fn(|_| WalletFile::generate_random().unwrap());
        let ids = wallets.each_ref().map(|w| w.account_id().unwrap());
        let policies = wallets.each_ref().map(|w| w.policy().unwrap());
        let mut open = Vec::new();
        let mut bind = Vec::new();
        let mut present = Vec::new();
        for owner in 0..6 {
            let net = Network::new((0..6).map(|i| ids[(i + owner) % 6].0).collect());
            let tx = |sender: usize, op: Operation, nonce: u64, fee: u64| {
                build_frontier_tx(&wallets[sender], &op, 17, nonce, fee).unwrap()
            };
            open.push(tx(owner, Operation::Open(net.book.plan().clone()), 0, 7000));
            for i in 0..6 {
                let row = net.book.binding(i).unwrap().clone();
                bind.push(tx(
                    (i + owner) % 6,
                    Operation::Bind(row),
                    1 + owner as u64,
                    1000,
                ));
            }
            // Six independently fee-paying additions per plan, including a fork and a merge.
            let paths: [&[u8]; 6] = [&[1, 2, 3, 4, 5], &[2], &[3], &[4], &[5], &[1, 5]];
            for (index, route) in paths.iter().enumerate() {
                present.push(tx(
                    owner,
                    Operation::Present(net.route(route)),
                    7 + index as u64,
                    1000,
                ));
            }
        }
        let hot = &policies[0].hot;
        let stx = &present[0];
        println!("{}", json!({"l1_present_h5_bytes":stx.encode_size()}));
        measure("verify_hot_ed25519_mldsa65", 500, 1, 1, || {
            verify_hot_signature(hot, black_box(&stx.tx), &stx.signature).unwrap()
        });
        let genesis =
            GenesisConfig::v01_six_buckets(ChainParams::default_for_chain(17), 0, policies);
        Self {
            genesis,
            proposer: ids[5],
            open,
            bind,
            present,
        }
    }

    fn prepared(&self, dir: &tempfile::TempDir) -> StateStore {
        let store = StateStore::open_or_create(dir.path().join("bench.redb")).unwrap();
        store.init_genesis(&self.genesis).unwrap();
        for (height, txs) in [(1, &self.open), (2, &self.bind)] {
            let mut exec = store.begin_block(height, height, self.proposer).unwrap();
            for stx in txs {
                exec.apply_tx(stx).unwrap();
            }
            store.commit_block(&exec.end_block().unwrap()).unwrap();
        }
        store
    }

    fn run(&self) {
        let dir = tempfile::tempdir().unwrap();
        let store = self.prepared(&dir);
        let parent = Hash32(random());
        let limits = BlockLimits::default();
        let built =
            build_block(&store, parent, 3, 3, self.proposer, &self.present, &limits).unwrap();
        let n = self.present.len();
        assert_eq!(built.lane1_count, n);
        println!(
            "{}",
            json!({"plans":6,"vertices_each":6,"present":n,"gas":built.total_gas,"tx_bytes":built.total_bytes})
        );
        let block = &built.block;
        measure("verify_block_warm", 50, 1, n, || {
            let report = verify_block(black_box(&store), block, parent, &limits).unwrap();
            assert_eq!(report.outcome.state_root, built.outcome.state_root);
            report
        });
        let mut durable = Vec::new();
        let mut closure = Vec::new();
        for _ in 0..24 {
            let place = tempfile::tempdir().unwrap();
            let replica = self.prepared(&place);
            let start = Instant::now();
            let verified = verify_block(&replica, block, parent, &limits).unwrap();
            replica.commit_block(&verified.outcome).unwrap();
            durable.push(start.elapsed().as_secs_f64() * 1e6);
            for h in 4..9 {
                let out = replica
                    .begin_block(h, h, self.proposer)
                    .unwrap()
                    .end_block()
                    .unwrap();
                replica.commit_block(&out).unwrap();
            }
            let start = Instant::now();
            let out = replica
                .begin_block(9, 9, self.proposer)
                .unwrap()
                .end_block()
                .unwrap();
            replica.commit_block(&out).unwrap();
            closure.push(start.elapsed().as_secs_f64() * 1e6);
            assert_eq!(
                replica.verify_supply_invariant().unwrap().total(),
                u128::from(TOTAL_SUPPLY)
            );
        }
        report("verify_and_redb_commit", n, durable);
        report("close_six_and_redb_commit", 6, closure);
    }
}

fn main() {
    wire();
    Batch::new().run();
}
