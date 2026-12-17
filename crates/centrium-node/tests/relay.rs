//! Isolated four-validator test with an independent fee payer outside the plan.
use centrium_frontier::{Binding, Book, Operation, Path, Plan, Vertex};
use centrium_node::genesis::generate_ephemeral_testnet;
use centrium_rpc::{CrxRpcClient, WalletFile, build_frontier_tx, decode_hex, encode_hex};
use centrium_types::{Hash32, ONE_CRX};
use p256::ecdsa::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    process::{Child, Command, Output, Stdio},
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_centrium-node");
const RPC: &str = "http://127.0.0.1:28100";

struct Cluster(Vec<Child>);
impl Drop for Cluster {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn success(result: Output) -> Value {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

fn rejected(result: Output, reason: &str) {
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        !result.status.success() && error.contains(reason),
        "{error}"
    );
}

#[test]
fn relay_requires_explicit_approval_and_a_matching_verified_snapshot() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/centrium_protocol_vectors.json"
    ))
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("payment.cfr");
    let raw = decode_hex(v["hops"][1]["path"].as_str().unwrap()).unwrap();
    fs::write(&file, &raw).unwrap();
    let pin = "6bb20d46dc3f0d8d1f703cfe5dc6562c6e97dcfee8c3ea6e2c583e366c46b795";
    let run = |args: &[&str]| {
        Command::new(BIN)
            .args(["relay", "--path"])
            .arg(&file)
            .args(["--pin", pin, "--min-height", "1"])
            .args(args)
            .output()
            .unwrap()
    };
    rejected(
        run(&["--rpc", RPC, "--wallet", "missing"]),
        "submission requires",
    );
    rejected(
        run(&[
            "--rpc",
            RPC,
            "--submit",
            &"00".repeat(32),
            "--wallet",
            "missing",
            "--max-fee",
            "1000",
        ]),
        "differs from approved",
    );
    rejected(run(&["--rpc", RPC, "--rpc", RPC]), "duplicate");
    let ready = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/cfw1/ready.cfw"
    );
    rejected(run(&["--proof", ready]), "unexpected plan");
    fs::write(&file, [raw, vec![0; 1024]].concat()).unwrap();
    rejected(run(&["--proof", ready]), "path length");
}

#[test]
#[ignore = "requires local ports 27100..27103 and 28100..28103"]
fn four_validators_confirm_one_payout_and_one_courier_fee() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut genesis = generate_ephemeral_testnet(root, 27100, 17, 500).unwrap();
    genesis
        .validators
        .sort_by_key(|v| v.consensus_pubkey_hex.clone());
    let mut digest = Sha256::new()
        .chain_update(b"CRX-COMMITTEE-1")
        .chain_update(17u64.to_be_bytes())
        .chain_update([4]);
    for v in genesis.validators {
        digest.update(decode_hex(&v.hybrid_pubkey_hex).unwrap());
    }
    let pin = encode_hex(&digest.finalize());
    let mut cluster = Cluster(Vec::new());
    for i in 0..4 {
        cluster.0.push(
            Command::new(BIN)
                .args(["run", "--config"])
                .arg(root.join(format!("node{i}.json")))
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    let wallets = [1, 2, 3, 5].map(|i| WalletFile::from_deterministic_seed(i).unwrap());
    let ids = wallets.each_ref().map(|w| w.account_id().unwrap());
    wallets[3].save(root.join("courier.json")).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let client = rt.block_on(async { CrxRpcClient::connect(RPC).unwrap() });
    let wait = |condition: &dyn Fn() -> bool| {
        for _ in 0..240 {
            if condition() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("timed out waiting for local validators");
    };
    wait(&|| {
        rt.block_on(client.get_finality(None))
            .is_ok_and(|v| v.finalized_height >= 2)
    });
    let tip = rt.block_on(client.get_finality(None)).unwrap();
    let fee = tip.min_base_fee;
    let plan = Plan::new(
        17,
        0,
        tip.finalized_height + 120,
        (0..3)
            .map(|i| Vertex {
                account: ids[i].0,
                weight: [0, 9, 4][i] * ONE_CRX,
                outgoing: [2, 4, 0][i],
            })
            .collect(),
    )
    .unwrap();
    let id = Hash32(plan.id());
    let send = |i: usize, op: Operation, nonce, fee| {
        let tx = build_frontier_tx(&wallets[i], &op, 17, nonce, fee).unwrap();
        rt.block_on(client.send_tx(&tx)).unwrap();
    };
    let state = || rt.block_on(client.get_frontier(&id)).unwrap();
    send(0, Operation::Open(plan.clone()), 0, fee * 4);
    wait(&|| state().is_some());
    let mut book = Book::new(plan.clone());
    for i in 0..3u8 {
        let key = SigningKey::from_slice(&[10 + i; 32]).unwrap();
        let row = Binding::from_key(&plan, i, &key, &[20 + i; 32]).unwrap();
        book.bind(row.clone()).unwrap();
        send(usize::from(i), Operation::Bind(row), u64::from(i == 0), fee);
    }
    wait(&|| state().is_some_and(|s| s.ready));
    let account = |i: usize| rt.block_on(client.get_account(&ids[i])).unwrap().unwrap();
    let (sponsor, merchant, courier) = (account(0), account(2), account(3));
    let first = Path::issue(&book, None, 1, &[20; 32]).unwrap();
    let path = Path::issue(&book, Some(&first), 2, &[21; 32]).unwrap();
    let run = |args: &[&str]| {
        Command::new(BIN)
            .current_dir(root)
            .args([
                "relay",
                "--path",
                "sale.cfr",
                "--pin",
                &pin,
                "--min-height",
                "1",
            ])
            .args(args)
            .output()
            .unwrap()
    };
    let proof = rt
        .block_on(client.get_frontier_proof(&id))
        .unwrap()
        .unwrap();
    fs::write(root.join("ready.cfw"), proof).unwrap();
    let offline = ["--proof", "ready.cfw"];
    fs::write(root.join("sale.cfr"), first.encode()).unwrap();
    rejected(run(&offline), "terminal recipient");
    let mut bad = path.encode();
    bad[38] ^= 1;
    fs::write(root.join("sale.cfr"), bad).unwrap();
    rejected(run(&offline), "incorrect edge opening");
    fs::write(root.join("sale.cfr"), path.encode()).unwrap();
    let preview = success(run(&offline));
    assert_eq!(preview["status"], "preview");
    assert_eq!(preview["amount"], 4 * ONE_CRX);
    assert_eq!(preview["projected_refund"], 5 * ONE_CRX);
    assert!(preview.get("credit_id").is_none());
    let submit = |limit: u64, out: &str| {
        run(&[
            "--rpc",
            RPC,
            "--submit",
            preview["path_sha256"].as_str().unwrap(),
            "--wallet",
            "courier.json",
            "--max-fee",
            &limit.to_string(),
            "--out",
            out,
        ])
    };
    rejected(submit(fee - 1, "paid.cfw"), "exceeds --max-fee");
    rejected(submit(fee, "ready.cfw"), "destination exists");
    assert_eq!(account(3).nonce, courier.nonce);
    let paid = success(submit(fee, "paid.cfw"));
    assert_eq!(paid["status"], "paid");
    assert_eq!(paid["signed_fee"], fee);
    let second = success(submit(fee, "again.cfw"));
    assert_eq!(second["status"], "already_paid");
    assert_eq!(second["credit_id"], paid["credit_id"]);
    assert!(second.get("submitted_tx").is_none());
    let receipt = success(
        Command::new(BIN)
            .current_dir(root)
            .args([
                "verify-receipt",
                "--proof",
                "paid.cfw",
                "--pin",
                &pin,
                "--plan",
                &encode_hex(&id.0),
                "--recipient",
                &encode_hex(&ids[2].0),
                "--amount",
                "4000000000",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(receipt["matched_credit_id"], paid["credit_id"]);
    assert_eq!(account(3).nonce, courier.nonce + 1);
    assert_eq!(account(3).balance, courier.balance - fee);
    assert_eq!(account(2).balance, merchant.balance + 4 * ONE_CRX);
    assert_eq!(account(0).balance, sponsor.balance + 5 * ONE_CRX);
    assert_eq!(account(0).locked, 0);
    // Only public evidence from this disposable network may leave the test.
    if let Some(target) = std::env::var_os("CENTRIUM_RELAY_DEMO_DIR") {
        let target = std::path::Path::new(&target);
        fs::create_dir(target).unwrap();
        for name in ["sale.cfr", "ready.cfw", "paid.cfw"] {
            fs::copy(root.join(name), target.join(name)).unwrap();
        }
        let evidence = serde_json::json!({
            "testnet_only": true, "pin": pin, "preview": preview,
            "submission": paid, "repeat": second, "verified_receipt": receipt,
        });
        fs::write(
            target.join("demo.json"),
            serde_json::to_vec_pretty(&evidence).unwrap(),
        )
        .unwrap();
    }
    println!("confirmed {paid}");
}
