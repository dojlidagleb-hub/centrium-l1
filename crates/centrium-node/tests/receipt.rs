use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/cfw1");

fn run(file: &Path, pin: &str, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_centrium-node"))
        .args(["verify-receipt", "--proof"])
        .arg(file)
        .args(["--pin", pin])
        .args(flags)
        .output()
        .expect("CLI")
}

#[test]
fn portable_snapshots_and_credit_ids_match_live_networks() {
    let data: Value = serde_json::from_str(include_str!("../../../test-vectors/cfw1/vectors.json"))
        .expect("vectors");
    for (name, item) in data.as_object().expect("map") {
        let file = Path::new(VECTORS).join(format!("{name}.cfw"));
        let pin = item["pin"].as_str().expect("pin");
        let result = run(&file, pin, &[]);
        assert!(result.status.success(), "{:?}", result.stderr);
        let got: Value = serde_json::from_slice(&result.stdout).expect("result");
        assert_eq!(got, item["expected"]);
        assert!(!run(&file, pin, &["--min-height", "200"]).status.success());
        assert!(!run(&file, &"00".repeat(32), &[]).status.success());
    }
    assert_eq!(
        data["block101"]["expected"]["credits"],
        data["block103"]["expected"]["credits"]
    );
    assert_ne!(
        data["block101"]["expected"]["block"],
        data["block103"]["expected"]["block"]
    );
}

#[test]
fn order_checks_reject_unpaid_wrong_amount_other_slot_and_mutation() {
    let data: Value = serde_json::from_str(include_str!("../../../test-vectors/cfw1/vectors.json"))
        .expect("vectors");
    let entry = &data["receipt"];
    let pin = entry["pin"].as_str().expect("pin");
    let name = Path::new(VECTORS).join("receipt.cfw");
    let expected = &entry["expected"];
    let mut flags = [
        "--plan",
        expected["plan"].as_str().expect("id"),
        "--recipient",
        expected["credits"][1]["account"]
            .as_str()
            .expect("recipient"),
        "--amount",
        "4000000000",
    ];
    let result = run(&name, pin, &flags);
    assert!(result.status.success());
    let got: Value = serde_json::from_slice(&result.stdout).expect("invoice");
    assert_eq!(
        got["matched_credit_id"],
        expected["credits"][1]["credit_id"]
    );
    assert!(
        !run(&Path::new(VECTORS).join("ready.cfw"), pin, &flags)
            .status
            .success()
    );
    assert!(!run(&name, pin, &flags[..4]).status.success());
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("mutated.cfw");
    let raw = std::fs::read(&name).expect("file");
    let vote_count = 13 + 4 * 1984 + 144 + 16;
    for offset in [
        0,
        11,
        13,
        vote_count - 112,
        vote_count - 1,
        vote_count,
        vote_count + 2,
        vote_count + 66,
        vote_count + 3 + 3374 * 3 + 11,
        raw.len() - 1,
    ] {
        let mut invalid = raw.clone();
        invalid[offset] ^= 1;
        std::fs::write(&path, invalid).expect("save mutation");
        assert!(!run(&path, pin, &flags).status.success());
    }
    flags[5] = "4000000001";
    assert!(!run(&name, pin, &flags).status.success());
    flags[5] = "4000000000";
    flags[3] = expected["credits"][0]["account"].as_str().expect("other");
    assert!(!run(&name, pin, &flags).status.success());
}
