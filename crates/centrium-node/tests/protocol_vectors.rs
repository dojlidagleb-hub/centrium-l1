//! Public KAT shared verbatim with Android. No signing key is part of the corpus.
use centrium_crypto::AlgId;
use centrium_frontier::{Binding, Book, Operation, Path, Plan, derive_opening, transport::*};
use centrium_rpc::{WalletFile, build_mobile_registration, decode_hex, encode_hex};
use centrium_state::verify::{verify_create_account_pop, verify_hot_signature};
use centrium_types::{SignedTx, TxKind, create_account_pop_prehash};
use commonware_codec::{Copying, DecodeExt, Encode};
use serde_json::Value;

const CORPUS: &str = include_str!("../../../test-vectors/centrium_protocol_vectors.json");
fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    let raw = decode_hex(s).unwrap();
    assert_eq!(encode_hex(&raw), s);
    raw
}

#[test]
fn shared_plan_rows_every_wire_message_and_all_fragment_boundaries() {
    let v: Value = serde_json::from_str(CORPUS).unwrap();
    assert_eq!(v["version"], "Centrium Frontier v1");
    let plan = Plan::decode(&bytes(&v["plan"])).unwrap();
    assert_eq!(plan.encode(), bytes(&v["plan"]));
    assert_eq!(plan.id().as_slice(), bytes(&v["id"]));
    assert_eq!(plan.reserve(), v["reserve"].as_u64().unwrap());
    let cuts = v["liability"].as_array().unwrap();
    assert_eq!(cuts.len(), 4);
    for item in cuts {
        let source = u16::try_from(item["sources"].as_u64().unwrap()).unwrap();
        let q = plan.liability(source).unwrap();
        assert_eq!(item["inside"], q.inside);
        assert_eq!(item["recipients"], q.recipients);
        assert_eq!(item["total"], q.total);
    }
    assert_eq!(
        derive_opening(&plan.id(), &plan.id(), 0, 1)
            .unwrap()
            .as_slice(),
        bytes(&v["public_hmac_0_1"])
    );
    let mut book = Book::new(plan);
    for row in v["rows"].as_array().unwrap() {
        let binding = Binding::decode(&bytes(row)).unwrap();
        assert_eq!(binding.encode(), bytes(row));
        book.bind(binding).unwrap();
    }
    assert!(book.ready());
    let mut full = None;
    for hop in v["hops"].as_array().unwrap() {
        let to = hop["target"].as_u64().unwrap() as u8;
        assert_eq!(
            service_uuid(&book.plan().id(), to).as_slice(),
            bytes(&hop["service"])
        );
        let invoice = bytes(&hop["invoice"]);
        let payment = bytes(&hop["payment"]);
        let ack = bytes(&hop["ack"]);
        let route = Path::decode(&bytes(&hop["path"])).unwrap();
        assert_eq!(route.encode(), bytes(&hop["path"]));
        let challenge = verify_invoice(&book, to, &invoice).unwrap();
        assert_eq!(challenge.as_slice(), bytes(&hop["challenge"]));
        assert_eq!(
            verify_payment(&book, to, &invoice, &payment).unwrap(),
            route
        );
        assert_eq!(payment[20..payment.len() - 64], route.encode());
        verify_ack(&book, to, &payment, &ack).unwrap();
        assert_eq!(hop["fragmentation"].as_array().unwrap().len(), 4);
        for case in hop["fragmentation"].as_array().unwrap() {
            let mtu = case["mtu"].as_u64().unwrap() as usize;
            let frames = case["frames"]
                .as_array()
                .unwrap()
                .iter()
                .map(bytes)
                .collect::<Vec<_>>();
            assert_eq!(fragment(&payment, mtu).unwrap(), frames);
            let mut reader = Reassembler::default();
            let results = frames
                .iter()
                .filter_map(|f| reader.push(mtu, f).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(results, std::slice::from_ref(&payment));
        }
        full = Some(route);
    }
    assert_eq!(book.present(&full.unwrap()).unwrap().paid, 8);
    assert_eq!(book.locked(), 7_000_000_000);
    assert_eq!(book.refunded(), 5_000_000_000);
}

#[test]
fn shared_real_account_pop_and_hybrid_l1_transaction() {
    let v: Value = serde_json::from_str(CORPUS).unwrap();
    let plan = Plan::decode(&bytes(&v["plan"])).unwrap();
    let registration = bytes(&v["registration"]);
    let kind = TxKind::decode(Copying(registration.as_slice())).unwrap();
    assert_eq!(kind.encode().as_ref(), registration);
    let TxKind::CreateAccount { policy, pop } = &kind else {
        panic!("registration kind")
    };
    assert_eq!(policy.encode().as_ref(), bytes(&v["policy"]));
    assert_eq!(policy.account_id().0.as_slice(), bytes(&v["account"]));
    assert_eq!(policy.account_id().0, plan.sponsor());
    let pk = policy.hot.pk_hash().unwrap();
    assert_eq!(pk.as_slice(), bytes(&v["pk_hash"]));
    assert_eq!(
        create_account_pop_prehash(plan.chain(), policy)
            .unwrap()
            .as_slice(),
        bytes(&v["pop_prehash"])
    );
    verify_create_account_pop(plan.chain(), policy, pop).unwrap();
    let sponsor = WalletFile::generate_random().unwrap();
    let reg = v["registration"].as_str().unwrap();
    let (tx, target) = build_mobile_registration(&sponsor, reg, plan.chain(), 0, 1000).unwrap();
    assert_eq!(target, policy.account_id());
    assert_eq!(tx.tx.kind, kind);
    assert!(build_mobile_registration(&sponsor, reg, plan.chain() + 1, 0, 1000).is_err());
    let signed = SignedTx::decode_bytes(&bytes(&v["open_signed"])).unwrap();
    assert_eq!(signed.encode().as_ref(), bytes(&v["open_signed"]));
    assert_eq!(signed.tx.encode().as_ref(), bytes(&v["open_unsigned"]));
    assert_eq!(signed.tx.sender, target);
    assert_eq!(signed.tx.nonce, plan.nonce());
    assert_eq!(signed.tx.chain_id, plan.chain());
    assert_eq!(signed.tx.fee, 5000);
    assert_eq!(
        signed
            .tx
            .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk)
            .unwrap()
            .as_slice(),
        bytes(&v["open_prehash"])
    );
    verify_hot_signature(&policy.hot, &signed.tx, &signed.signature).unwrap();
    let TxKind::Frontier { payload } = &signed.tx.kind else {
        panic!("frontier kind")
    };
    assert_eq!(Operation::decode(payload).unwrap(), Operation::Open(plan));
}
