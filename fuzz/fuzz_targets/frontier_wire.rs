#![no_main]
//! Mutate public KAT bytes only. No private signing keys, network or filesystem access.
use centrium_frontier::{Binding, Book, Operation, Plan, transport::*};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;
use std::sync::OnceLock;

struct Reference {
    book: Book,
    packets: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn reference() -> &'static Reference {
    static REF: OnceLock<Reference> = OnceLock::new();
    REF.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!(
            "../../test-vectors/centrium_protocol_vectors.json"
        ))
        .unwrap();
        let mut book = Book::new(Plan::decode(&hex(&v["plan"])).unwrap());
        for row in v["rows"].as_array().unwrap() {
            book.bind(Binding::decode(&hex(row)).unwrap()).unwrap();
        }
        let packets = v["hops"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| {
                (
                    h["target"].as_u64().unwrap() as u8,
                    hex(&h["invoice"]),
                    hex(&h["payment"]),
                )
            })
            .collect();
        Reference { book, packets }
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 6144 {
        return;
    }
    if let Ok(op) = Operation::decode(data) {
        assert_eq!(op.encode(), data);
        if let Operation::Present(path) = op {
            let mut active = reference().book.clone();
            let before = active.clone();
            if let Ok(change) = active.present(&path) {
                assert_eq!(
                    active.locked() + change.refund + active.plan().weight(change.paid),
                    before.locked()
                );
                assert!(active.present(&path).is_err());
                assert_eq!(Book::decode(&active.encode()).unwrap(), active);
            } else {
                assert_eq!(active, before);
            }
        }
    }
    if let Ok(mut book) = Book::decode(data) {
        assert_eq!(book.encode(), data);
        if !book.closed() {
            assert_eq!(
                Book::stored_liability(data).unwrap(),
                (book.plan().sponsor(), book.locked())
            );
            let remaining = book.locked();
            let ch = book.close().unwrap();
            assert_eq!(ch.refund + book.plan().weight(ch.paid), remaining);
        }
        assert!(book.close().is_err());
    }
    let mut reader = Reassembler::default();
    let _ = reader.push(517, data);
    reader.disconnect();
    if let Some(size) = data.first() {
        let mtu = 23 + usize::from(*size);
        let width = (mtu - 3).min(512);
        for f in data.chunks(width) {
            if let Ok(Some(out)) = reader.push(mtu, f) {
                assert!((MIN_PAYMENT..=MAX_PAYMENT).contains(&out.len()));
            }
        }
    }
    let corpus = reference();
    for (to, inv, pay) in &corpus.packets {
        match data.get(..4) {
            Some(b"CFI1") => {
                let _ = verify_invoice(&corpus.book, *to, data);
            }
            Some(b"CFA1") => {
                let _ = verify_ack(&corpus.book, *to, pay, data);
            }
            Some(b"CFM1") => {
                if let Ok(path) = verify_payment(&corpus.book, *to, inv, data) {
                    assert_eq!(path.encode(), data[20..data.len() - 64]);
                    assert_eq!(path.last(), *to);
                }
            }
            _ => {}
        }
    }
});
