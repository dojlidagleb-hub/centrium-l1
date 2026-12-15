use centrium_frontier::{Binding, Book, Operation, Path, Plan, Vertex, transport::*};
use p256::ecdsa::SigningKey;
use proptest::prelude::*;

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).unwrap();
    bytes
}

struct Fixture {
    book: Book,
    keys: Vec<SigningKey>,
    secrets: Vec<[u8; 32]>,
}

fn fixture(adjacency: &[u16], amounts: &[u64]) -> Fixture {
    let v = adjacency
        .iter()
        .enumerate()
        .map(|(i, &outgoing)| Vertex {
            account: [i as u8; 32],
            weight: amounts[i] * 1_000_000_000,
            outgoing,
        })
        .collect();
    let mut book = Book::new(Plan::new(7, 42, 1234, v).unwrap());
    let mut keys = Vec::new();
    let mut secrets = Vec::new();
    for i in 0..adjacency.len() {
        let sk = SigningKey::from_slice(&random::<32>()).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let x = random::<32>();
        let binding = Binding::from_key(
            book.plan(),
            i as u8,
            point.as_bytes().try_into().unwrap(),
            &x,
        )
        .unwrap();
        book.bind(binding.clone()).unwrap();
        assert!(book.bind(binding).is_err());
        keys.push(sk);
        secrets.push(x);
    }
    Fixture {
        book,
        keys,
        secrets,
    }
}

fn route(f: &Fixture, vertices: &[u8]) -> Path {
    let mut path = None;
    let mut from = 0;
    for &to in vertices {
        path = Some(Path::issue(&f.book, path.as_ref(), to, &f.secrets[from]).unwrap());
        from = to as usize;
    }
    path.unwrap()
}

#[test]
fn cloned_forks_and_merges_never_repay_or_overdraw() {
    let f = fixture(&[6, 8, 8, 0], &[0, 9, 7, 4]);
    let paths = [
        route(&f, &[1]),
        route(&f, &[1, 3]),
        route(&f, &[2]),
        route(&f, &[2, 3]),
    ];
    let unit = 1_000_000_000;
    let mut b = f.book.clone();
    let first = b.present(&paths[1]).unwrap();
    assert_eq!(
        (first.paid, first.refund, b.locked()),
        (8, 5 * unit, 7 * unit)
    );
    let second = b.present(&paths[3]).unwrap();
    assert_eq!((second.paid, second.refund, b.locked()), (0, 7 * unit, 0));
    // All 4! presentation orders, with duplicates and disk round-trips.
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                if a == b || b == c || a == c {
                    continue;
                }
                let mut book = f.book.clone();
                let mut gross = 0;
                let mut refunds = 0;
                let mut paid = 0;
                for i in [a, b, c, 6 - a - b - c] {
                    let before = book.clone();
                    match book.present(&paths[i]) {
                        Ok(change) => {
                            assert_eq!(paid & change.paid, 0);
                            paid |= change.paid;
                            gross += book.plan().weight(change.paid);
                            refunds += change.refund;
                        }
                        Err(_) => assert_eq!(before, book),
                    }
                    assert!(book.present(&paths[i]).is_err());
                    book = Book::decode(&book.encode()).unwrap();
                    assert_eq!(gross + refunds + book.locked(), 16 * unit);
                }
                assert_eq!((book.forks(), gross, refunds), (1, 4 * unit, 12 * unit));
                assert_eq!(book.close().unwrap().released, 0);
                assert!(book.close().is_err());
                assert!(book.present(&paths[0]).is_err());
                assert_eq!(Book::decode(&book.encode()).unwrap(), book);
            }
        }
    }
}

#[test]
fn cloned_payer_cannot_displace_unforwarded_honest_terminal() {
    let f = fixture(&[6, 8, 8, 0], &[0, 9, 7, 4]);
    let mut b = f.book.clone();
    b.present(&route(&f, &[1])).unwrap();
    b.present(&route(&f, &[2, 3])).unwrap();
    assert_eq!(b.paid(), 8);
    assert_eq!(b.close().unwrap().paid, 2);
    assert_eq!(b.paid(), 10);
    assert_eq!(b.refunded(), 3_000_000_000);
    assert_eq!(b.locked(), 0);
}

#[test]
fn all_truncations_wrong_context_and_mutated_openings_are_rejected() {
    let f = fixture(&[2, 4, 0], &[0, 7, 4]);
    let path = route(&f, &[1, 2]);
    for wire in [
        path.encode(),
        f.book.plan().encode(),
        f.book.binding(0).unwrap().encode(),
    ] {
        for at in 0..wire.len() {
            if let Ok(Operation::Bind(b)) = Operation::decode(&wire[..at]) {
                // A shortened row can be valid only in a graph with smaller out-degree.
                assert!(b.validate(f.book.plan()).is_err());
            } else {
                assert!(Operation::decode(&wire[..at]).is_err());
            }
        }
        assert_eq!(Operation::decode(&wire).unwrap().encode(), wire);
    }
    let mut bytes = path.encode();
    for i in 0..bytes.len() * 8 {
        bytes[i / 8] ^= 1 << (i % 8);
        assert!(
            Path::decode(&bytes)
                .and_then(|p| p.verify(&f.book))
                .is_err()
        );
        bytes[i / 8] ^= 1 << (i % 8);
    }
    let mut wrong = Book::new(Plan::new(8, 42, 1234, f.book.plan().vertices().to_vec()).unwrap());
    assert!(wrong.bind(f.book.binding(0).unwrap().clone()).is_err());
    assert!(wrong.present(&path).is_err());
    assert!(Path::issue(&f.book, None, 2, &f.secrets[0]).is_err());
    assert!(Path::issue(&f.book, None, 1, &f.secrets[1]).is_err());
}

#[test]
fn ble_every_byte_interruption_crc_signature_nonce_and_replay() {
    let mut adjacency: Vec<_> = (1..12).map(|i| 1u16 << i).collect();
    adjacency.push(0);
    let mut weights = [1; 12];
    weights[0] = 0;
    let f = fixture(&adjacency, &weights);
    for (h, counts) in [(1, [13, 1, 1, 1]), (3, [19, 2, 1, 1]), (11, [40, 3, 3, 1])] {
        let path = route(&f, &(1..=h).collect::<Vec<_>>());
        let target = &f.keys[h as usize];
        let req = invoice(&f.book, h, random(), target).unwrap();
        let pay = payment(&f.book, &path, &req, &f.keys[h as usize - 1]).unwrap();
        let ack = acknowledgement(&pay, target).unwrap();
        assert_eq!(
            (req.len(), pay.len(), ack.len()),
            (117, 122 + 32 * h as usize, 100)
        );
        assert_eq!(verify_payment(&f.book, h, &req, &pay).unwrap(), path);
        verify_ack(&f.book, h, &pay, &ack).unwrap();
        let other = invoice(&f.book, h, random(), target).unwrap();
        assert!(verify_payment(&f.book, h, &other, &pay).is_err());
        for at in 0..req.len() {
            assert!(verify_invoice(&f.book, h, &req[..at]).is_err());
        }
        for at in 0..ack.len() {
            assert!(verify_ack(&f.book, h, &pay, &ack[..at]).is_err());
        }
        for at in 0..pay.len() {
            assert!(verify_payment(&f.book, h, &req, &pay[..at]).is_err());
            let mut corrupted = pay.clone();
            corrupted[at] ^= 1;
            assert!(verify_payment(&f.book, h, &req, &corrupted).is_err());
            assert!(verify_ack(&f.book, h, &corrupted, &ack).is_err());
        }
        for (mtu, n) in [23, 185, 247, 517].into_iter().zip(counts) {
            let frames = fragment(&pay, mtu).unwrap();
            assert_eq!(frames.len(), n);
            let mut rx = Reassembler::default();
            for (index, frame) in frames.iter().enumerate() {
                for at in 0..frame.len() {
                    for prefix in &frames[..index] {
                        assert!(rx.push(mtu, prefix).unwrap().is_none());
                    }
                    assert!(!matches!(rx.push(mtu, &frame[..at]), Ok(Some(_))));
                    rx.disconnect();
                    let mut done = None;
                    for retry in &frames {
                        done = rx.push(mtu, retry).unwrap();
                    }
                    assert_eq!(done.as_deref(), Some(pay.as_slice()));
                }
            }
            let mut damaged = frames.clone();
            damaged[0][HEADER] ^= 1;
            assert!(
                damaged
                    .iter()
                    .try_for_each(|frame| rx.push(mtu, frame).map(|_| ()))
                    .is_err()
            );
            if n > 1 {
                assert!(rx.push(mtu, &frames[1]).is_err());
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn bounded_codecs_accept_only_canonical_messages(
        raw in prop::collection::vec(any::<u8>(),0..1200),
        mtu in 0usize..650,
        tag in 0usize..4
    ) {
        let mut wire=[b"CFP1",b"CFB1",b"CFR1",b"CFS1"][tag].to_vec();
        wire.extend(&raw);
        if let Ok(op)=Operation::decode(&wire) {prop_assert_eq!(op.encode(),&wire[..]);}
        if let Ok(book)=Book::decode(&wire) {prop_assert_eq!(book.encode(),&wire[..]);}
        let mut rx=Reassembler::default();
        if let Ok(frames)=fragment(&raw,mtu) {
            let mut done=None;
            for frame in frames {done=rx.push(mtu,&frame).unwrap();}
            prop_assert_eq!(done.as_deref(),Some(raw.as_slice()));
        }
        let _=rx.push(mtu,&raw);
    }
}
