//! Generate a new *public* interoperability transcript with ephemeral keys.
//! Not run by CI. Review intentional protocol changes before replacing the KAT.
use centrium_crypto::AlgId;
use centrium_frontier::{
    Binding, Book, Operation, Path, Plan, Vertex, derive_opening, transport::*,
};
use centrium_rpc::{WalletFile, build_create_account_tx, build_frontier_tx, encode_hex};
use centrium_types::{ONE_CRX, create_account_pop_prehash};
use commonware_codec::Encode;
use p256::ecdsa::SigningKey;
use serde_json::json;

fn random<const N: usize>() -> [u8; N] {
    let mut x = [0; N];
    getrandom::fill(&mut x).unwrap();
    x
}

fn main() {
    let chain = 0x0102_0304;
    let owner = WalletFile::generate_random().unwrap();
    let policy = owner.policy().unwrap();
    let sponsor = WalletFile::generate_random().unwrap();
    let registration = build_create_account_tx(&sponsor, &owner, chain, 0, 1000).unwrap();
    let plan = Plan::new(
        chain,
        42,
        4567,
        (0..4)
            .map(|i| Vertex {
                account: if i == 0 {
                    policy.account_id().0
                } else {
                    random()
                },
                weight: [0, 9, 7, 4][i] * ONE_CRX,
                outgoing: [6, 8, 8, 0][i],
            })
            .collect(),
    )
    .unwrap();
    let mut book = Book::new(plan.clone());
    let keys: [SigningKey; 4] =
        std::array::from_fn(|_| SigningKey::from_slice(&random::<32>()).unwrap());
    let secrets: [[u8; 32]; 4] = std::array::from_fn(|_| random());
    let rows = (0..4)
        .map(|i| {
            let b = Binding::from_key(&plan, i as u8, &keys[i], &secrets[i]).unwrap();
            book.bind(b.clone()).unwrap();
            encode_hex(&b.encode())
        })
        .collect::<Vec<_>>();
    let mut messages = Vec::new();
    let mut prefix = None;
    for (from, to) in [(0, 1), (1, 3)] {
        let route = Path::issue(&book, prefix.as_ref(), to, &secrets[from]).unwrap();
        let challenge = random();
        let ask = invoice(&book, to, challenge, &keys[to as usize]).unwrap();
        let send = payment(&book, &route, &ask, &keys[from]).unwrap();
        let ack = acknowledgement(&send, &keys[to as usize]).unwrap();
        let frames = [23,185,247,517].map(|mtu| json!({
            "mtu":mtu, "frames":fragment(&send,mtu).unwrap().iter().map(|x|encode_hex(x)).collect::<Vec<_>>()
        }));
        messages.push(json!({
            "service":encode_hex(&service_uuid(&plan.id(),to)), "target":to, "challenge":encode_hex(&challenge), "path":encode_hex(&route.encode()),
            "invoice":encode_hex(&ask), "payment":encode_hex(&send), "ack":encode_hex(&ack),
            "fragmentation":frames,
        }));
        prefix = Some(route);
    }
    let signed = build_frontier_tx(
        &owner,
        &Operation::Open(plan.clone()),
        chain,
        plan.nonce(),
        5000,
    )
    .unwrap();
    let hash = policy.hot.pk_hash().unwrap();
    let kat = json!({
        "version": "Centrium Frontier v1",
        "plan":encode_hex(&plan.encode()), "id":encode_hex(&plan.id()), "reserve":plan.reserve(),
        "rows":rows, "hops":messages,
        // A separate primitive KAT uses the PUBLIC plan id as its input key.
        "public_hmac_0_1":encode_hex(&derive_opening(&plan.id(),&plan.id(),0,1).unwrap()),
        "policy":encode_hex(&policy.encode()), "account":encode_hex(&policy.account_id().0),
        "pk_hash":encode_hex(&hash), "registration":encode_hex(&registration.tx.kind.encode()),
        "pop_prehash":encode_hex(&create_account_pop_prehash(chain,&policy).unwrap()),
        "open_unsigned":encode_hex(&signed.tx.encode()),
        "open_prehash":encode_hex(&signed.tx.signing_prehash(AlgId::HybridEd25519MlDsa65,&hash).unwrap()),
        "open_signed":encode_hex(&signed.encode()),
    });
    println!("{}", serde_json::to_string_pretty(&kat).unwrap());
}
