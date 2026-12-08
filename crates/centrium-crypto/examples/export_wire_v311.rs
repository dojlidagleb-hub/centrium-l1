#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write as _;
use std::path::PathBuf;

use centrium_crypto::{
    AlgId, CHAINED_SIG_LEN, DomainTag, ED25519_PK_LEN, ED25519_SIG_LEN, HybridKeypair,
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN, PK_HASH_LEN, SLH_PK_LEN, SLH_SIG_LEN, SlhKeypair,
    chain_pq_digest, prehash,
};
use serde::Serialize;

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Serialize)]
struct WireSizes {
    ed25519_pk: usize,
    ed25519_sig: usize,
    mldsa65_pk: usize,
    mldsa65_sig: usize,
    chained_sig: usize,
    slh_sha2_192s_pk: usize,
    slh_sha2_192s_sig: usize,
    pk_hash: usize,
    prehash: usize,
}

#[derive(Serialize)]
struct ChainedVector {
    name: &'static str,
    ed_seed_hex: String,
    mldsa_seed_hex: String,
    pk_ed_hex: String,
    pk_mldsa_hex: String,
    pk_hash_hex: String,
    domain_tag: u8,
    chain_id: u64,
    alg_id: u8,
    payload_hex: String,
    m_prime_hex: String,
    m_pq_hex: String,
    sig_ed_hex: String,
    sig_pq_hex: String,
    chained_sig_hex: String,
}

#[derive(Serialize)]
struct SlhVector {
    name: &'static str,
    sk_seed_hex: String,
    sk_prf_hex: String,
    pk_seed_hex: String,
    pk_slh_hex: String,
    pk_hash_hex: String,
    domain_tag: u8,
    chain_id: u64,
    alg_id: u8,
    payload_hex: String,
    m_prime_hex: String,
    sig_slh_hex: String,
}

#[derive(Serialize)]
struct WireV311Bundle {
    spec_version: &'static str,
    mldsa_ctx: &'static str,
    sizes: WireSizes,
    chained_vectors: Vec<ChainedVector>,
    slh_vectors: Vec<SlhVector>,
    rejected_registration_ed25519_pks: Vec<String>,
}

fn rejected_ed25519_points() -> Vec<String> {
    let raw: [[u8; 32]; 13] = [
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [0; 32],
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0x80,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0x7a,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x05,
        ],
        [
            0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef,
            0x98, 0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88,
            0x6d, 0x53, 0xfc, 0x85,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
    ];
    raw.iter().map(|pt| encode_hex(pt)).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cases: [(&str, DomainTag, u64, u8, &[u8]); 4] = [
        ("tx_v311", DomainTag::Tx, 1, 0x11, b"centrium-tx-v311-kat"),
        (
            "bft_vote_v311",
            DomainTag::BftVote,
            1,
            0x22,
            b"centrium-vote-view-42",
        ),
        (
            "checkpoint_v311",
            DomainTag::Checkpoint,
            1,
            0x33,
            b"centrium-checkpoint-3600",
        ),
        (
            "block_v311",
            DomainTag::Block,
            777,
            0x44,
            b"centrium-block-height-100",
        ),
    ];

    let mut chained_vectors = Vec::with_capacity(cases.len());
    for (name, domain, chain_id, seed_tag, payload) in cases {
        let ed_seed = [seed_tag; 32];
        let mldsa_seed = [seed_tag.wrapping_add(1); 32];
        let kp = HybridKeypair::from_seeds(ed_seed, mldsa_seed)?;
        let pk_hash = kp.public_key().pk_hash()?;
        let m_prime = prehash(
            domain,
            chain_id,
            AlgId::HybridEd25519MlDsa65,
            &pk_hash,
            payload,
        )?;
        let sig = kp.sign_chained_deterministic(&m_prime)?;
        let m_pq = chain_pq_digest(&m_prime, sig.sig_ed());

        chained_vectors.push(ChainedVector {
            name,
            ed_seed_hex: encode_hex(&ed_seed),
            mldsa_seed_hex: encode_hex(&mldsa_seed),
            pk_ed_hex: encode_hex(kp.public_key().pk_ed()),
            pk_mldsa_hex: encode_hex(kp.public_key().pk_mldsa()),
            pk_hash_hex: encode_hex(&pk_hash),
            domain_tag: domain.as_u8(),
            chain_id,
            alg_id: AlgId::HybridEd25519MlDsa65.as_u8(),
            payload_hex: encode_hex(payload),
            m_prime_hex: encode_hex(&m_prime),
            m_pq_hex: encode_hex(&m_pq),
            sig_ed_hex: encode_hex(sig.sig_ed()),
            sig_pq_hex: encode_hex(sig.sig_pq()),
            chained_sig_hex: encode_hex(&sig.to_bytes()),
        });
    }

    let sk_seed = [0xA1u8; 24];
    let sk_prf = [0xB2u8; 24];
    let pk_seed = [0xC3u8; 24];
    let slh_kp = SlhKeypair::from_seeds(sk_seed, sk_prf, pk_seed)?;
    let slh_pk_hash = slh_kp.public_key().pk_hash()?;
    let slh_payload = b"centrium-slh-checkpoint-epoch-1";
    let slh_m_prime = prehash(
        DomainTag::Checkpoint,
        1,
        AlgId::SlhDsaSha2_192s,
        &slh_pk_hash,
        slh_payload,
    )?;
    let slh_sig = slh_kp.sign_deterministic(&slh_m_prime)?;

    let bundle = WireV311Bundle {
        spec_version: "CENTRIUM-V3.1.1",
        mldsa_ctx: "",
        sizes: WireSizes {
            ed25519_pk: ED25519_PK_LEN,
            ed25519_sig: ED25519_SIG_LEN,
            mldsa65_pk: MLDSA65_PK_LEN,
            mldsa65_sig: MLDSA65_SIG_LEN,
            chained_sig: CHAINED_SIG_LEN,
            slh_sha2_192s_pk: SLH_PK_LEN,
            slh_sha2_192s_sig: SLH_SIG_LEN,
            pk_hash: PK_HASH_LEN,
            prehash: 64,
        },
        chained_vectors,
        slh_vectors: vec![SlhVector {
            name: "slh_checkpoint_v311",
            sk_seed_hex: encode_hex(&sk_seed),
            sk_prf_hex: encode_hex(&sk_prf),
            pk_seed_hex: encode_hex(&pk_seed),
            pk_slh_hex: encode_hex(slh_kp.public_key().as_bytes()),
            pk_hash_hex: encode_hex(&slh_pk_hash),
            domain_tag: DomainTag::Checkpoint.as_u8(),
            chain_id: 1,
            alg_id: AlgId::SlhDsaSha2_192s.as_u8(),
            payload_hex: encode_hex(slh_payload),
            m_prime_hex: encode_hex(&slh_m_prime),
            sig_slh_hex: encode_hex(slh_sig.as_bytes()),
        }],
        rejected_registration_ed25519_pks: rejected_ed25519_points(),
    };

    let out_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/centrium_wire_v311.json");
    let mut json = serde_json::to_string_pretty(&bundle)?;
    json.push('\n');
    std::fs::write(&out_path, json)?;
    println!("Wrote {}", out_path.display());
    Ok(())
}
