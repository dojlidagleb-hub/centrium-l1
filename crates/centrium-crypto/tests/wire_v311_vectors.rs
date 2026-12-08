use std::path::PathBuf;

use aws_lc_rs::signature::{ML_DSA_65, UnparsedPublicKey};
use centrium_crypto::{
    AlgId, ChainedSignature, DomainTag, HybridKeypair, HybridPublicKey, SlhKeypair, SlhPublicKey,
    SlhSignature, chain_pq_digest, pk_hash_hybrid, pk_hash_slh, prehash,
    validate_ed25519_registration_key, verify_chained, verify_slh,
};
use serde::Deserialize;

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let pair = std::str::from_utf8(&b[i..i + 2]).expect("ascii");
        out.push(u8::from_str_radix(pair, 16).expect("hex"));
    }
    out
}

#[derive(Deserialize)]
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

#[derive(Deserialize)]
struct ChainedVector {
    name: String,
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

#[derive(Deserialize)]
struct SlhVector {
    name: String,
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

#[derive(Deserialize)]
struct WireV311Bundle {
    spec_version: String,
    mldsa_ctx: String,
    sizes: WireSizes,
    chained_vectors: Vec<ChainedVector>,
    slh_vectors: Vec<SlhVector>,
    rejected_registration_ed25519_pks: Vec<String>,
}

#[test]
fn wire_v311_android_vectors_verify_and_roundtrip() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/centrium_wire_v311.json");
    let raw = std::fs::read(&path).expect("read centrium_wire_v311.json");
    let bundle: WireV311Bundle = serde_json::from_slice(&raw).expect("parse bundle");

    assert_eq!(bundle.spec_version, "CENTRIUM-V3.1.1");
    assert_eq!(bundle.mldsa_ctx, "");
    assert_eq!(bundle.sizes.ed25519_pk, 32);
    assert_eq!(bundle.sizes.ed25519_sig, 64);
    assert_eq!(bundle.sizes.mldsa65_pk, 1952);
    assert_eq!(bundle.sizes.mldsa65_sig, 3309);
    assert_eq!(bundle.sizes.chained_sig, 3373);
    assert_eq!(bundle.sizes.slh_sha2_192s_pk, 48);
    assert_eq!(bundle.sizes.slh_sha2_192s_sig, 16_224);
    assert_eq!(bundle.sizes.pk_hash, 32);
    assert_eq!(bundle.sizes.prehash, 64);
    assert_eq!(bundle.chained_vectors.len(), 4);
    assert_eq!(bundle.slh_vectors.len(), 1);
    assert_eq!(bundle.rejected_registration_ed25519_pks.len(), 13);

    for v in &bundle.chained_vectors {
        let ed_seed: [u8; 32] = decode_hex(&v.ed_seed_hex).try_into().expect("ed_seed");
        let mldsa_seed: [u8; 32] = decode_hex(&v.mldsa_seed_hex)
            .try_into()
            .expect("mldsa_seed");
        let pk_ed: [u8; 32] = decode_hex(&v.pk_ed_hex).try_into().expect("pk_ed");
        let pk_mldsa = decode_hex(&v.pk_mldsa_hex);
        let pk_hash: [u8; 32] = decode_hex(&v.pk_hash_hex).try_into().expect("pk_hash");
        let payload = decode_hex(&v.payload_hex);
        let m_prime: [u8; 64] = decode_hex(&v.m_prime_hex).try_into().expect("m_prime");
        let m_pq: [u8; 64] = decode_hex(&v.m_pq_hex).try_into().expect("m_pq");
        let sig_ed: [u8; 64] = decode_hex(&v.sig_ed_hex).try_into().expect("sig_ed");
        let sig_pq = decode_hex(&v.sig_pq_hex);
        let chained_bytes = decode_hex(&v.chained_sig_hex);

        assert_eq!(pk_hash_hybrid(&pk_ed, &pk_mldsa).expect("pk_hash"), pk_hash);
        let domain = DomainTag::try_from(v.domain_tag).expect("domain_tag");
        let alg = AlgId::try_from(v.alg_id).expect("alg_id");
        assert_eq!(
            prehash(domain, v.chain_id, alg, &pk_hash, &payload).expect("prehash"),
            m_prime
        );
        assert_eq!(chain_pq_digest(&m_prime, &sig_ed), m_pq);

        let pk = HybridPublicKey::new(pk_ed, pk_mldsa.clone()).expect("pk");
        let sig = ChainedSignature::from_bytes(&chained_bytes).expect("sig");
        assert_eq!(sig.sig_ed(), &sig_ed);
        assert_eq!(sig.sig_pq(), sig_pq.as_slice());

        verify_chained(&pk, &m_prime, &sig).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        UnparsedPublicKey::new(&ML_DSA_65, &pk_mldsa)
            .verify(&m_pq, &sig_pq)
            .expect("aws-lc-rs verifies vector ML-DSA-65 signature");

        let kp = HybridKeypair::from_seeds(ed_seed, mldsa_seed).expect("from_seeds");
        assert_eq!(kp.public_key(), &pk);
        assert_eq!(
            kp.sign_chained_deterministic(&m_prime).expect("det sign"),
            sig
        );

        let mut flipped = m_prime;
        flipped[0] ^= 0x01;
        assert!(verify_chained(&pk, &flipped, &sig).is_err());
    }

    for v in &bundle.slh_vectors {
        let sk_seed: [u8; 24] = decode_hex(&v.sk_seed_hex).try_into().expect("sk_seed");
        let sk_prf: [u8; 24] = decode_hex(&v.sk_prf_hex).try_into().expect("sk_prf");
        let pk_seed: [u8; 24] = decode_hex(&v.pk_seed_hex).try_into().expect("pk_seed");
        let pk_slh = decode_hex(&v.pk_slh_hex);
        let pk_hash: [u8; 32] = decode_hex(&v.pk_hash_hex).try_into().expect("pk_hash");
        let payload = decode_hex(&v.payload_hex);
        let m_prime: [u8; 64] = decode_hex(&v.m_prime_hex).try_into().expect("m_prime");
        let sig_bytes = decode_hex(&v.sig_slh_hex);

        assert_eq!(pk_hash_slh(&pk_slh).expect("pk_hash"), pk_hash);
        let domain = DomainTag::try_from(v.domain_tag).expect("domain_tag");
        let alg = AlgId::try_from(v.alg_id).expect("alg_id");
        assert_eq!(
            prehash(domain, v.chain_id, alg, &pk_hash, &payload).expect("prehash"),
            m_prime
        );

        let pk = SlhPublicKey::from_bytes(&pk_slh).expect("slh pk");
        let sig = SlhSignature::from_bytes(&sig_bytes).expect("slh sig");
        verify_slh(&pk, &m_prime, &sig).unwrap_or_else(|e| panic!("{}: {e}", v.name));

        let kp = SlhKeypair::from_seeds(sk_seed, sk_prf, pk_seed).expect("slh from_seeds");
        assert_eq!(kp.public_key(), &pk);
        assert_eq!(kp.sign_deterministic(&m_prime).expect("slh det sign"), sig);

        let mut flipped = m_prime;
        flipped[63] ^= 0x80;
        assert!(verify_slh(&pk, &flipped, &sig).is_err());
    }

    for pk_hex in &bundle.rejected_registration_ed25519_pks {
        let pk: [u8; 32] = decode_hex(pk_hex).try_into().expect("32-byte ed pk");
        assert!(
            validate_ed25519_registration_key(&pk).is_err(),
            "rejected key {pk_hex} unexpectedly passed"
        );
    }
}
