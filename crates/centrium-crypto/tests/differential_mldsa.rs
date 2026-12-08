use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use centrium_crypto::{MLDSA65_PK_LEN, MLDSA65_SIG_LEN};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, Signature as MlDsaSig, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

const DOMAIN: &[u8] = b"CENTRIUM-M1-DIFF-10000";
const SEED_COUNT: usize = 20;
const MSGS_PER_SEED: usize = 500;
const THREAD_COUNT: usize = 4;

fn derive_seed(seed_idx: usize) -> [u8; 32] {
    let digest: [u8; 64] = Sha512::new()
        .chain_update(DOMAIN)
        .chain_update(b":seed:")
        .chain_update((seed_idx as u64).to_le_bytes())
        .finalize()
        .into();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn derive_message(seed_idx: usize, msg_idx: usize) -> Vec<u8> {
    // Heavily exercise 64-byte M_pq payloads alongside edge lengths (0..=256).
    let len = if msg_idx == 0 {
        0
    } else if msg_idx.is_multiple_of(2) {
        64
    } else {
        (msg_idx * 37 + seed_idx * 13) % 257
    };

    let mut out = Vec::with_capacity(len);
    let mut block_idx = 0u32;
    while out.len() < len {
        let block: [u8; 64] = Sha512::new()
            .chain_update(DOMAIN)
            .chain_update(b":msg:")
            .chain_update((seed_idx as u64).to_le_bytes())
            .chain_update((msg_idx as u64).to_le_bytes())
            .chain_update(block_idx.to_le_bytes())
            .finalize()
            .into();
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        block_idx += 1;
    }
    out
}

fn mutate_message(msg: &[u8], idx: usize) -> Vec<u8> {
    if msg.is_empty() {
        vec![0x01]
    } else {
        let mut bad = msg.to_vec();
        let pos = idx % bad.len();
        bad[pos] ^= 1u8 << (idx % 8);
        bad
    }
}

fn assert_both_accept_and_reject_mutations(
    ml_vk: &VerifyingKey<MlDsa65>,
    aws_pk: &UnparsedPublicKey<&[u8]>,
    msg: &[u8],
    sig_bytes: &[u8],
    seed_idx: usize,
    msg_idx: usize,
) {
    assert_eq!(sig_bytes.len(), MLDSA65_SIG_LEN);

    let ml_sig = MlDsaSig::<MlDsa65>::try_from(sig_bytes).expect("ml-dsa decode signature");
    let ml_ok = ml_vk.verify_with_context(msg, &[], &ml_sig);
    let aws_ok = aws_pk.verify(msg, sig_bytes).is_ok();
    assert!(
        ml_ok && aws_ok,
        "valid signature disagreement at seed={seed_idx} msg={msg_idx}: ml_dsa={ml_ok} aws={aws_ok}"
    );

    // 1-bit signature mutation must be rejected by both implementations.
    let mut bad_sig = sig_bytes.to_vec();
    let sig_pos = (seed_idx * 131 + msg_idx * 17) % bad_sig.len();
    bad_sig[sig_pos] ^= 1u8 << (msg_idx % 8);

    let ml_bad_sig = MlDsaSig::<MlDsa65>::try_from(bad_sig.as_slice())
        .is_ok_and(|s| ml_vk.verify_with_context(msg, &[], &s));
    let aws_bad_sig = aws_pk.verify(msg, &bad_sig).is_ok();
    assert!(
        !ml_bad_sig && !aws_bad_sig,
        "mutated sig disagreement at seed={seed_idx} msg={msg_idx}: ml_dsa={ml_bad_sig} aws={aws_bad_sig}"
    );

    // 1-bit message mutation must be rejected by both implementations.
    let bad_msg = mutate_message(msg, msg_idx);
    let ml_bad_msg = ml_vk.verify_with_context(&bad_msg, &[], &ml_sig);
    let aws_bad_msg = aws_pk.verify(&bad_msg, sig_bytes).is_ok();
    assert!(
        !ml_bad_msg && !aws_bad_msg,
        "mutated msg disagreement at seed={seed_idx} msg={msg_idx}: ml_dsa={ml_bad_msg} aws={aws_bad_msg}"
    );
}

#[test]
fn differential_10000_messages_ml_dsa_vs_aws_lc_rs() {
    let total_checked = AtomicUsize::new(0);
    let seeds_per_thread = SEED_COUNT / THREAD_COUNT;
    assert_eq!(seeds_per_thread * THREAD_COUNT, SEED_COUNT);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(THREAD_COUNT);
        for worker in 0..THREAD_COUNT {
            let counter = &total_checked;
            let handle = std::thread::Builder::new()
                .name(format!("diff-mldsa-{worker}"))
                .stack_size(4 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    let start_seed = worker * seeds_per_thread;
                    let end_seed = start_seed + seeds_per_thread;
                    let mut aws_sig_buf = vec![0u8; MLDSA65_SIG_LEN];
                    let mut rng = getrandom::SysRng;

                    for seed_idx in start_seed..end_seed {
                        let seed_bytes = derive_seed(seed_idx);
                        let seed: Seed = seed_bytes.into();

                        let ml_sk = SigningKey::<MlDsa65>::from_seed(&seed);
                        let ml_pk_enc: EncodedVerifyingKey<MlDsa65> =
                            ml_sk.expanded_key().verifying_key().encode();
                        let ml_vk = VerifyingKey::<MlDsa65>::decode(&ml_pk_enc);

                        let aws_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed_bytes)
                            .expect("aws-lc-rs from_seed");
                        let aws_pk_bytes = aws_kp.public_key().as_ref();
                        assert_eq!(aws_pk_bytes.len(), MLDSA65_PK_LEN);
                        assert_eq!(
                            ml_pk_enc.as_slice(),
                            aws_pk_bytes,
                            "public key mismatch at seed {seed_idx}"
                        );

                        let aws_pk = UnparsedPublicKey::new(&ML_DSA_65, aws_pk_bytes);

                        for msg_idx in 0..MSGS_PER_SEED {
                            let msg = derive_message(seed_idx, msg_idx);
                            if msg_idx < MSGS_PER_SEED / 2 {
                                // First 5,000 messages: signed by ml-dsa (alternating deterministic/hedged).
                                let sig = if msg_idx.is_multiple_of(2) {
                                    ml_sk
                                        .expanded_key()
                                        .sign_deterministic(&msg, &[])
                                        .expect("ml-dsa deterministic sign")
                                } else {
                                    ml_sk
                                        .expanded_key()
                                        .sign_randomized(&msg, &[], &mut rng)
                                        .expect("ml-dsa hedged sign")
                                };
                                let sig_enc = sig.encode();
                                assert_both_accept_and_reject_mutations(
                                    &ml_vk,
                                    &aws_pk,
                                    &msg,
                                    sig_enc.as_slice(),
                                    seed_idx,
                                    msg_idx,
                                );
                            } else {
                                // Remaining 5,000 messages: signed by aws-lc-rs.
                                let written =
                                    aws_kp.sign(&msg, &mut aws_sig_buf).expect("aws-lc-rs sign");
                                assert_eq!(written, MLDSA65_SIG_LEN);
                                assert_both_accept_and_reject_mutations(
                                    &ml_vk,
                                    &aws_pk,
                                    &msg,
                                    &aws_sig_buf,
                                    seed_idx,
                                    msg_idx,
                                );
                            }
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
                .expect("spawn diff worker");
            handles.push(handle);
        }
        for handle in handles {
            handle.join().expect("diff worker panicked");
        }
    });

    assert_eq!(total_checked.load(Ordering::Relaxed), 10_000);
}
