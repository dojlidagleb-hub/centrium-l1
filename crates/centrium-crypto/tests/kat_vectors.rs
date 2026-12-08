use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use getrandom::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{
    EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair as MlDsaKeypair,
    MlDsa65, Seed, Signature as MlDsaSig, SigningKey, VerifyingKey,
};
use serde::Deserialize;

fn testvectors_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors")
}

fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {}", s.len());
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).expect("ascii hex");
        let val = u8::from_str_radix(pair, 16).expect("valid hex byte");
        out.push(val);
    }
    out
}

fn load_json<T: for<'de> Deserialize<'de>>(rel_path: &str) -> T {
    let path = testvectors_root().join(rel_path);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

struct FixedRng([u8; 32]);

impl TryRng for FixedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3],
        ]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.0[..8]);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(dst.len(), 32);
        dst.copy_from_slice(&self.0);
        Ok(())
    }
}

impl TryCryptoRng for FixedRng {}

#[derive(Deserialize)]
struct AcvpPrompt<G> {
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct AcvpExpected<G> {
    #[serde(rename = "testGroups")]
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
struct KeyGenPromptGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    tests: Vec<KeyGenPromptTest>,
}

#[derive(Deserialize)]
struct KeyGenPromptTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    seed: String,
}

#[derive(Deserialize)]
struct KeyGenExpectedGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    tests: Vec<KeyGenExpectedTest>,
}

#[derive(Deserialize)]
struct KeyGenExpectedTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    pk: String,
    sk: String,
}

#[derive(Deserialize)]
struct SigVerPromptGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(default, rename = "preHash")]
    pre_hash: Option<String>,
    #[serde(default, rename = "externalMu")]
    external_mu: Option<bool>,
    tests: Vec<SigVerPromptTest>,
}

#[derive(Deserialize)]
struct SigVerPromptTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    pk: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    context: Option<String>,
    signature: String,
}

#[derive(Deserialize)]
struct SigVerExpectedGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    tests: Vec<SigVerExpectedTest>,
}

#[derive(Deserialize)]
struct SigVerExpectedTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "testPassed")]
    test_passed: bool,
}

#[derive(Deserialize)]
struct SigGenPromptGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    deterministic: bool,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(default, rename = "preHash")]
    pre_hash: Option<String>,
    #[serde(default, rename = "externalMu")]
    external_mu: Option<bool>,
    tests: Vec<SigGenPromptTest>,
}

#[derive(Deserialize)]
struct SigGenPromptTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    sk: String,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
}

#[derive(Deserialize)]
struct SigGenExpectedGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    tests: Vec<SigGenExpectedTest>,
}

#[derive(Deserialize)]
struct SigGenExpectedTest {
    #[serde(rename = "tcId")]
    tc_id: u64,
    signature: String,
}

#[derive(Deserialize)]
struct WycheproofFile<G> {
    #[serde(rename = "testGroups")]
    groups: Vec<G>,
}

#[derive(Deserialize)]
struct WycheVerifyGroup {
    #[serde(rename = "publicKey")]
    public_key: String,
    tests: Vec<WycheVerifyTest>,
}

#[derive(Deserialize)]
struct WycheVerifyTest {
    #[serde(rename = "tcId")]
    tc_id: usize,
    comment: String,
    msg: String,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: String,
}

#[derive(Deserialize)]
struct WycheSignGroup {
    #[serde(default, rename = "privateSeed")]
    private_seed: String,
    tests: Vec<WycheSignTest>,
}

#[derive(Deserialize)]
struct WycheSignTest {
    #[serde(rename = "tcId")]
    tc_id: usize,
    comment: String,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    mu: String,
    #[serde(default)]
    ctx: String,
    #[serde(default)]
    rnd: String,
    #[serde(default)]
    sig: String,
    result: String,
}

#[test]
#[allow(deprecated)]
fn nist_acvp_mldsa65_keygen() {
    let prompt: AcvpPrompt<KeyGenPromptGroup> =
        load_json("nist_acvp/ML-DSA-keyGen-FIPS204/prompt.json");
    let expected: AcvpExpected<KeyGenExpectedGroup> =
        load_json("nist_acvp/ML-DSA-keyGen-FIPS204/expectedResults.json");

    let mut exp_map: HashMap<(u64, u64), KeyGenExpectedTest> = HashMap::new();
    for g in expected.test_groups {
        for t in g.tests {
            exp_map.insert((g.tg_id, t.tc_id), t);
        }
    }

    let mut checked = 0usize;
    for group in prompt.test_groups {
        if group.parameter_set != "ML-DSA-65" {
            continue;
        }
        for test in group.tests {
            let exp = exp_map
                .get(&(group.tg_id, test.tc_id))
                .expect("matching expected keygen result");
            let seed_bytes = decode_hex(&test.seed);
            let seed: Seed = seed_bytes.as_slice().try_into().expect("32-byte seed");

            let kp = SigningKey::<MlDsa65>::from_seed(&seed);
            let exp_pk = decode_hex(&exp.pk);
            let exp_sk = decode_hex(&exp.sk);
            assert_eq!(kp.verifying_key().encode().as_slice(), exp_pk.as_slice());
            assert_eq!(
                kp.expanded_key().to_expanded().as_slice(),
                exp_sk.as_slice()
            );

            // Cross-check key generation with aws-lc-rs.
            let aws_kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed_bytes)
                .expect("aws-lc-rs from_seed");
            assert_eq!(aws_kp.public_key().as_ref(), exp_pk.as_slice());

            checked += 1;
        }
    }
    assert_eq!(checked, 25);
}

#[test]
fn nist_acvp_mldsa65_sigver() {
    let prompt: AcvpPrompt<SigVerPromptGroup> =
        load_json("nist_acvp/ML-DSA-sigVer-FIPS204/prompt.json");
    let expected: AcvpExpected<SigVerExpectedGroup> =
        load_json("nist_acvp/ML-DSA-sigVer-FIPS204/expectedResults.json");

    let mut exp_map: HashMap<(u64, u64), bool> = HashMap::new();
    for g in expected.test_groups {
        for t in g.tests {
            exp_map.insert((g.tg_id, t.tc_id), t.test_passed);
        }
    }

    let mut checked = 0usize;
    for group in prompt.test_groups {
        if group.parameter_set != "ML-DSA-65" || group.pre_hash.as_deref() == Some("preHash") {
            continue;
        }
        for test in group.tests {
            let expected_pass = *exp_map
                .get(&(group.tg_id, test.tc_id))
                .expect("matching sigVer result");
            let pk_bytes = decode_hex(&test.pk);
            let sig_bytes = decode_hex(&test.signature);

            let actual = match (
                EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes.as_slice()),
                MlDsaSig::<MlDsa65>::try_from(sig_bytes.as_slice()),
            ) {
                (Ok(enc_vk), Ok(sig)) => {
                    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
                    match group.signature_interface.as_str() {
                        "external" => {
                            let msg = decode_hex(test.message.as_deref().unwrap_or(""));
                            let ctx = decode_hex(test.context.as_deref().unwrap_or(""));
                            let ok = vk.verify_with_context(&msg, &ctx, &sig);
                            if ctx.is_empty() {
                                let aws_ok = UnparsedPublicKey::new(&ML_DSA_65, &pk_bytes)
                                    .verify(&msg, &sig_bytes)
                                    .is_ok();
                                assert_eq!(
                                    ok, aws_ok,
                                    "ACVP sigVer mismatch ml-dsa vs aws-lc-rs at tcId={}",
                                    test.tc_id
                                );
                            }
                            ok
                        }
                        "internal" if group.external_mu == Some(true) => {
                            let mu_bytes = decode_hex(test.mu.as_deref().expect("mu"));
                            let mu: [u8; 64] = mu_bytes.try_into().expect("64-byte mu");
                            vk.verify_mu(&mu.into(), &sig)
                        }
                        "internal" => {
                            let msg = decode_hex(test.message.as_deref().unwrap_or(""));
                            vk.verify_internal(&msg, &sig)
                        }
                        other => panic!("unexpected interface: {other}"),
                    }
                }
                _ => false,
            };

            assert_eq!(
                actual, expected_pass,
                "ACVP sigVer mismatch at tgId={} tcId={}",
                group.tg_id, test.tc_id
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 45);
}

#[test]
#[allow(deprecated)]
fn nist_acvp_mldsa65_siggen() {
    let prompt: AcvpPrompt<SigGenPromptGroup> =
        load_json("nist_acvp/ML-DSA-sigGen-FIPS204/prompt.json");
    let expected: AcvpExpected<SigGenExpectedGroup> =
        load_json("nist_acvp/ML-DSA-sigGen-FIPS204/expectedResults.json");

    let mut exp_map: HashMap<(u64, u64), Vec<u8>> = HashMap::new();
    for g in expected.test_groups {
        for t in g.tests {
            exp_map.insert((g.tg_id, t.tc_id), decode_hex(&t.signature));
        }
    }

    let mut checked = 0usize;
    for group in prompt.test_groups {
        if group.parameter_set != "ML-DSA-65" || group.pre_hash.as_deref() == Some("preHash") {
            continue;
        }
        for test in group.tests {
            let exp_sig = exp_map
                .get(&(group.tg_id, test.tc_id))
                .expect("matching sigGen result");
            let sk_bytes = decode_hex(&test.sk);
            let enc_sk =
                ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk_bytes.as_slice()).expect("sk len");
            let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(&enc_sk);

            let rnd_bytes = match test.rnd.as_deref() {
                Some(hex_rnd) => {
                    let v = decode_hex(hex_rnd);
                    let arr: [u8; 32] = v.try_into().expect("32-byte rnd");
                    arr
                }
                None => [0u8; 32],
            };

            let sig = match group.signature_interface.as_str() {
                "external" => {
                    let msg = decode_hex(test.message.as_deref().unwrap_or(""));
                    let ctx = decode_hex(test.context.as_deref().unwrap_or(""));
                    if group.deterministic {
                        sk.sign_deterministic(&msg, &ctx)
                            .expect("sign_deterministic")
                    } else {
                        let mut rng = FixedRng(rnd_bytes);
                        sk.sign_randomized(&msg, &ctx, &mut rng)
                            .expect("sign_randomized")
                    }
                }
                "internal" if group.external_mu == Some(true) => {
                    let mu_bytes = decode_hex(test.mu.as_deref().expect("mu"));
                    let mu: [u8; 64] = mu_bytes.try_into().expect("64-byte mu");
                    if group.deterministic {
                        sk.sign_mu_deterministic(&mu.into())
                    } else {
                        let mut rng = FixedRng(rnd_bytes);
                        sk.sign_mu_randomized(&mu.into(), &mut rng)
                            .expect("sign_mu_randomized")
                    }
                }
                "internal" => {
                    let msg = decode_hex(test.message.as_deref().unwrap_or(""));
                    sk.sign_internal(&[&msg], &rnd_bytes.into())
                }
                other => panic!("unexpected interface: {other}"),
            };

            assert_eq!(
                sig.encode().as_slice(),
                exp_sig.as_slice(),
                "ACVP sigGen mismatch at tgId={} tcId={}",
                group.tg_id,
                test.tc_id
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 90);
}

#[test]
fn wycheproof_mldsa65_verify() {
    let file: WycheproofFile<WycheVerifyGroup> = load_json("wycheproof/mldsa_65_verify_test.json");
    let mut checked = 0usize;

    for group in file.groups {
        let pk_bytes = decode_hex(&group.public_key);
        let decoded_vk = EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes.as_slice())
            .ok()
            .map(|enc| VerifyingKey::<MlDsa65>::decode(&enc));

        for test in group.tests {
            let msg = decode_hex(&test.msg);
            let ctx = decode_hex(&test.ctx);
            let sig_bytes = decode_hex(&test.sig);

            let ml_dsa_valid = match (
                &decoded_vk,
                MlDsaSig::<MlDsa65>::try_from(sig_bytes.as_slice()),
            ) {
                (Some(vk), Ok(sig)) => vk.verify_with_context(&msg, &ctx, &sig),
                _ => false,
            };

            match test.result.as_str() {
                "valid" => assert!(
                    ml_dsa_valid,
                    "Wycheproof valid tcId={} ({}) failed",
                    test.tc_id, test.comment
                ),
                "invalid" => assert!(
                    !ml_dsa_valid,
                    "Wycheproof invalid tcId={} ({}) unexpectedly passed",
                    test.tc_id, test.comment
                ),
                other => panic!("unexpected Wycheproof result: {other}"),
            }

            if ctx.is_empty() {
                let aws_valid = UnparsedPublicKey::new(&ML_DSA_65, &pk_bytes)
                    .verify(&msg, &sig_bytes)
                    .is_ok();
                assert_eq!(
                    ml_dsa_valid, aws_valid,
                    "Wycheproof ml-dsa vs aws-lc-rs mismatch at tcId={} ({})",
                    test.tc_id, test.comment
                );
            }

            checked += 1;
        }
    }
    assert_eq!(checked, 210);
}

#[test]
fn wycheproof_mldsa65_sign_seed() {
    let file: WycheproofFile<WycheSignGroup> = load_json("wycheproof/mldsa_65_sign_seed_test.json");
    let mut checked = 0usize;

    for group in file.groups {
        let seed_bytes = decode_hex(&group.private_seed);
        let sk_opt = Seed::try_from(seed_bytes.as_slice())
            .ok()
            .map(|s| SigningKey::<MlDsa65>::from_seed(&s));

        for test in group.tests {
            let is_internal = test.flags.iter().any(|f| f == "Internal");
            let is_randomized = test.flags.iter().any(|f| f == "Randomized");
            let exp_sig = decode_hex(&test.sig);

            match (&sk_opt, test.result.as_str()) {
                (None, "invalid") => {}
                (Some(sk), "invalid") => {
                    let msg = decode_hex(&test.msg);
                    let ctx = decode_hex(&test.ctx);
                    assert!(
                        sk.expanded_key().sign_deterministic(&msg, &ctx).is_err(),
                        "expected invalid sign tcId={} ({}) to fail",
                        test.tc_id,
                        test.comment
                    );
                }
                (Some(sk), "valid") => {
                    let produced = if is_internal {
                        let mu_bytes = decode_hex(&test.mu);
                        let mu: [u8; 64] = mu_bytes.try_into().expect("64-byte mu");
                        sk.expanded_key().sign_mu_deterministic(&mu.into())
                    } else if is_randomized {
                        let msg = decode_hex(&test.msg);
                        let ctx = decode_hex(&test.ctx);
                        let rnd_bytes = decode_hex(&test.rnd);
                        let rnd: [u8; 32] = rnd_bytes.try_into().expect("32-byte rnd");
                        let mut rng = FixedRng(rnd);
                        sk.expanded_key()
                            .sign_randomized(&msg, &ctx, &mut rng)
                            .expect("randomized sign")
                    } else {
                        let msg = decode_hex(&test.msg);
                        let ctx = decode_hex(&test.ctx);
                        sk.expanded_key()
                            .sign_deterministic(&msg, &ctx)
                            .expect("deterministic sign")
                    };
                    assert_eq!(
                        produced.encode().as_slice(),
                        exp_sig.as_slice(),
                        "Wycheproof sign_seed tcId={} ({}) signature mismatch",
                        test.tc_id,
                        test.comment
                    );
                }
                other => panic!(
                    "unexpected state at tcId={} ({}): key_some={}",
                    test.tc_id,
                    test.comment,
                    other.0.is_some()
                ),
            }

            checked += 1;
        }
    }
    assert_eq!(checked, 105);
}
