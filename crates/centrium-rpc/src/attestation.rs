//! Android Key Attestation is a remote, optional diagnostic, outside consensus.
//! No CRL, certificate or host-clock dependency is introduced in block execution.
mod asn;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonrpsee::{RpcModule, types::ErrorObjectOwned};
use rustls_pki_types::{CertificateDer, UnixTime};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{RpcContext, decode_hex, decode_hex_32, encode_hex};

type Check<T> = Result<T, &'static str>;
fn require(ok: bool, reason: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(reason) }
}

// SHA-256 of SubjectPublicKeyInfo, plus approved certificate reissues below.
// A caller must not be able to rewrite the serial of an unverified trust anchor.
const ROOTS: [&str; 2] = [
    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
];
const ANCHOR_DER: [&str; 3] = [
    "cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc",
    "6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0",
    "1ef1a04b8ba58ab94589ac498c8982a783f24ea7307e0159a0c3a73b377d87cc",
];
const CRL: &str = "https://android.googleapis.com/attestation/status";
const MAX_CERT: usize = 8192;
const TTL: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Challenges(Mutex<BTreeMap<[u8; 32], Instant>>);
impl Challenges {
    fn issue(&self) -> Check<String> {
        let mut token = [0; 32];
        getrandom::fill(&mut token).map_err(|_| "randomness unavailable")?;
        let mut pending = self.0.lock().map_err(|_| "challenge store unavailable")?;
        pending.retain(|_, then| then.elapsed() < TTL);
        require(pending.len() < 512, "too many pending challenges")?;
        pending.insert(token, Instant::now());
        Ok(encode_hex(&token))
    }
    fn consume(&self, token: &[u8; 32]) -> Check<()> {
        let when = self
            .0
            .lock()
            .map_err(|_| "challenge store unavailable")?
            .remove(token);
        require(
            when.is_some_and(|then| then.elapsed() < TTL),
            "unknown, expired or reused challenge",
        )
    }
}

#[derive(Deserialize)]
struct Request {
    chain_hex: Vec<String>,
    device_hex: String,
    challenge_hex: String,
    signature_hex: String,
}

fn serial_key(bytes: &[u8]) -> String {
    let raw = encode_hex(bytes);
    let s = raw.trim_start_matches('0');
    if s.is_empty() { "0".into() } else { s.into() }
}

fn validate_chain(
    certs: &[CertificateDer<'_>],
    challenge: &[u8],
    device: &[u8; 65],
    now: UnixTime,
    denied: &BTreeSet<String>,
) -> Check<&'static str> {
    require(
        (2..=8).contains(&certs.len()) && certs.iter().all(|c| c.len() <= MAX_CERT),
        "certificate chain bounds",
    )?;
    let last = certs.len() - 1;
    let root =
        webpki::anchor_from_trusted_cert(&certs[last]).map_err(|_| "invalid certificate anchor")?;
    let spki = webpki::spki_for_anchor(&root);
    let fingerprint = encode_hex(&Sha256::digest(spki.as_ref()));
    require(
        ROOTS.contains(&fingerprint.as_str())
            && ANCHOR_DER.contains(&encode_hex(&Sha256::digest(&certs[last])).as_str()),
        "untrusted Android attestation root",
    )?;
    let leaf = webpki::EndEntityCert::try_from(&certs[0]).map_err(|_| "invalid leaf")?;
    let anchors = [root];
    let path = leaf
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &anchors,
            &certs[1..last],
            now,
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|_| "invalid or expired certificate path")?;
    require(
        path.intermediate_certificates()
            .map(|c| c.der())
            .eq(certs[1..last].iter().cloned()),
        "extraneous or misordered intermediate",
    )?;

    // No compressed points or ambiguous SPKI algorithm/curve identifiers.
    const P256_SPKI_HEADER: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let pk = leaf.subject_public_key_info();
    require(
        device[0] == 4 && pk.as_ref().strip_prefix(&P256_SPKI_HEADER) == Some(device.as_slice()),
        "attested key differs from the device",
    )?;

    // For a direct Keystore key, the first trusted KeyDescription walking down
    // from the root must be on the leaf. Do not accept delegated child keys.
    let mut description = None;
    for (index, cert) in certs.iter().enumerate().rev() {
        let parsed = webpki::EndEntityCert::try_from(cert).map_err(|_| "invalid path member")?;
        require(
            !denied.contains(&serial_key(parsed.serial())),
            "revoked or suspended certificate",
        )?;
        let (att, provision) = asn::extensions(cert.as_ref())?;
        if provision {
            require(index == 1, "unexpected provisioning certificate position")?;
        }
        if let Some(data) = att {
            require(
                index == 0 && description.is_none(),
                "untrusted attestation position",
            )?;
            description = Some(data);
        }
    }
    asn::key_description(
        description.ok_or("missing Android key extension")?,
        challenge,
    )
}

#[derive(Deserialize)]
struct StatusList {
    entries: BTreeMap<String, serde_json::Value>,
}

fn parse_status(body: &[u8]) -> Check<BTreeSet<String>> {
    let entries = serde_json::from_slice::<StatusList>(body)
        .map_err(|_| "invalid Google status list")?
        .entries;
    let mut denied = BTreeSet::new();
    for (serial, status) in entries {
        require(
            !serial.is_empty()
                && serial.bytes().all(|b| b.is_ascii_hexdigit())
                && status.get("status").is_some_and(|s| s.is_string()),
            "invalid status entry",
        )?;
        let canonical = serial.trim_start_matches('0').to_ascii_lowercase();
        denied.insert(if canonical.is_empty() {
            "0".into()
        } else {
            canonical
        });
    }
    Ok(denied)
}

#[derive(Default)]
struct StatusCache(tokio::sync::Mutex<Option<(Instant, BTreeSet<String>)>>);

fn status_client() -> Check<reqwest::Client> {
    // Match jsonrpsee's existing single TLS provider. A process may have
    // configured a provider already, in which case installation is a no-op.
    #[expect(deprecated, reason = "jsonrpsee 0.26 selects the rustls ring provider")]
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "TLS client unavailable")
}

impl StatusCache {
    async fn verify(&self, req: &Request, challenge: &[u8; 32]) -> Check<&'static str> {
        require(
            (2..=8).contains(&req.chain_hex.len())
                && req.chain_hex.iter().all(|s| s.len() <= 2 * MAX_CERT)
                && req.signature_hex.len() == 128
                && req.device_hex.len() == 130,
            "attestation bounds",
        )?;
        let device: [u8; 65] = decode_hex(&req.device_hex)
            .map_err(|_| "device hex")?
            .try_into()
            .map_err(|_| "device length")?;
        let sig = decode_hex(&req.signature_hex).map_err(|_| "signature hex")?;
        let message = [b"CFD1".as_slice(), challenge.as_slice(), device.as_slice()].concat();
        centrium_frontier::transport::verify_device(&device, &message, &sig)
            .map_err(|_| "device signature")?;
        let certs = req
            .chain_hex
            .iter()
            .map(|s| {
                decode_hex(s)
                    .map(CertificateDer::from)
                    .map_err(|_| "certificate hex")
            })
            .collect::<Check<Vec<_>>>()?;
        // Parse and verify before any network fetch. All calls share one bounded cache.
        let level = validate_chain(
            &certs,
            challenge,
            &device,
            UnixTime::now(),
            &BTreeSet::new(),
        )?;
        let cache = self.status_list().await?;
        let denied = &cache.as_ref().ok_or("missing status")?.1;
        validate_chain(&certs, challenge, &device, UnixTime::now(), denied)?;
        Ok(level)
    }

    async fn status_list(
        &self,
    ) -> Check<tokio::sync::MutexGuard<'_, Option<(Instant, BTreeSet<String>)>>> {
        let mut cache = self.0.lock().await;
        if !cache
            .as_ref()
            .is_some_and(|(expiry, _)| *expiry > Instant::now())
        {
            let client = status_client()?;
            let mut response = client
                .get(CRL)
                .send()
                .await
                .map_err(|_| "Google status service unavailable")?
                .error_for_status()
                .map_err(|_| "Google status HTTP error")?;
            let age = response
                .headers()
                .get("age")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_default();
            let ttl = response
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.split(',')
                        .find_map(|x| x.trim().strip_prefix("max-age=")?.parse::<u64>().ok())
                })
                .unwrap_or_default()
                .saturating_sub(age)
                .min(3600);
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| "status read error")? {
                require(
                    body.len() + chunk.len() <= 4 * 1024 * 1024,
                    "status response too large",
                )?;
                body.extend(chunk);
            }
            *cache = Some((
                Instant::now() + Duration::from_secs(ttl),
                parse_status(&body)?,
            ));
        }
        Ok(cache)
    }
}

fn rpc_error(reason: &'static str) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32012, reason, None::<()>)
}

pub(crate) fn register(module: &mut RpcModule<RpcContext>) -> Result<(), String> {
    let challenges = Arc::new(Challenges::default());
    let issue = Arc::clone(&challenges);
    let cache = Arc::new(StatusCache::default());
    module
        .register_method("crx_deviceChallenge", move |_, _, _| {
            issue.issue().map_err(rpc_error)
        })
        .map_err(|e| e.to_string())?;
    module
        .register_async_method("crx_verifyDevice", move |params, _, _| {
            let challenges = Arc::clone(&challenges);
            let cache = Arc::clone(&cache);
            async move {
                if params.len_bytes() > 135_000 {
                    return Err(rpc_error("oversized attestation"));
                }
                let req: Request = params.one().map_err(|_| rpc_error("attestation request"))?;
                let challenge =
                    decode_hex_32(&req.challenge_hex).map_err(|_| rpc_error("challenge hex"))?;
                challenges.consume(&challenge).map_err(rpc_error)?;
                let level = cache.verify(&req, &challenge).await.map_err(rpc_error)?;
                let result = serde_json::json!({
                    "level": level,
                    "device_hex": req.device_hex,
                    "challenge_hex": req.challenge_hex
                });
                Ok::<_, ErrorObjectOwned>(result)
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::pem::PemObject;

    const STRONGBOX: &[u8] = include_bytes!("../../../test-vectors/android/SB_EC_2026_ROOT.pem");
    const TEE: &[u8] = include_bytes!("../../../test-vectors/android/TEE_EC_RKP.pem");

    fn sample(raw: &[u8]) -> (Vec<CertificateDer<'static>>, [u8; 65]) {
        let certs = CertificateDer::pem_slice_iter(raw)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let leaf = webpki::EndEntityCert::try_from(&certs[0]).unwrap();
        let device = leaf.subject_public_key_info().as_ref()[26..]
            .try_into()
            .unwrap();
        (certs, device)
    }

    #[test]
    fn google_signed_strongbox_and_tee_at_archival_time() {
        let deny = BTreeSet::new();
        for (raw, stamp, nonce, expected) in [
            (
                STRONGBOX,
                1_771_977_600,
                b"90578e1d-f5bf-4ccf-a27f-a4f4d89ee21f",
                "STRONGBOX",
            ),
            (
                TEE,
                1_758_909_600,
                b"d688d763-6118-4ca6-94b2-e6cd9ed7e4e4",
                "TEE",
            ),
        ] {
            let (certs, device) = sample(raw);
            let then = UnixTime::since_unix_epoch(Duration::from_secs(stamp));
            assert_eq!(
                validate_chain(&certs, nonce, &device, then, &deny),
                Ok(expected)
            );
            let expired = UnixTime::since_unix_epoch(Duration::from_secs(stamp + 90 * 86_400));
            assert!(validate_chain(&certs, nonce, &device, expired, &deny).is_err());
            assert!(validate_chain(&certs, b"different", &device, then, &deny).is_err());
            let mut other = device;
            other[23] ^= 1;
            assert!(validate_chain(&certs, nonce, &other, then, &deny).is_err());
            for cert in &certs {
                let serial = serial_key(webpki::EndEntityCert::try_from(cert).unwrap().serial());
                assert_eq!(
                    validate_chain(&certs, nonce, &device, then, &BTreeSet::from([serial])),
                    Err("revoked or suspended certificate")
                );
            }
            let mut altered = certs.clone();
            let mut bytes = certs[0].to_vec();
            *bytes.last_mut().unwrap() ^= 1;
            altered[0] = bytes.into();
            assert!(validate_chain(&altered, nonce, &device, then, &deny).is_err());
            assert!(
                validate_chain(&certs[..certs.len() - 1], nonce, &device, then, &deny).is_err()
            );
            let mut extra = certs.clone();
            extra.insert(2, certs[1].clone());
            assert!(validate_chain(&extra, nonce, &device, then, &deny).is_err());
        }
    }

    #[test]
    #[ignore = "manual HTTPS integration with the live Google status service"]
    fn google_live_status() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let cache = StatusCache::default();
            let list = cache.status_list().await.unwrap();
            let count = list.as_ref().unwrap().1.len();
            println!("parsed {count} current entries");
            assert!(count > 0);
        });
    }

    #[test]
    fn one_time_challenges_and_strict_status_list() {
        status_client().unwrap();
        let c = Challenges::default();
        let a = decode_hex_32(&c.issue().unwrap()).unwrap();
        let b = decode_hex_32(&c.issue().unwrap()).unwrap();
        assert_ne!(a, b);
        assert!(c.consume(&[0; 32]).is_err());
        assert!(c.consume(&a).is_ok());
        assert!(c.consume(&a).is_err());
        c.0.lock().unwrap().insert(b, Instant::now() - TTL);
        assert!(c.consume(&b).is_err());
        assert!(parse_status(b"{}").is_err());
        assert!(parse_status(br#"{"entries":{"12":{}}}"#).is_err());
        let denied = parse_status(br#"{"entries":{"00Af":{"status":"SUSPENDED"}}}"#).unwrap();
        assert!(denied.contains("af"));
    }
}
