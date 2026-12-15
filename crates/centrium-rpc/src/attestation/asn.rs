//! Strict KeyDescription policy on top of RustCrypto DER. Path validation runs
//! separately in WebPKI. This parser never interprets unverified metadata as trust.
use std::collections::BTreeMap;

use super::{Check, require};
use der::{
    Decode, Reader, SliceReader, Tag, TagNumber, Tagged,
    asn1::{AnyRef, ObjectIdentifier},
};

const KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");
const PROVISION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.30");

fn fields(bytes: &[u8]) -> Check<Vec<AnyRef<'_>>> {
    let mut r = SliceReader::new(bytes).map_err(|_| "bad DER")?;
    let mut result = Vec::new();
    while !r.is_finished() {
        require(result.len() < 128, "DER sequence too large")?;
        result.push(r.decode::<AnyRef>().map_err(|_| "invalid DER field")?);
    }
    Ok(result)
}
fn one(bytes: &[u8]) -> Check<AnyRef<'_>> {
    AnyRef::from_der(bytes).map_err(|_| "invalid DER value")
}
fn content(item: AnyRef<'_>, tag: Tag) -> Check<&[u8]> {
    require(item.tag() == tag, "unexpected DER tag")?;
    Ok(item.value())
}
fn sequence(item: AnyRef<'_>) -> Check<Vec<AnyRef<'_>>> {
    fields(content(item, Tag::Sequence)?)
}

pub(super) fn extensions(cert: &[u8]) -> Check<(Option<&[u8]>, bool)> {
    let outer = sequence(one(cert)?)?;
    require(outer.len() == 3, "invalid certificate")?;
    let tbs = sequence(outer[0])?;
    let mut extension_sequences = tbs
        .iter()
        .filter(|x| x.tag() == TagNumber(3).context_specific(true));
    let Some(list) = extension_sequences.next() else {
        return Ok((None, false));
    };
    require(extension_sequences.next().is_none(), "repeated extensions")?;
    let mut attestation = None;
    let mut provision = false;
    for ext in sequence(one(list.value())?)? {
        let v = sequence(ext)?;
        require(matches!(v.len(), 2 | 3), "malformed X509 extension")?;
        let oid = v[0]
            .decode_as::<ObjectIdentifier>()
            .map_err(|_| "bad extension OID")?;
        if v.len() == 3 {
            content(v[1], Tag::Boolean)?;
        }
        let data = content(v[v.len() - 1], Tag::OctetString)?;
        if oid == KEY_OID {
            require(
                attestation.replace(data).is_none(),
                "duplicate key attestation",
            )?;
        } else if oid == PROVISION_OID {
            require(!provision, "duplicate provisioning extension")?;
            provision = true;
        }
    }
    Ok((attestation, provision))
}

fn authorizations(list: AnyRef<'_>) -> Check<BTreeMap<u32, AnyRef<'_>>> {
    let mut out = BTreeMap::new();
    let mut last = 0;
    for entry in sequence(list)? {
        let Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(tag),
        } = entry.tag()
        else {
            return Err("invalid authorization tag");
        };
        require(tag > last, "duplicate or unordered authorization")?;
        last = tag;
        out.insert(tag, one(entry.value())?);
    }
    Ok(out)
}

fn integer(v: AnyRef<'_>) -> Check<u32> {
    v.decode_as::<u32>().map_err(|_| "invalid integer")
}

fn contains(list: AnyRef<'_>, n: u32) -> Check<bool> {
    let numbers = fields(content(list, Tag::Set)?)?;
    let mut found = false;
    for v in numbers {
        found |= integer(v)? == n;
    }
    Ok(found)
}

/// Accept a hardware signing key, never a statement about app identity or the
/// hardware residency of the independent HMAC/AES/ML-DSA keys.
pub(super) fn key_description(raw: &[u8], challenge: &[u8]) -> Check<&'static str> {
    let d = sequence(one(raw)?)?;
    require(d.len() == 8, "wrong KeyDescription length")?;
    require(
        integer(d[0])? >= 3 && integer(d[2])? >= 4,
        "legacy Keymaster",
    )?;
    let level = content(d[1], Tag::Enumerated)?;
    require(
        level == content(d[3], Tag::Enumerated)?,
        "inconsistent security levels",
    )?;
    let security = match level {
        [1] => "TEE",
        [2] => "STRONGBOX",
        _ => return Err("software or unknown key security"),
    };
    require(
        content(d[4], Tag::OctetString)? == challenge,
        "attestation challenge differs",
    )?;
    content(d[5], Tag::OctetString)?;
    let _ = authorizations(d[6])?;
    let hw = authorizations(d[7])?;
    let auth = |tag| {
        hw.get(&tag)
            .copied()
            .ok_or("missing hardware authorization")
    };
    require(
        contains(auth(1)?, 2)?
            && integer(auth(2)?)? == 3
            && integer(auth(3)?)? == 256
            && contains(auth(5)?, 4)?
            && integer(auth(10)?)? == 1
            && integer(auth(702)?)? == 0,
        "expected generated P-256 SHA-256 signing key",
    )?;
    let boot = sequence(auth(704)?)?;
    require(
        boot.len() == 4
            && !content(boot[0], Tag::OctetString)?.is_empty()
            && content(boot[1], Tag::Boolean)? == [0xff]
            && content(boot[2], Tag::Enumerated)? == [0]
            && !content(boot[3], Tag::OctetString)?.is_empty(),
        "boot not verified and locked",
    )?;
    Ok(security)
}
