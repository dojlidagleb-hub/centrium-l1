//! An offline POS verifier. There is no network client or private wallet here.
use centrium_consensus::vote_prehash;
use centrium_crypto::{
    ChainedSignature, HybridPublicKey, validate_ed25519_registration_key, verify_chained,
};
use centrium_frontier::Book;
use centrium_node::{decode_hex_32, encode_hex};
use centrium_types::BlockHeader;
use commonware_codec::Encode;
use commonware_consensus::{
    simplex::types::Proposal,
    types::{Epoch, Round, View},
};
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_utils::{Faults, N3f1};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
};

const LIMIT: u64 = 700_000;
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let (value, rest) = self.0.split_at_checked(n).ok_or("truncated CFW1")?;
        self.0 = rest;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], String> {
        self.take(N)?
            .try_into()
            .map_err(|_| "invalid size".to_owned())
    }
    fn byte(&mut self) -> Result<usize, String> {
        Ok(usize::from(self.array::<1>()?[0]))
    }
    fn number(&mut self) -> Result<u64, String> {
        let n = u64::from_be_bytes(self.array()?);
        if n > i64::MAX as u64 {
            return Err("outside Android numeric profile".into());
        }
        Ok(n)
    }
}

pub(super) struct Checked {
    pub(super) header: BlockHeader,
    pub(super) book: Book,
    votes: usize,
    n: usize,
}

pub(super) fn verify(raw: &[u8], pin: &[u8; 32]) -> Result<Checked, String> {
    let mut r = Input(raw);
    if raw.len() as u64 > LIMIT || r.take(4)? != b"CFW1" {
        return Err("invalid CFW1".into());
    }
    let network = r.number()?;
    let n = r.byte()?;
    if !(4..=128).contains(&n) {
        return Err("committee size".into());
    }
    let roster = r.take(n * 1984)?;
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"CRX-COMMITTEE-1")
        .chain_update(&raw[4..13 + roster.len()])
        .finalize()
        .into();
    if &digest != pin {
        return Err("wrong committee or chain".into());
    }
    let mut ed = BTreeSet::new();
    let mut ml = BTreeSet::new();
    let mut keys = Vec::with_capacity(n);
    for key in roster.as_chunks::<1984>().0 {
        if !ed.insert(&key[..32]) || !ml.insert(&key[32..]) {
            return Err("repeated key".into());
        }
        let pk = HybridPublicKey::from_bytes(key).map_err(|e| e.to_string())?;
        validate_ed25519_registration_key(pk.pk_ed()).map_err(|e| e.to_string())?;
        keys.push(pk);
    }
    let header = BlockHeader::decode_bytes(r.take(144)?).map_err(|e| e.to_string())?;
    let view = r.number()?;
    let parent = r.number()?;
    let votes = r.byte()?;
    if parent >= view
        || !(1..=i64::MAX as u64).contains(&header.height)
        || !(N3f1::quorum(n) as usize..=n).contains(&votes)
    {
        return Err("invalid round, height or quorum".into());
    }
    let proposal = Proposal::new(
        Round::new(Epoch::zero(), View::new(view)),
        View::new(parent),
        Sha256Digest(header.block_hash().0),
    )
    .encode();
    let mut prev = None;
    for _ in 0..votes {
        let i = r.byte()?;
        if prev.is_some_and(|p| p >= i) {
            return Err("duplicate or unordered signer".into());
        }
        prev = Some(i);
        let pk = keys.get(i).ok_or("signer index")?;
        let sig = ChainedSignature::from_bytes(r.take(3373)?).map_err(|e| e.to_string())?;
        let hash = pk.pk_hash().map_err(|e| e.to_string())?;
        let pre = vote_prehash(network, &hash, b"CENTRIUM-SIMPLEX-V01_FINALIZE", &proposal)
            .map_err(|e| e.to_string())?;
        verify_chained(pk, &pre, &sig).map_err(|e| e.to_string())?;
    }
    let len = u16::from_be_bytes(r.array()?);
    let value = r.take(usize::from(len))?;
    let depth = r.byte()?;
    if depth > 64 || r.0.len() != depth * 33 {
        return Err("path length".into());
    }
    let mut path = Vec::with_capacity(depth);
    for _ in 0..depth {
        let side = r.byte()?;
        if side > 1 {
            return Err("sibling direction".into());
        }
        path.push((side == 1, r.array()?));
    }
    let root = centrium_state::witness::plan_root(value, &path).map_err(|e| e.to_string())?;
    if root != header.state_root {
        return Err("invalid state inclusion".into());
    }
    let book = Book::decode(value).map_err(|e| e.to_string())?;
    if book.plan().chain() != network || book.closed() != (header.height >= book.plan().deadline())
    {
        return Err("wrong plan network or closing height".into());
    }
    Ok(Checked {
        header,
        book,
        votes,
        n,
    })
}

pub(super) fn read_file(path: &str) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    Ok(raw)
}

pub(super) fn credit_id(pin: &[u8; 32], plan: &[u8; 32], account: &[u8; 32]) -> String {
    // Stable across certificates, heights and relay paths for this one slot.
    let id = Sha256::new()
        .chain_update(b"CRX-FRONTIER-CREDIT-1")
        .chain_update(pin)
        .chain_update(plan)
        .chain_update(account)
        .finalize();
    encode_hex(&id)
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    let mut fields = BTreeMap::new();
    for pair in args.chunks(2) {
        if pair.len() != 2
            || !matches!(
                pair[0].as_str(),
                "--proof" | "--pin" | "--min-height" | "--plan" | "--recipient" | "--amount"
            )
            || fields.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err("invalid or duplicate option".into());
        }
    }
    let pin = decode_hex_32(fields.get("--pin").ok_or("missing --pin")?)?;
    let min = fields
        .get("--min-height")
        .unwrap_or(&"1")
        .parse::<u64>()
        .map_err(|_| "invalid minimum height")?;
    let raw = read_file(fields.get("--proof").ok_or("missing --proof")?)?;
    let Checked {
        header,
        book,
        votes,
        n,
    } = verify(&raw, &pin)?;
    if header.height < min {
        return Err("receipt below required height".into());
    }
    let plan = book.plan();
    let expected = match (
        fields.get("--plan"),
        fields.get("--recipient"),
        fields.get("--amount"),
    ) {
        (None, None, None) => None,
        (Some(id), Some(who), Some(amount)) if decode_hex_32(id)? == plan.id() => Some((
            decode_hex_32(who)?,
            amount.parse::<u64>().map_err(|_| "invalid amount")?,
        )),
        _ => return Err("expected matching --plan, --recipient and --amount together".into()),
    };
    let mut matched = None;
    let mut credits = Vec::new();
    for (i, node) in plan.vertices().iter().enumerate() {
        if book.paid() & (1 << i) == 0 {
            continue;
        }
        let credit = credit_id(&pin, &plan.id(), &node.account);
        if expected == Some((node.account, node.weight)) {
            matched = Some(credit.clone());
        }
        credits.push(
            json!({"account":encode_hex(&node.account),"amount":node.weight,"credit_id":credit}),
        );
    }
    if expected.is_some() && matched.is_none() {
        return Err("expected credit absent or incorrect amount".into());
    }
    println!(
        "{}",
        json!({"plan":encode_hex(&plan.id()),"chain":plan.chain(),"height":header.height,
        "block":encode_hex(&header.block_hash().0),"signers":votes,"committee":n,"closed":book.closed(),
        "locked":book.locked(),"refunded":book.refunded(),"credits":credits,"matched_credit_id":matched})
    );
    Ok(())
}
