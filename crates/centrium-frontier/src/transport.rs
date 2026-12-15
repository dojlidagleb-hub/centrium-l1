//! Interoperability reference for Android. The consensus layer accepts only Path.
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use sha2::{Digest, Sha256};

use crate::{Book, Error, MAX_VERTICES, Path, Reader, Result, require};

pub const INVOICE_LEN: usize = 117;
pub const ACK_LEN: usize = 100;
pub const MAX_PAYMENT: usize = 122 + 32 * (MAX_VERTICES - 1);
pub const MIN_PAYMENT: usize = 154;
pub const HEADER: usize = 8;

/// v8 UUID in network byte order. A public discovery filter, never authentication.
pub fn service_uuid(id: &[u8; 32], target: u8) -> [u8; 16] {
    let digest = Sha256::new()
        .chain_update(b"CFU1")
        .chain_update(id)
        .chain_update([target])
        .finalize();
    let mut service = [0; 16];
    service.copy_from_slice(&digest[..16]);
    service[6] = service[6] & 15 | 0x80;
    service[8] = service[8] & 63 | 0x80;
    service
}

pub(crate) fn sign(mut body: Vec<u8>, key: &SigningKey) -> Result<Vec<u8>> {
    let sig: Signature = key.try_sign(&body).map_err(|_| Error("ECDSA signing"))?;
    body.extend_from_slice(&sig.normalize_s().to_bytes());
    Ok(body)
}

pub fn verify_device(device: &[u8; 65], body: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_sec1_bytes(device).map_err(|_| Error("invalid device key"))?;
    let sig = Signature::from_slice(signature).map_err(|_| Error("ECDSA encoding"))?;
    require(sig.normalize_s() == sig, "noncanonical ECDSA")?;
    key.verify(body, &sig).map_err(|_| Error("invalid ECDSA"))
}

fn unsigned<'a>(packet: &'a [u8], book: &Book, i: u8) -> Result<&'a [u8]> {
    let at = packet
        .len()
        .checked_sub(64)
        .ok_or(Error("short signature"))?;
    let (body, sig) = packet.split_at(at);
    verify_device(book.binding(usize::from(i))?.device(), body, sig)?;
    Ok(body)
}

pub fn invoice(book: &Book, target: u8, challenge: [u8; 16], key: &SigningKey) -> Result<Vec<u8>> {
    let mut body = b"CFI1".to_vec();
    body.extend(book.plan().id());
    body.push(target);
    body.extend(challenge);
    let packet = sign(body, key)?;
    verify_invoice(book, target, &packet)?;
    Ok(packet)
}

pub fn verify_invoice(book: &Book, target: u8, packet: &[u8]) -> Result<[u8; 16]> {
    require(
        book.ready() && target != 0 && packet.len() == INVOICE_LEN,
        "invalid invoice",
    )?;
    let mut input = Reader::new(unsigned(packet, book, target)?, b"CFI1")?;
    require(
        input.array::<32>()? == book.plan().id() && input.byte()? == target,
        "invoice recipient/plan",
    )?;
    input.array()
}

pub fn payment(book: &Book, path: &Path, request: &[u8], key: &SigningKey) -> Result<Vec<u8>> {
    path.verify(book)?;
    let challenge = verify_invoice(book, path.last(), request)?;
    let mut body = b"CFM1".to_vec();
    body.extend(challenge);
    body.extend(path.encode());
    let packet = sign(body, key)?;
    unsigned(&packet, book, path.sender())?;
    Ok(packet)
}

pub fn verify_payment(book: &Book, target: u8, request: &[u8], packet: &[u8]) -> Result<Path> {
    require(
        (MIN_PAYMENT..=MAX_PAYMENT).contains(&packet.len()),
        "payment length",
    )?;
    let expected = verify_invoice(book, target, request)?;
    let mut input = Reader::new(&packet[..packet.len() - 64], b"CFM1")?;
    require(input.array::<16>()? == expected, "challenge mismatch")?;
    let path = Path::decode(input.0)?;
    require(path.last() == target, "wrong recipient")?;
    path.verify(book)?;
    unsigned(packet, book, path.sender())?;
    Ok(path)
}

pub fn acknowledgement(packet: &[u8], key: &SigningKey) -> Result<Vec<u8>> {
    let mut body = b"CFA1".to_vec();
    body.extend(Sha256::digest(packet));
    sign(body, key)
}

pub fn verify_ack(book: &Book, target: u8, packet: &[u8], ack: &[u8]) -> Result<()> {
    require(
        ack.len() == ACK_LEN && book.ready() && target != 0,
        "invalid ACK",
    )?;
    let mut input = Reader::new(unsigned(ack, book, target)?, b"CFA1")?;
    require(
        input.take(32)? == Sha256::digest(packet).as_slice(),
        "ACK hash mismatch",
    )
}

fn capacity(mtu: usize) -> Result<usize> {
    require((23..=517).contains(&mtu), "ATT MTU outside bounds")?;
    Ok((mtu - 3).min(512) - HEADER)
}

pub fn fragment(packet: &[u8], mtu: usize) -> Result<Vec<Vec<u8>>> {
    require(
        (MIN_PAYMENT..=MAX_PAYMENT).contains(&packet.len()),
        "payment length",
    )?;
    let cap = capacity(mtu)?;
    let crc = crc32fast::hash(packet);
    Ok(packet
        .chunks(cap)
        .enumerate()
        .map(|(i, chunk)| {
            let mut frame = Vec::with_capacity(HEADER + chunk.len());
            frame.extend(((i * cap) as u16).to_be_bytes());
            frame.extend((packet.len() as u16).to_be_bytes());
            frame.extend(crc.to_be_bytes());
            frame.extend(chunk);
            frame
        })
        .collect())
}

/// One connection, one in-flight packet. A rejected fragment clears the buffer.
#[derive(Default)]
pub struct Reassembler {
    expected: Option<(usize, u32)>,
    bytes: Vec<u8>,
}

impl Reassembler {
    pub fn disconnect(&mut self) {
        self.expected = None;
        self.bytes.clear();
    }

    pub fn push(&mut self, mtu: usize, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        let result = self.accept(mtu, frame);
        if result.is_err() {
            self.disconnect();
        }
        result
    }

    fn accept(&mut self, mtu: usize, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        let cap = capacity(mtu)?;
        require(
            frame.len() > HEADER && frame.len() <= HEADER + cap,
            "frame length",
        )?;
        let mut input = Reader(frame);
        let offset = input.short()? as usize;
        let size = input.short()? as usize;
        let crc = u32::from_be_bytes(input.array()?);
        require(
            (MIN_PAYMENT..=MAX_PAYMENT).contains(&size) && offset + input.0.len() <= size,
            "total size",
        )?;
        if offset == 0 {
            self.disconnect();
            self.expected = Some((size, crc));
        }
        require(
            self.expected == Some((size, crc)) && self.bytes.len() == offset,
            "fragment identity/order",
        )?;
        self.bytes.extend(input.0);
        if self.bytes.len() < size {
            return Ok(None);
        }
        require(crc32fast::hash(&self.bytes) == crc, "CRC mismatch")?;
        self.expected = None;
        Ok(Some(core::mem::take(&mut self.bytes)))
    }
}
