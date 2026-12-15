use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};

use crate::graph::{MAX_VERTICES, indices};
use crate::{Book, Error, Id, Plan, Reader, Result, require};

pub fn derive_opening(key: &Id, id: &Id, i: u8, j: u8) -> Result<Id> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error("HMAC key length"))?;
    mac.update(b"CFX1");
    mac.update(id);
    mac.update(&[i, j]);
    Ok(mac.finalize().into_bytes().into())
}

pub fn commitment(id: &Id, i: u8, j: u8, opening: &Id) -> Id {
    Sha256::new()
        .chain_update(b"CFC1")
        .chain_update(id)
        .chain_update([i, j])
        .chain_update(opening)
        .finalize()
        .into()
}

/// A hybrid-account-authorized device key and its ordered edge commitments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Binding {
    id: Id,
    index: u8,
    device: [u8; 65],
    commitments: Vec<Id>,
    possession: [u8; 64],
}

impl Binding {
    fn new(
        id: Id,
        index: u8,
        device: [u8; 65],
        commitments: Vec<Id>,
        possession: [u8; 64],
    ) -> Result<Self> {
        require(usize::from(index) < MAX_VERTICES, "binding index")?;
        require(
            commitments.len() < MAX_VERTICES - usize::from(index),
            "too many commitments",
        )?;
        require(device[0] == 4, "device must be an uncompressed P-256 point")?;
        for (i, c) in commitments.iter().enumerate() {
            require(
                *c != [0; 32] && !commitments[..i].contains(c),
                "empty or duplicate commitment",
            )?;
        }
        Ok(Self {
            id,
            index,
            device,
            commitments,
            possession,
        })
    }

    pub fn from_key(plan: &Plan, index: u8, signer: &SigningKey, key: &Id) -> Result<Self> {
        let v = plan
            .vertices()
            .get(usize::from(index))
            .ok_or(Error("binding index"))?;
        let id = plan.id();
        let commitments = indices(v.outgoing)
            .map(|j| {
                let x = derive_opening(key, &id, index, j as u8)?;
                Ok(commitment(&id, index, j as u8, &x))
            })
            .collect::<Result<Vec<_>>>()?;
        let device = signer
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .try_into()
            .map_err(|_| Error("device key length"))?;
        let row = Self::new(id, index, device, commitments, [0; 64])?;
        Self::decode(&crate::transport::sign(row.body(), signer)?)
    }

    pub const fn id(&self) -> Id {
        self.id
    }
    pub const fn index(&self) -> u8 {
        self.index
    }
    pub const fn device(&self) -> &[u8; 65] {
        &self.device
    }

    pub fn validate(&self, plan: &Plan) -> Result<()> {
        require(self.id == plan.id(), "wrong plan for binding")?;
        let v = plan
            .vertices()
            .get(usize::from(self.index))
            .ok_or(Error("binding index"))?;
        require(
            self.commitments.len() == v.outgoing.count_ones() as usize,
            "row degree",
        )
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body();
        out.extend(self.possession);
        out
    }

    fn body(&self) -> Vec<u8> {
        let mut out = b"CFB1".to_vec();
        out.extend(self.id);
        out.push(self.index);
        out.extend(self.device);
        for c in &self.commitments {
            out.extend(c);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let len = raw.len().checked_sub(64).ok_or(Error("short binding"))?;
        let (body, signature) = raw.split_at(len);
        let mut input = Reader::new(body, b"CFB1")?;
        let (id, index, device) = (input.array()?, input.byte()?, input.array()?);
        require(
            input.0.len().is_multiple_of(32) && input.0.len() / 32 < MAX_VERTICES,
            "binding length",
        )?;
        let mut commitments = Vec::new();
        while !input.0.is_empty() {
            commitments.push(input.array()?);
        }
        let row = Self::new(
            id,
            index,
            device,
            commitments,
            signature.try_into().map_err(|_| Error("PoP length"))?,
        )?;
        crate::transport::verify_device(&row.device, body, signature)?;
        Ok(row)
    }

    pub(crate) fn check_edge(&self, outgoing: u16, j: usize, opening: &Id) -> Result<()> {
        require(
            j < MAX_VERTICES && (outgoing & (1 << j)) != 0,
            "unauthorized edge",
        )?;
        let pos = (outgoing & ((1u16 << j) - 1)).count_ones() as usize;
        let expected = commitment(&self.id, self.index, j as u8, opening);
        require(
            self.commitments.get(pos) == Some(&expected),
            "incorrect edge opening",
        )
    }
}

/// A nonempty rooted path. The ascending vertex mask fixes the order of openings.
/// Openings are never printed by Debug, even when assertion diagnostics are enabled.
#[derive(Clone, Eq, PartialEq)]
pub struct Path {
    id: Id,
    mask: u16,
    openings: Vec<Id>,
}

impl core::fmt::Debug for Path {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Path")
            .field("mask", &self.mask)
            .finish_non_exhaustive()
    }
}

impl Path {
    pub fn new(id: Id, mask: u16, openings: Vec<Id>) -> Result<Self> {
        require(
            mask & 1 == 1
                && (mask >> MAX_VERTICES) == 0
                && !openings.is_empty()
                && mask.count_ones() as usize == openings.len() + 1,
            "invalid path mask or length",
        )?;
        Ok(Self { id, mask, openings })
    }

    pub fn issue(book: &Book, previous: Option<&Self>, target: u8, key: &Id) -> Result<Self> {
        let (source, mask, mut openings) = match previous {
            Some(path) => {
                path.verify(book)?;
                (path.last(), path.mask, path.openings.clone())
            }
            None => (0, 1, Vec::new()),
        };
        require(
            target > source && usize::from(target) < book.plan().vertices().len(),
            "target index",
        )?;
        let id = book.plan().id();
        openings.push(derive_opening(key, &id, source, target)?);
        let path = Self::new(id, mask | (1 << target), openings)?;
        path.verify(book)?;
        Ok(path)
    }

    pub const fn id(&self) -> Id {
        self.id
    }
    pub const fn mask(&self) -> u16 {
        self.mask
    }
    pub fn last(&self) -> u8 {
        (15 - self.mask.leading_zeros()) as u8
    }
    pub fn sender(&self) -> u8 {
        (15 - (self.mask & !(1 << self.last())).leading_zeros()) as u8
    }

    pub(crate) fn edges(&self) -> impl Iterator<Item = (usize, usize)> {
        indices(self.mask).zip(indices(self.mask & !1))
    }

    pub fn verify(&self, book: &Book) -> Result<()> {
        let plan = book.plan();
        require(
            book.ready() && self.id == plan.id() && self.mask & !plan.all() == 0,
            "plan not ready or path mismatched",
        )?;
        for ((i, j), opening) in self.edges().zip(&self.openings) {
            book.binding(i)?
                .check_edge(plan.vertices()[i].outgoing, j, opening)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"CFR1".to_vec();
        out.extend(self.id);
        out.extend(self.mask.to_be_bytes());
        for x in &self.openings {
            out.extend(x);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut input = Reader::new(raw, b"CFR1")?;
        let (id, mask) = (input.array()?, input.short()?);
        require(
            input.0.len().is_multiple_of(32) && input.0.len() / 32 < MAX_VERTICES,
            "path length",
        )?;
        let mut openings = Vec::new();
        while !input.0.is_empty() {
            openings.push(input.array()?);
        }
        Self::new(id, mask, openings)
    }
}
