#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Centrium Frontier v1, independent of RPC, clocks, durable storage and Android.
//! All accepted encodings have exactly one length. See docs/WHITEPAPER.md.

mod graph;
mod proof;
mod settlement;
pub mod transport;

pub use graph::{Liability, MAX_RESERVE, MAX_VERTICES, MIN_RESERVE, Plan, Vertex};
pub use proof::{Binding, Path, commitment, derive_opening};
pub use settlement::{Book, Change};

pub type Id = [u8; 32];
pub type Result<T> = core::result::Result<T, Error>;
pub const MAX_PAYLOAD: usize = 37 + 42 * MAX_VERTICES;
pub const MAX_HORIZON: u64 = 604_800;
pub const MIN_HORIZON: u64 = 8;
pub const MAX_CLOSURES: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error(pub &'static str);

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Open(Plan),
    Bind(Binding),
    Present(Path),
}

impl Operation {
    pub fn decode(input: &[u8]) -> Result<Self> {
        match input.get(..4) {
            Some(b"CFP1") => Plan::decode(input).map(Self::Open),
            Some(b"CFB1") => Binding::decode(input).map(Self::Bind),
            Some(b"CFR1") => Path::decode(input).map(Self::Present),
            _ => Err(Error("unknown Frontier tag")),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Open(x) => x.encode(),
            Self::Bind(x) => x.encode(),
            Self::Present(x) => x.encode(),
        }
    }

    pub fn id(&self) -> Id {
        match self {
            Self::Open(x) => x.id(),
            Self::Bind(x) => x.id(),
            Self::Present(x) => x.id(),
        }
    }
}

pub(crate) fn require(condition: bool, message: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error(message))
    }
}

/// Read only after checking lengths, including when parsing stored data.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(raw: &'a [u8], tag: &[u8; 4]) -> Result<Self> {
        Ok(Self(raw.strip_prefix(tag).ok_or(Error("wrong tag"))?))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (prefix, rest) = self.0.split_at_checked(n).ok_or(Error("truncated"))?;
        self.0 = rest;
        Ok(prefix)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error("wrong size"))
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn short(&mut self) -> Result<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn long(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn done(&self) -> Result<()> {
        require(self.0.is_empty(), "trailing bytes")
    }
}
