use sha2::{Digest, Sha256};

use crate::{Error, Id, Reader, Result, require};

// These bounds also make every subset sum fit in u64, including rejected plans.
pub const MAX_VERTICES: usize = 12;
pub const MIN_RESERVE: u64 = 1_000_000;
pub const MAX_RESERVE: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Vertex {
    pub account: Id,
    pub weight: u64,
    pub outgoing: u16,
}

/// A maximizing rooted set and its simultaneously payable outer boundary.
/// Masks use vertex indices. Ties select the lowest numeric inside mask.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Liability {
    pub inside: u16,
    pub recipients: u16,
    pub total: u64,
}

/// A validated topologically ordered plan. Fields are immutable after validation.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Plan {
    chain: u64,
    nonce: u64,
    deadline: u64,
    reserve: u64,
    vertices: Vec<Vertex>,
}

impl Plan {
    pub fn new(chain: u64, nonce: u64, deadline: u64, vertices: Vec<Vertex>) -> Result<Self> {
        let n = vertices.len();
        require((2..=MAX_VERTICES).contains(&n), "vertex count")?;
        let mut reached = 1u16;
        for (i, v) in vertices.iter().enumerate() {
            require(
                !vertices[..i].iter().any(|u| u.account == v.account),
                "duplicate account",
            )?;
            require(reached & (1 << i) != 0, "unreachable vertex")?;
            require(
                if i == 0 {
                    v.weight == 0
                } else {
                    (1..=MAX_RESERVE).contains(&v.weight)
                },
                "nominal",
            )?;
            let allowed = (1u16 << n) - (1u16 << (i + 1));
            require(v.outgoing & !allowed == 0, "edge outside topological order")?;
            if i != 0 {
                for j in indices(v.outgoing) {
                    require(vertices[j].weight <= v.weight, "rising nominal")?;
                }
            }
            reached |= v.outgoing;
        }
        let mut plan = Self {
            chain,
            nonce,
            deadline,
            reserve: 0,
            vertices,
        };
        plan.reserve = plan.envelope(1)?;
        require(
            (MIN_RESERVE..=MAX_RESERVE).contains(&plan.reserve),
            "reserve outside limits",
        )?;
        Ok(plan)
    }

    pub const fn chain(&self) -> u64 {
        self.chain
    }
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }
    pub const fn reserve(&self) -> u64 {
        self.reserve
    }
    pub fn vertices(&self) -> &[Vertex] {
        &self.vertices
    }
    pub fn sponsor(&self) -> Id {
        self.vertices[0].account
    }
    pub fn id(&self) -> Id {
        Sha256::digest(self.encode()).into()
    }
    pub fn all(&self) -> u16 {
        (1 << self.vertices.len()) - 1
    }
    pub fn sinks(&self) -> u16 {
        self.vertices
            .iter()
            .enumerate()
            .fold(0, |mask, (i, v)| mask | (u16::from(v.outgoing == 0) << i))
    }

    pub fn weight(&self, mask: u16) -> u64 {
        indices(mask & self.all())
            .map(|i| self.vertices[i].weight)
            .sum()
    }

    /// Maximum possible *total* payout given observed sources (including root).
    /// Enumerate supersets directly. In a DAG, a predecessor for each non-root
    /// suffices for rooted reachability by induction on the vertex index.
    pub fn envelope(&self, sources: u16) -> Result<u64> {
        Ok(self.liability(sources)?.total)
    }

    /// The witness attains the bound in the fully openable model for any
    /// valid observed source mask. It is derived locally, never trusted on wire.
    pub fn liability(&self, sources: u16) -> Result<Liability> {
        require(
            sources & 1 == 1 && sources & !self.all() == 0,
            "source mask",
        )?;
        // Removing an optional sink preserves reachability and adds it to
        // the boundary. Its strictly positive weight rules it out of an optimum.
        let optional = self.all() & !sources & !self.sinks();
        let mut extra = optional;
        let mut best = Liability {
            inside: self.all(),
            recipients: 0,
            total: 0,
        };
        loop {
            let set = sources | extra;
            let heads = indices(set).fold(0u16, |m, i| m | self.vertices[i].outgoing);
            if set & !(1 | heads) == 0 {
                let recipients = heads & !set;
                let total = self.weight(recipients);
                // Descending submask order makes the last equal result canonical.
                if total >= best.total {
                    best = Liability {
                        inside: set,
                        recipients,
                        total,
                    };
                }
            }
            if extra == 0 {
                break;
            }
            extra = (extra - 1) & optional;
        }
        Ok(best)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"CFP1".to_vec();
        for x in [self.chain, self.nonce, self.deadline, self.reserve] {
            out.extend(x.to_be_bytes());
        }
        out.push(self.vertices.len() as u8);
        for v in &self.vertices {
            out.extend(v.account);
            out.extend(v.weight.to_be_bytes());
            out.extend(v.outgoing.to_be_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut input = Reader::new(raw, b"CFP1")?;
        let (chain, nonce, deadline, reserve) =
            (input.long()?, input.long()?, input.long()?, input.long()?);
        let n = usize::from(input.byte()?);
        require(
            (2..=MAX_VERTICES).contains(&n) && raw.len() == 37 + 42 * n,
            "plan length",
        )?;
        let mut vertices = Vec::with_capacity(n);
        for _ in 0..n {
            vertices.push(Vertex {
                account: input.array()?,
                weight: input.long()?,
                outgoing: input.short()?,
            });
        }
        input.done()?;
        let result = Self::new(chain, nonce, deadline, vertices)?;
        if result.reserve != reserve {
            return Err(Error("incorrect signed reserve"));
        }
        Ok(result)
    }
}

pub(crate) fn indices(mut mask: u16) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(index)
    })
}
