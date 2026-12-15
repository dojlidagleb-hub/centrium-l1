use crate::{Binding, Error, MAX_PAYLOAD, Path, Plan, Reader, Result, require};

/// Transfer the indicated gross credits from the sponsor's locked balance.
/// A fee, if any, is accounted for by the outer L1 transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub paid: u16,
    pub refund: u64,
    pub released: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Book {
    plan: Plan,
    rows: Vec<Option<Binding>>,
    edges: Vec<u16>,
    locked: u64,
    closed: bool,
}

impl Book {
    pub fn new(plan: Plan) -> Self {
        let n = plan.vertices().len();
        Self {
            locked: plan.reserve(),
            plan,
            rows: vec![None; n],
            edges: vec![0; n],
            closed: false,
        }
    }
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }
    pub const fn closed(&self) -> bool {
        self.closed
    }
    pub const fn locked(&self) -> u64 {
        self.locked
    }
    pub fn ready(&self) -> bool {
        !self.closed && self.rows.iter().all(Option::is_some)
    }
    pub fn edges(&self) -> &[u16] {
        &self.edges
    }
    pub fn rows(&self) -> &[Option<Binding>] {
        &self.rows
    }

    pub fn binding(&self, index: usize) -> Result<&Binding> {
        self.rows
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(Error("unregistered device"))
    }

    /// The caller checks the hybrid signature and the account at this index.
    pub fn bind(&mut self, row: Binding) -> Result<()> {
        require(!self.closed, "plan closed")?;
        row.validate(&self.plan)?;
        let i = usize::from(row.index());
        require(self.rows[i].is_none(), "row already bound")?;
        require(
            !self
                .rows
                .iter()
                .flatten()
                .any(|r| r.device() == row.device()),
            "duplicate device key",
        )?;
        self.rows[i] = Some(row);
        Ok(())
    }

    fn sources_for(edges: &[u16]) -> u16 {
        edges
            .iter()
            .enumerate()
            .fold(1, |mask, (i, &e)| mask | (u16::from(e != 0) << i))
    }
    fn terminals_for(edges: &[u16]) -> u16 {
        let heads = edges.iter().fold(0, |m, e| m | e);
        heads & !Self::sources_for(edges)
    }
    pub fn sources(&self) -> u16 {
        Self::sources_for(&self.edges)
    }
    pub fn terminals(&self) -> u16 {
        Self::terminals_for(&self.edges)
    }
    pub fn paid(&self) -> u16 {
        if self.closed {
            self.terminals()
        } else {
            self.terminals() & self.plan.sinks()
        }
    }
    pub fn refunded(&self) -> u64 {
        self.plan.reserve() - self.locked - self.plan.weight(self.paid())
    }
    pub fn forks(&self) -> u16 {
        self.edges.iter().enumerate().fold(0, |mask, (i, &e)| {
            mask | (u16::from(e.count_ones() >= 2) << i)
        })
    }

    fn difference(&self, new_paid: u16, new_locked: u64) -> Result<Change> {
        require(self.paid() & !new_paid == 0, "attempted reversal")?;
        let paid = new_paid & !self.paid();
        let released = self
            .locked
            .checked_sub(new_locked)
            .ok_or(Error("reserve increased"))?;
        let refund = released
            .checked_sub(self.plan.weight(paid))
            .ok_or(Error("underfunded"))?;
        Ok(Change {
            paid,
            refund,
            released,
        })
    }

    /// Join *all* newly proven edges, including paths to an already paid sink.
    pub fn present(&mut self, path: &Path) -> Result<Change> {
        path.verify(self)?;
        let mut next = self.edges.clone();
        for (i, j) in path.edges() {
            next[i] |= 1 << j;
        }
        require(next != self.edges, "no new edges")?;
        let paid = Self::terminals_for(&next) & self.plan.sinks();
        let envelope = self.plan.envelope(Self::sources_for(&next))?;
        let locked = envelope
            .checked_sub(self.plan.weight(paid))
            .ok_or(Error("insufficient envelope"))?;
        let change = self.difference(paid, locked)?;
        self.edges = next;
        self.locked = locked;
        Ok(change)
    }

    /// This transition is triggered by the block scheduler, never by client time.
    pub fn close(&mut self) -> Result<Change> {
        require(!self.closed, "already closed")?;
        let change = self.difference(self.terminals(), 0)?;
        self.closed = true;
        self.locked = 0;
        self.rows.fill(None);
        Ok(change)
    }

    /// State codec independent of serde. Closed books discard the commitments.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"CFS1".to_vec();
        out.extend(self.locked.to_be_bytes());
        out.push(u8::from(self.closed));
        let raw = self.plan.encode();
        out.extend((raw.len() as u16).to_be_bytes());
        out.extend(raw);
        for (&mask, row) in self.edges.iter().zip(&self.rows) {
            out.extend(mask.to_be_bytes());
            if let Some(binding) = row {
                let wire = binding.encode();
                out.extend((wire.len() as u16).to_be_bytes());
                out.extend(wire);
            } else {
                out.extend([0, 0]);
            }
        }
        out
    }

    /// Read only the fixed fields needed by the block supply audit. The complete
    /// book is validated on each mutation. Never use this as a proof verifier.
    pub fn stored_liability(raw: &[u8]) -> Result<([u8; 32], u64)> {
        let mut input = Reader::new(raw, b"CFS1")?;
        let amount = input.long()?;
        require(input.byte()? == 0, "inactive live escrow")?;
        let len = input.short()? as usize;
        let mut plan = Reader::new(input.take(len)?, b"CFP1")?;
        plan.take(24)?;
        require(plan.long()? >= amount, "stored lock exceeds reserve")?;
        plan.byte()?;
        Ok((plan.array()?, amount))
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let mut input = Reader::new(raw, b"CFS1")?;
        let stored_lock = input.long()?;
        let closed = input.byte()?;
        require(closed < 2, "closed flag")?;
        let len = input.short()? as usize;
        require(len <= MAX_PAYLOAD, "plan length")?;
        let mut book = Self::new(Plan::decode(input.take(len)?)?);
        let mut reached = 1u16;
        for i in 0..book.edges.len() {
            let edges = input.short()?;
            require(
                edges & !book.plan.vertices()[i].outgoing == 0
                    && (edges == 0 || reached & (1 << i) != 0),
                "invalid stored edges",
            )?;
            reached |= edges;
            book.edges[i] = edges;
            let len = input.short()? as usize;
            if len != 0 {
                require(closed == 0 && len <= MAX_PAYLOAD, "stored row length")?;
                let row = Binding::decode(input.take(len)?)?;
                require(row.index() as usize == i, "row order")?;
                book.bind(row)?;
            }
        }
        input.done()?;
        book.closed = closed == 1;
        require(book.closed || reached == 1 || book.ready(), "missing rows")?;
        let expected = if book.closed {
            0
        } else {
            book.plan
                .envelope(book.sources())?
                .checked_sub(book.plan.weight(book.paid()))
                .ok_or(Error("inconsistent stored reserve"))?
        };
        require(stored_lock == expected, "incorrect stored lock")?;
        book.locked = stored_lock;
        Ok(book)
    }
}
