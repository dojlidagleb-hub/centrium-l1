use centrium_types::{MAX_TXS_PER_BLOCK, SignedTx, TxKind, TxSignature};

use crate::error::ConsensusError;

/// Default maximum total gas per block (`10_000_000`).
pub const DEFAULT_MAX_BLOCK_GAS: u64 = 10_000_000;

/// Default maximum serialized payload bytes across block transactions (`2 MiB`).
pub const DEFAULT_MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;

/// Minimum `Lane0` gas reserve in basis points (`500` bps = `5%`).
pub const LANE0_MIN_GAS_RESERVE_BPS: u64 = 500;

/// Minimum byte reserve guaranteed exclusively for `Lane0` (`128 KiB`).
pub const LANE0_MIN_BYTE_RESERVE: usize = 128 * 1024;

/// Block capacity and `Lane0` emergency reserve configuration (Part C, M4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLimits {
    /// Maximum total execution gas across all transactions in a block.
    pub max_block_gas: u64,
    /// Maximum total canonical encoded transaction bytes in a block.
    pub max_block_bytes: usize,
    /// Maximum transaction count in a block (`<= MAX_TXS_PER_BLOCK`).
    pub max_txs: usize,
    /// Minimum gas reserved exclusively for `Lane0` (`>= 5%` of `max_block_gas`).
    pub lane0_reserve_gas: u64,
    /// Minimum bytes reserved exclusively for `Lane0` (`>= 128 KiB`).
    pub lane0_reserve_bytes: usize,
}

impl Default for BlockLimits {
    fn default() -> Self {
        Self {
            max_block_gas: DEFAULT_MAX_BLOCK_GAS,
            max_block_bytes: DEFAULT_MAX_BLOCK_BYTES,
            max_txs: MAX_TXS_PER_BLOCK,
            lane0_reserve_gas: DEFAULT_MAX_BLOCK_GAS.div_ceil(20),
            lane0_reserve_bytes: (DEFAULT_MAX_BLOCK_BYTES / 20).max(LANE0_MIN_BYTE_RESERVE),
        }
    }
}

impl BlockLimits {
    /// Builds validated [`BlockLimits`] deriving compliant `>= 5%` gas and `>= 128 KiB` byte reserves.
    pub fn new(
        max_block_gas: u64,
        max_block_bytes: usize,
        max_txs: usize,
    ) -> Result<Self, ConsensusError> {
        let lane0_reserve_gas = max_block_gas.div_ceil(20);
        let lane0_reserve_bytes = (max_block_bytes / 20).max(LANE0_MIN_BYTE_RESERVE);
        let limits = Self {
            max_block_gas,
            max_block_bytes,
            max_txs,
            lane0_reserve_gas,
            lane0_reserve_bytes,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Maximum gas usable by `Lane1` transactions (`max_block_gas - lane0_reserve_gas`).
    pub const fn lane1_max_gas(&self) -> u64 {
        self.max_block_gas.saturating_sub(self.lane0_reserve_gas)
    }

    /// Maximum encoded bytes usable by `Lane1` transactions (`max_block_bytes - lane0_reserve_bytes`).
    pub const fn lane1_max_bytes(&self) -> usize {
        self.max_block_bytes
            .saturating_sub(self.lane0_reserve_bytes)
    }

    /// Verifies that the configured `Lane0` reserve invariants hold.
    pub fn validate(&self) -> Result<(), ConsensusError> {
        if self.max_block_gas == 0 {
            return Err(ConsensusError::InvalidLimits(
                "max_block_gas must be non-zero".to_owned(),
            ));
        }
        if self.max_txs == 0 || self.max_txs > MAX_TXS_PER_BLOCK {
            return Err(ConsensusError::InvalidLimits(format!(
                "max_txs must be in 1..={MAX_TXS_PER_BLOCK}"
            )));
        }
        if self.lane0_reserve_gas > self.max_block_gas {
            return Err(ConsensusError::InvalidLimits(
                "lane0_reserve_gas exceeds max_block_gas".to_owned(),
            ));
        }
        let min_gas_reserve = self.max_block_gas.div_ceil(20);
        if self.lane0_reserve_gas < min_gas_reserve {
            return Err(ConsensusError::InvalidLimits(format!(
                "lane0_reserve_gas ({}) must be >= 5% of max_block_gas ({min_gas_reserve})",
                self.lane0_reserve_gas
            )));
        }
        if self.max_block_bytes < LANE0_MIN_BYTE_RESERVE {
            return Err(ConsensusError::InvalidLimits(format!(
                "max_block_bytes ({}) must be >= LANE0_MIN_BYTE_RESERVE ({LANE0_MIN_BYTE_RESERVE})",
                self.max_block_bytes
            )));
        }
        if self.lane0_reserve_bytes > self.max_block_bytes {
            return Err(ConsensusError::InvalidLimits(
                "lane0_reserve_bytes exceeds max_block_bytes".to_owned(),
            ));
        }
        if self.lane0_reserve_bytes < LANE0_MIN_BYTE_RESERVE {
            return Err(ConsensusError::InvalidLimits(format!(
                "lane0_reserve_bytes ({}) must be >= {LANE0_MIN_BYTE_RESERVE}",
                self.lane0_reserve_bytes
            )));
        }
        Ok(())
    }
}

/// Deterministic gas weight for block capacity accounting (`Lane0` reserve vs `Lane1`).
pub fn tx_gas(signed_tx: &SignedTx) -> u64 {
    let kind_cost = match &signed_tx.tx.kind {
        TxKind::Transfer { .. } => 21_000,
        // Bounded 12-vertex envelope search, device keys, indexed settlement writes.
        TxKind::Frontier { payload } => 100_000 + 20 * payload.len() as u64,
        TxKind::CreateAccount { .. } => 50_000,
        TxKind::CancelPending { .. } => 30_000,
        TxKind::Freeze { .. } => 25_000,
        TxKind::Unfreeze { .. } => 40_000,
        TxKind::RotateKey { .. } => 45_000,
        TxKind::MigrateToSelf { .. } => 50_000,
    };
    let sig_cost = match &signed_tx.signature {
        TxSignature::Hot(_) => 10_000,
        TxSignature::Recovery(_) => 25_000,
        TxSignature::Guardians(approvals) => 10_000u64.saturating_mul(approvals.len() as u64),
    };
    kind_cost + sig_cost
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_enforce_five_percent_gas_and_128kb_reserve() {
        let limits = BlockLimits::default();
        assert!(limits.validate().is_ok());
        assert_eq!(limits.lane0_reserve_gas, 500_000);
        assert_eq!(limits.lane0_reserve_bytes, 128 * 1024);
        assert_eq!(limits.lane1_max_gas(), 9_500_000);
        assert_eq!(limits.lane1_max_bytes(), 2 * 1024 * 1024 - 128 * 1024);
    }

    #[test]
    fn validate_rejects_under_reserved_lane0_limits() {
        let bad_gas = BlockLimits {
            lane0_reserve_gas: BlockLimits::default().lane0_reserve_gas - 1,
            ..BlockLimits::default()
        };
        assert!(matches!(
            bad_gas.validate(),
            Err(ConsensusError::InvalidLimits(_))
        ));

        let bad_bytes = BlockLimits {
            lane0_reserve_bytes: LANE0_MIN_BYTE_RESERVE - 1,
            ..BlockLimits::default()
        };
        assert!(matches!(
            bad_bytes.validate(),
            Err(ConsensusError::InvalidLimits(_))
        ));

        assert!(BlockLimits::new(100_000, LANE0_MIN_BYTE_RESERVE - 1, 10).is_err());
    }
}
