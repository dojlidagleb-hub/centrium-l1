#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use core::fmt;

use bytes::BufMut;
use commonware_codec::{Buf, Error as CodecError, FixedSize, Read, ReadExt, Write};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Decimal precision of `$CRX` (`9` decimals).
pub const CRX_DECIMALS: u32 = 9;

/// Base units in `1 CRX` (`1_000_000_000`).
pub const ONE_CRX: u64 = 1_000_000_000;

/// Fixed total `$CRX` supply (`10^9 * 10^9 = 10^18` base units).
pub const TOTAL_SUPPLY: u64 = 1_000_000_000 * ONE_CRX;

/// Undo window duration in blocks (`43_200` blocks = 12 h at 1 s/block).
pub const UNDO_BLOCKS: u64 = 43_200;

/// Refundable deposit required for `CreateAccount` (`0.5 CRX`).
pub const CREATE_ACCOUNT_DEPOSIT: u64 = 500_000_000;

/// Cooldown in blocks after `Unfreeze` before a new `Freeze` is allowed (`60` blocks).
pub const UNFREEZE_COOLDOWN_BLOCKS: u64 = 60;

/// Maximum number of guardian accounts per policy (`0..=3`).
pub const MAX_GUARDIANS: usize = 3;

/// Maximum number of transactions permitted in a single block.
pub const MAX_TXS_PER_BLOCK: usize = 4_096;

/// A 32-byte SHA-256 digest used for transaction, pending, state, and block hashes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    /// Zero-initialized 32-byte hash.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs a [`Hash32`] from raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Hash32 {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl From<Hash32> for [u8; 32] {
    fn from(value: Hash32) -> Self {
        value.0
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({self})")
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl FixedSize for Hash32 {
    const SIZE: usize = 32;
}

impl Write for Hash32 {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl Read for Hash32 {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        <[u8; 32]>::read(buf).map(Self)
    }
}

/// Canonical 32-byte Centrium account identifier (`SHA-256("CRX-ACC" || encode(initial_policy))`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct AccountId(pub [u8; 32]);

impl AccountId {
    /// Zero-initialized account identifier.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Constructs an [`AccountId`] from raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the underlying 32-byte slice.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for AccountId {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl From<AccountId> for [u8; 32] {
    fn from(value: AccountId) -> Self {
        value.0
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({self})")
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl FixedSize for AccountId {
    const SIZE: usize = 32;
}

impl Write for AccountId {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.write(buf);
    }
}

impl Read for AccountId {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        <[u8; 32]>::read(buf).map(Self)
    }
}

/// Execution lane inside a block (all `Lane0` transactions precede `Lane1`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Lane {
    /// Security & recovery lane (`CancelPending`, `Freeze`, `Unfreeze`, `RotateKey`, `MigrateToSelf`).
    Lane0 = 0,
    /// Standard financial/account lane (`CreateAccount`, `Transfer`).
    Lane1 = 1,
}

impl FixedSize for Lane {
    const SIZE: usize = 1;
}

impl Write for Lane {
    fn write(&self, buf: &mut impl BufMut) {
        (*self as u8).write(buf);
    }
}

impl Read for Lane {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0 => Ok(Self::Lane0),
            1 => Ok(Self::Lane1),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// Computes a deterministic binary SHA-256 Merkle root over `leaves`.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        let empty: [u8; 32] = Sha256::new()
            .chain_update(b"CRX-MERKLE-EMPTY")
            .finalize()
            .into();
        return Hash32(empty);
    }

    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|h| {
            Sha256::new()
                .chain_update([0x00u8])
                .chain_update(h.0)
                .finalize()
                .into()
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = pair.get(1).copied().unwrap_or(left);
            let node: [u8; 32] = Sha256::new()
                .chain_update([0x01u8])
                .chain_update(left)
                .chain_update(right)
                .finalize()
                .into();
            next.push(node);
        }
        level = next;
    }

    Hash32(level[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, DecodeExt, Encode};

    #[test]
    fn hash32_account_id_and_lane_roundtrip() {
        let h = Hash32([0xab; 32]);
        let enc = h.encode();
        assert_eq!(enc.len(), 32);
        assert_eq!(Hash32::decode(Copying(enc.as_ref())).expect("decode"), h);

        let a = AccountId([0xcd; 32]);
        let enc_a = a.encode();
        assert_eq!(enc_a.len(), 32);
        assert_eq!(
            AccountId::decode(Copying(enc_a.as_ref())).expect("decode"),
            a
        );

        for lane in [Lane::Lane0, Lane::Lane1] {
            let enc_l = lane.encode();
            assert_eq!(enc_l.len(), 1);
            assert_eq!(Lane::decode(Copying(enc_l.as_ref())).expect("decode"), lane);
        }
        assert!(Lane::decode(Copying(&[2u8][..])).is_err());
    }

    #[test]
    fn merkle_root_handles_empty_odd_and_even_leaves() {
        let empty = merkle_root(&[]);
        let single = merkle_root(&[Hash32([1; 32])]);
        let two = merkle_root(&[Hash32([1; 32]), Hash32([2; 32])]);
        let three = merkle_root(&[Hash32([1; 32]), Hash32([2; 32]), Hash32([3; 32])]);
        assert_ne!(empty, single);
        assert_ne!(single, two);
        assert_ne!(two, three);
        assert_eq!(
            three,
            merkle_root(&[Hash32([1; 32]), Hash32([2; 32]), Hash32([3; 32])])
        );
    }
}
