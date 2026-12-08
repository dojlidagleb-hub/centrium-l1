#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ids::{AccountId, Hash32, MAX_TXS_PER_BLOCK, merkle_root};
use crate::tx::SignedTx;

/// Centrium L1 block header (`144` fixed bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Block height (`0` for genesis).
    pub height: u64,
    /// Parent block hash (`Hash32::ZERO` for genesis).
    pub parent: Hash32,
    /// Consensus block timestamp in Unix milliseconds (Part E: never read wall clock in state).
    pub timestamp_ms: u64,
    /// Binary SHA-256 Merkle root of the post-block state.
    pub state_root: Hash32,
    /// Binary SHA-256 Merkle root of `txs`.
    pub tx_root: Hash32,
    /// Block proposer validator account (receives tips above `min_base_fee`).
    pub proposer: AccountId,
}

impl BlockHeader {
    /// Computes the canonical block hash (`SHA-256("CRX-BLK" || encode(self))`).
    pub fn block_hash(&self) -> Hash32 {
        let encoded = self.encode();
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"CRX-BLK")
            .chain_update(encoded.as_ref())
            .finalize()
            .into();
        Hash32(digest)
    }

    /// Decodes a [`BlockHeader`] from an exact byte slice.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl FixedSize for BlockHeader {
    const SIZE: usize =
        u64::SIZE + Hash32::SIZE + u64::SIZE + Hash32::SIZE + Hash32::SIZE + AccountId::SIZE;
}

impl Write for BlockHeader {
    fn write(&self, buf: &mut impl BufMut) {
        self.height.write(buf);
        self.parent.write(buf);
        self.timestamp_ms.write(buf);
        self.state_root.write(buf);
        self.tx_root.write(buf);
        self.proposer.write(buf);
    }
}

impl Read for BlockHeader {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            height: u64::read(buf)?,
            parent: Hash32::read(buf)?,
            timestamp_ms: u64::read(buf)?,
            state_root: Hash32::read(buf)?,
            tx_root: Hash32::read(buf)?,
            proposer: AccountId::read(buf)?,
        })
    }
}

/// Centrium L1 block containing header and bounded list of signed transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Block header.
    pub header: BlockHeader,
    /// Ordered transactions (`Lane0` strictly before `Lane1`, `0..=MAX_TXS_PER_BLOCK`).
    pub txs: Vec<SignedTx>,
}

impl Block {
    /// Computes the canonical SHA-256 Merkle root over all transactions in this block.
    pub fn compute_tx_root(&self) -> Hash32 {
        let hashes: Vec<Hash32> = self.txs.iter().map(SignedTx::tx_hash).collect();
        merkle_root(&hashes)
    }

    /// Decodes a [`Block`] from an exact byte slice, enforcing `MAX_TXS_PER_BLOCK`.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.header.encode_size() + self.txs.encode_size()
    }
}

impl Write for Block {
    fn write(&self, buf: &mut impl BufMut) {
        self.header.write(buf);
        self.txs.write(buf);
    }
}

impl Read for Block {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let header = BlockHeader::read(buf)?;
        let txs = Vec::<SignedTx>::read_cfg(buf, &(RangeCfg::new(0..=MAX_TXS_PER_BLOCK), ()))?;
        Ok(Self { header, txs })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{Tx, TxKind, TxSignature};
    use centrium_crypto::HybridKeypair;

    #[test]
    fn block_header_and_block_roundtrip() {
        let kp = HybridKeypair::from_seeds([1u8; 32], [2u8; 32]).expect("hybrid");
        let sig = kp.sign_chained_deterministic(&[3u8; 64]).expect("sig");
        let stx = SignedTx {
            tx: Tx {
                chain_id: 1,
                sender: AccountId([4u8; 32]),
                nonce: 0,
                fee: 500,
                kind: TxKind::Transfer {
                    to: AccountId([5u8; 32]),
                    amount: 1_000_000,
                },
            },
            signature: TxSignature::Hot(sig),
        };

        let tx_root = merkle_root(&[stx.tx_hash()]);
        let header = BlockHeader {
            height: 1,
            parent: Hash32::ZERO,
            timestamp_ms: 1_765_000_000_000,
            state_root: Hash32([9u8; 32]),
            tx_root,
            proposer: AccountId([4u8; 32]),
        };
        let enc_h = header.encode();
        assert_eq!(enc_h.len(), BlockHeader::SIZE);
        assert_eq!(BlockHeader::SIZE, 144);
        assert_eq!(
            BlockHeader::decode_bytes(enc_h.as_ref()).expect("decode header"),
            header
        );

        let block = Block {
            header,
            txs: vec![stx],
        };
        assert_eq!(block.compute_tx_root(), tx_root);
        let enc_b = block.encode();
        assert_eq!(enc_b.len(), block.encode_size());
        assert_eq!(
            Block::decode_bytes(enc_b.as_ref()).expect("decode block"),
            block
        );
    }

    #[test]
    fn rejects_oversized_block_tx_count_before_allocating() {
        // Empty header (144 zero bytes) followed by varint len > MAX_TXS_PER_BLOCK (4097 = 0x81 0x20).
        let mut raw = vec![0u8; BlockHeader::SIZE];
        raw.extend_from_slice(&[0x81, 0x20]);
        assert!(Block::decode_bytes(&raw).is_err());
    }
}
