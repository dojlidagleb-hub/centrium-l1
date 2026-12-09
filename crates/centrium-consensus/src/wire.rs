use bytes::BufMut;
use centrium_types::{Block, Hash32, SignedTx};
use commonware_codec::{
    Buf, DecodeExt, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;

use crate::checkpoint::{
    MAX_CHECKPOINT_SIGNERS, SlhCheckpoint, SlhCheckpointBody, SlhCheckpointSignature,
};

/// Dedicated `commonware-p2p` channel carrying full blocks, missing-block requests,
/// SLH checkpoints, and gossiped transactions.
///
/// Channels `0`, `1`, and `2` are reserved for Simplex votes, certificates, and resolver.
pub const BLOCK_CHANNEL: commonware_p2p::Channel = 3;

const TAG_BLOCK_ANNOUNCE: u8 = 0x01;
const TAG_BLOCK_REQUEST_BY_HASH: u8 = 0x02;
const TAG_SLH_CHECKPOINT_PARTIAL: u8 = 0x03;
const TAG_SLH_CHECKPOINT: u8 = 0x04;
const TAG_TX_GOSSIP: u8 = 0x05;

/// Converts a 32-byte Centrium [`Hash32`] into a Commonware `Sha256` digest.
pub const fn hash32_to_digest(hash: Hash32) -> Sha256Digest {
    Sha256Digest(hash.0)
}

/// Converts a Commonware `Sha256` digest into a 32-byte Centrium [`Hash32`].
pub const fn digest_to_hash32(digest: Sha256Digest) -> Hash32 {
    Hash32(digest.0)
}

/// Wire message exchanged over [`BLOCK_CHANNEL`] for block propagation, sync, and SLH checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockNetMsg {
    /// Full proposed or requested [`Block`].
    BlockAnnounce(Block),
    /// Request a missing block by its canonical `block_hash`.
    BlockRequestByHash(Hash32),
    /// Individual validator's `SLH-DSA-SHA2-192s` signature contribution for a checkpoint body.
    SlhCheckpointPartial {
        /// Canonical checkpoint height, block hash, and state root body.
        body: SlhCheckpointBody,
        /// Validator's cold `SLH-DSA-SHA2-192s` signature contribution.
        signature: SlhCheckpointSignature,
    },
    /// Completed `2f+1` `SLH-DSA-SHA2-192s` finality checkpoint certificate.
    SlhCheckpoint(SlhCheckpoint),
    /// Gossiped signed transaction submitted via local RPC for cluster-wide mempool inclusion.
    TxGossip(SignedTx),
}

impl BlockNetMsg {
    /// Decodes a [`BlockNetMsg`] from an exact byte slice.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(commonware_codec::Copying(bytes))
    }
}

impl EncodeSize for BlockNetMsg {
    fn encode_size(&self) -> usize {
        u8::SIZE
            + match self {
                Self::BlockAnnounce(block) => block.encode_size(),
                Self::BlockRequestByHash(hash) => hash.encode_size(),
                Self::SlhCheckpointPartial { body, signature } => {
                    body.encode_size() + signature.encode_size()
                }
                Self::SlhCheckpoint(checkpoint) => checkpoint.encode_size(),
                Self::TxGossip(tx) => tx.encode_size(),
            }
    }
}

impl Write for BlockNetMsg {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::BlockAnnounce(block) => {
                TAG_BLOCK_ANNOUNCE.write(buf);
                block.write(buf);
            }
            Self::BlockRequestByHash(hash) => {
                TAG_BLOCK_REQUEST_BY_HASH.write(buf);
                hash.write(buf);
            }
            Self::SlhCheckpointPartial { body, signature } => {
                TAG_SLH_CHECKPOINT_PARTIAL.write(buf);
                body.write(buf);
                signature.write(buf);
            }
            Self::SlhCheckpoint(checkpoint) => {
                TAG_SLH_CHECKPOINT.write(buf);
                checkpoint.write(buf);
            }
            Self::TxGossip(tx) => {
                TAG_TX_GOSSIP.write(buf);
                tx.write(buf);
            }
        }
    }
}

impl Read for BlockNetMsg {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        match tag {
            TAG_BLOCK_ANNOUNCE => Ok(Self::BlockAnnounce(Block::read(buf)?)),
            TAG_BLOCK_REQUEST_BY_HASH => Ok(Self::BlockRequestByHash(Hash32::read(buf)?)),
            TAG_SLH_CHECKPOINT_PARTIAL => Ok(Self::SlhCheckpointPartial {
                body: SlhCheckpointBody::read(buf)?,
                signature: SlhCheckpointSignature::read(buf)?,
            }),
            TAG_SLH_CHECKPOINT => Ok(Self::SlhCheckpoint(SlhCheckpoint::read_cfg(
                buf,
                &MAX_CHECKPOINT_SIGNERS,
            )?)),
            TAG_TX_GOSSIP => Ok(Self::TxGossip(SignedTx::read(buf)?)),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use centrium_types::{AccountId, BlockHeader, merkle_root};
    use commonware_codec::Encode;

    use super::*;

    #[test]
    fn block_net_msg_roundtrip_and_invalid_tag_rejection() {
        let h = Hash32([0x42; 32]);
        assert_eq!(digest_to_hash32(hash32_to_digest(h)), h);

        let req = BlockNetMsg::BlockRequestByHash(h);
        let enc_req = req.encode();
        assert_eq!(enc_req.len(), req.encode_size());
        assert_eq!(
            BlockNetMsg::decode_bytes(enc_req.as_ref()).expect("decode req"),
            req
        );

        let blk = Block {
            header: BlockHeader {
                height: 1,
                parent: h,
                timestamp_ms: 1_700_000_001_000,
                state_root: Hash32([0x11; 32]),
                tx_root: merkle_root(&[]),
                proposer: AccountId([0x22; 32]),
            },
            txs: Vec::new(),
        };
        let ann = BlockNetMsg::BlockAnnounce(blk);
        let enc_ann = ann.encode();
        assert_eq!(enc_ann.len(), ann.encode_size());
        assert_eq!(
            BlockNetMsg::decode_bytes(enc_ann.as_ref()).expect("decode ann"),
            ann
        );

        assert!(matches!(
            BlockNetMsg::decode_bytes(&[0x99, 0x00]),
            Err(CodecError::InvalidEnum(0x99))
        ));

        let kps: Vec<_> = (1..=4_u8)
            .map(|seed| {
                centrium_crypto::SlhKeypair::from_seeds(
                    [seed; centrium_crypto::SLH_SEED_PART_LEN],
                    [seed.wrapping_add(1); centrium_crypto::SLH_SEED_PART_LEN],
                    [seed.wrapping_add(2); centrium_crypto::SLH_SEED_PART_LEN],
                )
                .expect("slh keypair")
            })
            .collect();
        let pks: Vec<_> = kps.iter().map(|kp| *kp.public_key()).collect();
        let body = SlhCheckpointBody {
            chain_id: 7,
            epoch: 0,
            height: 3_600,
            block_hash: h,
            state_root: Hash32([0x55; 32]),
            is_epoch_boundary: false,
        };
        let p0 = SlhCheckpoint::sign_partial(&body, 0, &kps[0]).expect("p0");
        let p1 = SlhCheckpoint::sign_partial(&body, 1, &kps[1]).expect("p1");
        let p2 = SlhCheckpoint::sign_partial(&body, 2, &kps[2]).expect("p2");

        let partial_msg = BlockNetMsg::SlhCheckpointPartial {
            body,
            signature: p0.clone(),
        };
        let enc_partial = partial_msg.encode();
        assert_eq!(enc_partial.len(), partial_msg.encode_size());
        assert_eq!(
            BlockNetMsg::decode_bytes(enc_partial.as_ref()).expect("decode partial"),
            partial_msg
        );

        let ckpt = SlhCheckpoint::assemble(body, &[p0, p1, p2], &pks).expect("assemble");
        let ckpt_msg = BlockNetMsg::SlhCheckpoint(ckpt);
        let enc_ckpt = ckpt_msg.encode();
        assert_eq!(enc_ckpt.len(), ckpt_msg.encode_size());
        assert_eq!(
            BlockNetMsg::decode_bytes(enc_ckpt.as_ref()).expect("decode ckpt"),
            ckpt_msg
        );

        let tx_kp =
            centrium_crypto::HybridKeypair::from_seeds([0x07; 32], [0x08; 32]).expect("tx keypair");
        let tx = centrium_types::Tx {
            chain_id: 7,
            sender: AccountId([0x11; 32]),
            nonce: 0,
            fee: 1_000_000,
            kind: centrium_types::TxKind::Freeze {
                account: AccountId([0x11; 32]),
            },
        };
        let sig = tx_kp
            .sign_chained_deterministic(&[0xaa; 64])
            .expect("tx sig");
        let gossip_msg = BlockNetMsg::TxGossip(SignedTx {
            tx,
            signature: centrium_types::TxSignature::Hot(sig),
        });
        let enc_gossip = gossip_msg.encode();
        assert_eq!(enc_gossip.len(), gossip_msg.encode_size());
        assert_eq!(
            BlockNetMsg::decode_bytes(enc_gossip.as_ref()).expect("decode gossip"),
            gossip_msg
        );
    }
}
