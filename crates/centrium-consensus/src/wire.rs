use bytes::BufMut;
use centrium_types::{Block, Hash32};
use commonware_codec::{
    Buf, DecodeExt, EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::sha256::Digest as Sha256Digest;

/// Dedicated `commonware-p2p` channel carrying full blocks and missing-block requests.
///
/// Channels `0`, `1`, and `2` are reserved for Simplex votes, certificates, and resolver.
pub const BLOCK_CHANNEL: commonware_p2p::Channel = 3;

const TAG_BLOCK_ANNOUNCE: u8 = 0x01;
const TAG_BLOCK_REQUEST_BY_HASH: u8 = 0x02;

/// Converts a 32-byte Centrium [`Hash32`] into a Commonware `Sha256` digest.
pub const fn hash32_to_digest(hash: Hash32) -> Sha256Digest {
    Sha256Digest(hash.0)
}

/// Converts a Commonware `Sha256` digest into a 32-byte Centrium [`Hash32`].
pub const fn digest_to_hash32(digest: Sha256Digest) -> Hash32 {
    Hash32(digest.0)
}

/// Wire message exchanged over [`BLOCK_CHANNEL`] for block propagation and catch-up sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockNetMsg {
    /// Full proposed or requested [`Block`].
    BlockAnnounce(Block),
    /// Request a missing block by its canonical `block_hash`.
    BlockRequestByHash(Hash32),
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
    }
}
