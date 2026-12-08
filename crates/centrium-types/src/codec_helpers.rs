#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Canonical `commonware-codec` serialization helpers for `centrium-crypto` primitives.

use bytes::BufMut;
use centrium_crypto::{
    AlgId, CHAINED_SIG_LEN, ChainedSignature, ED25519_PK_LEN, ED25519_SIG_LEN, KeyEntry, KeyRef,
    MLDSA65_PK_LEN, PK_HASH_TAG_LEN, SLH_PK_LEN, SLH_SIG_LEN, SlhPublicKey, SlhSignature,
};
use commonware_codec::{Buf, EncodeSize, Error as CodecError, RangeCfg, Read, ReadExt, Write};

fn read_exact_vec(buf: &mut impl Buf, len: usize) -> Result<Vec<u8>, CodecError> {
    if buf.remaining() < len {
        return Err(CodecError::EndOfBuffer);
    }
    let mut out = vec![0u8; len];
    buf.copy_to_slice(&mut out);
    Ok(out)
}

/// Returns the encoded byte length of a [`KeyEntry`].
pub fn encode_size_key_entry(entry: &KeyEntry) -> usize {
    1 + match entry {
        KeyEntry::Hybrid { pk_ed, pk_mldsa } => pk_ed.encode_size() + pk_mldsa.encode_size(),
        KeyEntry::SlhDsa { pk_slh } => pk_slh.encode_size(),
    }
}

/// Writes a [`KeyEntry`] to `buf`.
pub fn write_key_entry(entry: &KeyEntry, buf: &mut impl BufMut) {
    entry.alg_id().as_u8().write(buf);
    match entry {
        KeyEntry::Hybrid { pk_ed, pk_mldsa } => {
            pk_ed.write(buf);
            pk_mldsa.write(buf);
        }
        KeyEntry::SlhDsa { pk_slh } => {
            pk_slh.write(buf);
        }
    }
}

/// Reads a bounded [`KeyEntry`] from `buf`.
pub fn read_key_entry(buf: &mut impl Buf) -> Result<KeyEntry, CodecError> {
    let alg_byte = u8::read(buf)?;
    let alg = AlgId::try_from(alg_byte).map_err(|_| CodecError::InvalidEnum(alg_byte))?;
    match alg {
        AlgId::HybridEd25519MlDsa65 => {
            let pk_ed = <[u8; ED25519_PK_LEN]>::read(buf)?;
            let pk_mldsa = Vec::<u8>::read_cfg(buf, &(RangeCfg::exact(MLDSA65_PK_LEN), ()))?;
            Ok(KeyEntry::Hybrid { pk_ed, pk_mldsa })
        }
        AlgId::SlhDsaSha2_192s => {
            let pk_slh = Vec::<u8>::read_cfg(buf, &(RangeCfg::exact(SLH_PK_LEN), ()))?;
            Ok(KeyEntry::SlhDsa { pk_slh })
        }
    }
}

/// Returns the encoded byte length of a [`KeyRef`].
pub fn encode_size_key_ref(key_ref: &KeyRef) -> usize {
    1 + match key_ref {
        KeyRef::Inline(entry) => encode_size_key_entry(entry),
        KeyRef::Id { pk_id, pk_hash_tag } => pk_id.encode_size() + pk_hash_tag.encode_size(),
    }
}

/// Writes a [`KeyRef`] to `buf`.
pub fn write_key_ref(key_ref: &KeyRef, buf: &mut impl BufMut) {
    match key_ref {
        KeyRef::Inline(entry) => {
            0x01u8.write(buf);
            write_key_entry(entry, buf);
        }
        KeyRef::Id { pk_id, pk_hash_tag } => {
            0x02u8.write(buf);
            pk_id.write(buf);
            pk_hash_tag.write(buf);
        }
    }
}

/// Reads a bounded [`KeyRef`] from `buf`.
pub fn read_key_ref(buf: &mut impl Buf) -> Result<KeyRef, CodecError> {
    match u8::read(buf)? {
        0x01 => Ok(KeyRef::Inline(read_key_entry(buf)?)),
        0x02 => {
            let pk_id = u32::read(buf)?;
            let pk_hash_tag = <[u8; PK_HASH_TAG_LEN]>::read(buf)?;
            Ok(KeyRef::Id { pk_id, pk_hash_tag })
        }
        other => Err(CodecError::InvalidEnum(other)),
    }
}

/// Returns the fixed encoded byte length of a [`ChainedSignature`] (`3373`).
pub const fn encode_size_chained_sig() -> usize {
    CHAINED_SIG_LEN
}

/// Writes a [`ChainedSignature`] (`sig_ed[64] || sig_pq[3309]`) to `buf`.
pub fn write_chained_sig(sig: &ChainedSignature, buf: &mut impl BufMut) {
    sig.sig_ed().write(buf);
    buf.put_slice(sig.sig_pq());
}

/// Reads a fixed-length [`ChainedSignature`] from `buf`.
pub fn read_chained_sig(buf: &mut impl Buf) -> Result<ChainedSignature, CodecError> {
    let sig_ed = <[u8; ED25519_SIG_LEN]>::read(buf)?;
    let sig_pq = read_exact_vec(buf, CHAINED_SIG_LEN - ED25519_SIG_LEN)?;
    ChainedSignature::new(sig_ed, sig_pq)
        .map_err(|_| CodecError::Invalid("ChainedSignature", "invalid signature length"))
}

/// Returns the fixed encoded byte length of a [`SlhPublicKey`] (`48`).
pub const fn encode_size_slh_pk() -> usize {
    SLH_PK_LEN
}

/// Writes a [`SlhPublicKey`] (`48` bytes) to `buf`.
pub fn write_slh_pk(pk: &SlhPublicKey, buf: &mut impl BufMut) {
    pk.as_bytes().write(buf);
}

/// Reads a fixed-length [`SlhPublicKey`] from `buf`.
pub fn read_slh_pk(buf: &mut impl Buf) -> Result<SlhPublicKey, CodecError> {
    let bytes = <[u8; SLH_PK_LEN]>::read(buf)?;
    SlhPublicKey::from_bytes(&bytes)
        .map_err(|_| CodecError::Invalid("SlhPublicKey", "invalid SLH-DSA public key"))
}

/// Returns the fixed encoded byte length of a [`SlhSignature`] (`16224`).
pub const fn encode_size_slh_sig() -> usize {
    SLH_SIG_LEN
}

/// Writes a [`SlhSignature`] (`16224` bytes) to `buf`.
pub fn write_slh_sig(sig: &SlhSignature, buf: &mut impl BufMut) {
    buf.put_slice(sig.as_bytes());
}

/// Reads a fixed-length [`SlhSignature`] from `buf`.
pub fn read_slh_sig(buf: &mut impl Buf) -> Result<SlhSignature, CodecError> {
    let bytes = read_exact_vec(buf, SLH_SIG_LEN)?;
    SlhSignature::from_bytes(&bytes)
        .map_err(|_| CodecError::Invalid("SlhSignature", "invalid SLH-DSA signature"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use centrium_crypto::{HybridKeypair, SlhKeypair};
    use commonware_codec::Copying;

    #[test]
    fn roundtrip_key_entry_key_ref_and_signatures() {
        let hybrid = HybridKeypair::from_seeds([1u8; 32], [2u8; 32]).expect("hybrid");
        let slh = SlhKeypair::from_seeds([3u8; 24], [4u8; 24], [5u8; 24]).expect("slh");

        let entry_h = hybrid.public_key().to_key_entry();
        let mut buf = BytesMut::with_capacity(encode_size_key_entry(&entry_h));
        write_key_entry(&entry_h, &mut buf);
        assert_eq!(buf.len(), encode_size_key_entry(&entry_h));
        let mut reader = Copying(buf.as_ref());
        assert_eq!(read_key_entry(&mut reader).expect("decode"), entry_h);

        let ref_inline = KeyRef::Inline(entry_h.clone());
        let mut buf_r = BytesMut::with_capacity(encode_size_key_ref(&ref_inline));
        write_key_ref(&ref_inline, &mut buf_r);
        assert_eq!(
            read_key_ref(&mut Copying(buf_r.as_ref())).expect("decode"),
            ref_inline
        );

        let ref_id = KeyRef::Id {
            pk_id: 42,
            pk_hash_tag: entry_h.pk_hash_tag().expect("tag"),
        };
        let mut buf_id = BytesMut::with_capacity(encode_size_key_ref(&ref_id));
        write_key_ref(&ref_id, &mut buf_id);
        assert_eq!(
            read_key_ref(&mut Copying(buf_id.as_ref())).expect("decode"),
            ref_id
        );

        let sig_c = hybrid.sign_chained_deterministic(&[7u8; 64]).expect("sig");
        let mut buf_c = BytesMut::with_capacity(encode_size_chained_sig());
        write_chained_sig(&sig_c, &mut buf_c);
        assert_eq!(buf_c.len(), CHAINED_SIG_LEN);
        assert_eq!(
            read_chained_sig(&mut Copying(buf_c.as_ref())).expect("decode"),
            sig_c
        );

        let mut buf_spk = BytesMut::with_capacity(encode_size_slh_pk());
        write_slh_pk(slh.public_key(), &mut buf_spk);
        assert_eq!(
            read_slh_pk(&mut Copying(buf_spk.as_ref())).expect("decode"),
            *slh.public_key()
        );

        let sig_s = slh.sign_deterministic(&[8u8; 64]).expect("slh sig");
        let mut buf_ss = BytesMut::with_capacity(encode_size_slh_sig());
        write_slh_sig(&sig_s, &mut buf_ss);
        assert_eq!(buf_ss.len(), SLH_SIG_LEN);
        assert_eq!(
            read_slh_sig(&mut Copying(buf_ss.as_ref())).expect("decode"),
            sig_s
        );
    }

    #[test]
    fn rejects_invalid_tags_and_truncated_buffers() {
        assert!(read_key_entry(&mut Copying(&[0xffu8][..])).is_err());
        assert!(read_key_ref(&mut Copying(&[0x03u8][..])).is_err());
        assert!(read_chained_sig(&mut Copying(&[0u8; 100][..])).is_err());
        assert!(read_slh_pk(&mut Copying(&[0u8; 47][..])).is_err());
        assert!(read_slh_sig(&mut Copying(&[0u8; 100][..])).is_err());
    }
}
