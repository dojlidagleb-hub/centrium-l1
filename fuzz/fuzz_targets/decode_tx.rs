#![no_main]

use centrium_types::{
    Account, AccountId, AccountPolicy, Block, BlockHeader, Pending, SignedTx, Tx,
};
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use libfuzzer_sys::fuzz_target;

fn fuzz_roundtrip<T>(data: &[u8]) -> Option<T>
where
    T: Encode + Decode<Cfg = ()> + PartialEq + core::fmt::Debug,
{
    let val = T::decode(Copying(data)).ok()?;
    let encoded = val.encode();
    assert_eq!(encoded.len(), val.encode_size());
    let redecoded = T::decode(Copying(encoded.as_ref())).expect("canonical re-decode");
    assert_eq!(redecoded, val);
    Some(val)
}

fuzz_target!(|data: &[u8]| {
    if let Some(stx) = fuzz_roundtrip::<SignedTx>(data) {
        let _ = stx.tx_hash();
    }
    let _ = fuzz_roundtrip::<Tx>(data);
    if let Some(blk) = fuzz_roundtrip::<Block>(data) {
        let _ = blk.compute_tx_root();
        let _ = blk.header.block_hash();
    }
    if let Some(hdr) = fuzz_roundtrip::<BlockHeader>(data) {
        let _ = hdr.block_hash();
    }
    let _ = fuzz_roundtrip::<Account>(data);
    if let Some(pol) = fuzz_roundtrip::<AccountPolicy>(data) {
        let _ = AccountId::from_policy(&pol);
    }
    let _ = fuzz_roundtrip::<Pending>(data);
});
