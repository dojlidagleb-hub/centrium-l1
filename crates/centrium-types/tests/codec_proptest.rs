use centrium_crypto::{
    ChainedSignature, ED25519_PK_LEN, ED25519_SIG_LEN, KeyEntry, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    SLH_PK_LEN, SLH_SIG_LEN, SlhPublicKey, SlhSignature,
};
use centrium_types::{
    Account, AccountId, AccountPolicy, Block, BlockHeader, GuardianApproval, Hash32, MAX_GUARDIANS,
    Pending, SignedTx, Tx, TxKind, TxSignature,
};
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use proptest::prelude::*;

fn arb_hash32() -> impl Strategy<Value = Hash32> {
    prop::array::uniform32(any::<u8>()).prop_map(Hash32)
}

fn arb_account_id() -> impl Strategy<Value = AccountId> {
    prop::array::uniform32(any::<u8>()).prop_map(AccountId)
}

fn arb_key_entry() -> impl Strategy<Value = KeyEntry> {
    prop_oneof![
        (
            prop::array::uniform32(any::<u8>()),
            prop::collection::vec(any::<u8>(), MLDSA65_PK_LEN),
        )
            .prop_map(|(pk_ed, pk_mldsa)| {
                assert_eq!(pk_ed.len(), ED25519_PK_LEN);
                KeyEntry::Hybrid { pk_ed, pk_mldsa }
            }),
        prop::collection::vec(any::<u8>(), SLH_PK_LEN)
            .prop_map(|pk_slh| KeyEntry::SlhDsa { pk_slh }),
    ]
}

fn arb_slh_pk() -> impl Strategy<Value = SlhPublicKey> {
    prop::collection::vec(any::<u8>(), SLH_PK_LEN)
        .prop_map(|v| SlhPublicKey::from_bytes(&v).expect("48 bytes"))
}

fn arb_chained_sig() -> impl Strategy<Value = ChainedSignature> {
    (
        prop::collection::vec(any::<u8>(), ED25519_SIG_LEN),
        prop::collection::vec(any::<u8>(), MLDSA65_SIG_LEN),
    )
        .prop_map(|(ed, pq)| {
            let sig_ed: [u8; 64] = ed.try_into().expect("64 bytes");
            ChainedSignature::new(sig_ed, pq).expect("valid chained sig")
        })
}

fn arb_slh_sig() -> impl Strategy<Value = SlhSignature> {
    prop::collection::vec(any::<u8>(), SLH_SIG_LEN)
        .prop_map(|v| SlhSignature::from_bytes(&v).expect("valid slh sig"))
}

fn arb_policy() -> impl Strategy<Value = AccountPolicy> {
    (
        arb_key_entry(),
        arb_slh_pk(),
        prop::collection::vec(arb_account_id(), 0..=MAX_GUARDIANS),
        any::<u8>(),
    )
        .prop_map(|(hot, recovery, guardians, raw_thresh)| {
            let max_t = guardians.len() as u8;
            let threshold = if max_t == 0 {
                0
            } else {
                raw_thresh % (max_t + 1)
            };
            AccountPolicy::new(hot, recovery, guardians, threshold).expect("valid policy")
        })
}

fn arb_account() -> impl Strategy<Value = Account> {
    (
        arb_policy(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<u64>(),
        any::<bool>(),
        any::<u64>(),
        prop::option::of(any::<u64>()),
    )
        .prop_map(
            |(policy, balance, locked, deposit, nonce, frozen, frozen_at, unfrozen_at)| Account {
                policy,
                balance,
                locked,
                deposit,
                nonce,
                frozen,
                frozen_at,
                unfrozen_at,
            },
        )
}

fn arb_pending() -> impl Strategy<Value = Pending> {
    (
        arb_hash32(),
        arb_account_id(),
        arb_account_id(),
        any::<u64>(),
        any::<u64>(),
    )
        .prop_map(|(id, from, to, amount, release_h)| Pending {
            id,
            from,
            to,
            amount,
            release_h,
        })
}

fn arb_tx_kind() -> impl Strategy<Value = TxKind> {
    prop_oneof![
        (arb_policy(), arb_chained_sig())
            .prop_map(|(policy, pop)| TxKind::CreateAccount { policy, pop }),
        (arb_account_id(), any::<u64>()).prop_map(|(to, amount)| TxKind::Transfer { to, amount }),
        arb_hash32().prop_map(|pending_id| TxKind::CancelPending { pending_id }),
        arb_account_id().prop_map(|account| TxKind::Freeze { account }),
        arb_account_id().prop_map(|account| TxKind::Unfreeze { account }),
        arb_key_entry().prop_map(|new_hot| TxKind::RotateKey { new_hot }),
        arb_key_entry().prop_map(|new_hot| TxKind::MigrateToSelf { new_hot }),
    ]
}

fn arb_tx() -> impl Strategy<Value = Tx> {
    (
        any::<u64>(),
        arb_account_id(),
        any::<u64>(),
        any::<u64>(),
        arb_tx_kind(),
    )
        .prop_map(|(chain_id, sender, nonce, fee, kind)| Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind,
        })
}

fn arb_tx_signature() -> impl Strategy<Value = TxSignature> {
    prop_oneof![
        arb_chained_sig().prop_map(TxSignature::Hot),
        arb_slh_sig().prop_map(TxSignature::Recovery),
        prop::collection::vec(
            (arb_account_id(), arb_chained_sig()).prop_map(|(guardian, signature)| {
                GuardianApproval {
                    guardian,
                    signature,
                }
            }),
            1..=MAX_GUARDIANS,
        )
        .prop_map(TxSignature::Guardians),
    ]
}

fn arb_signed_tx() -> impl Strategy<Value = SignedTx> {
    (arb_tx(), arb_tx_signature()).prop_map(|(tx, signature)| SignedTx { tx, signature })
}

fn arb_block_header() -> impl Strategy<Value = BlockHeader> {
    (
        any::<u64>(),
        arb_hash32(),
        any::<u64>(),
        arb_hash32(),
        arb_hash32(),
        arb_account_id(),
    )
        .prop_map(
            |(height, parent, timestamp_ms, state_root, tx_root, proposer)| BlockHeader {
                height,
                parent,
                timestamp_ms,
                state_root,
                tx_root,
                proposer,
            },
        )
}

fn arb_block() -> impl Strategy<Value = Block> {
    (
        arb_block_header(),
        prop::collection::vec(arb_signed_tx(), 0..=3),
    )
        .prop_map(|(header, txs)| Block { header, txs })
}

fn assert_codec_roundtrip<T>(value: &T, cut_pos: usize) -> Result<(), TestCaseError>
where
    T: Encode + Decode<Cfg = ()> + PartialEq + core::fmt::Debug,
{
    let enc = value.encode();
    prop_assert_eq!(enc.len(), value.encode_size());
    let decoded = T::decode(Copying(enc.as_ref())).expect("valid roundtrip decode");
    prop_assert_eq!(&decoded, value);

    if !enc.is_empty() {
        let trunc_len = cut_pos % enc.len();
        prop_assert!(T::decode(Copying(&enc[..trunc_len])).is_err());
    }

    let mut trailing = enc.to_vec();
    trailing.push(0x42);
    prop_assert!(T::decode(Copying(trailing.as_slice())).is_err());
    Ok(())
}

fn assert_garbage_decode<T>(bytes: &[u8])
where
    T: Encode + Decode<Cfg = ()> + PartialEq + core::fmt::Debug,
{
    if let Ok(decoded) = T::decode(Copying(bytes)) {
        let re_encoded = decoded.encode();
        let again = T::decode(Copying(re_encoded.as_ref())).expect("re-decode");
        assert_eq!(decoded, again);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_roundtrip_account_and_pending(
        policy in arb_policy(),
        account in arb_account(),
        pending in arb_pending(),
        cut in any::<usize>(),
    ) {
        assert_codec_roundtrip(&policy, cut)?;
        assert_codec_roundtrip(&account, cut)?;
        assert_codec_roundtrip(&pending, cut)?;
    }

    #[test]
    fn prop_garbage_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        assert_garbage_decode::<AccountPolicy>(&bytes);
        assert_garbage_decode::<Account>(&bytes);
        assert_garbage_decode::<Pending>(&bytes);
        assert_garbage_decode::<Tx>(&bytes);
        assert_garbage_decode::<SignedTx>(&bytes);
        assert_garbage_decode::<BlockHeader>(&bytes);
        assert_garbage_decode::<Block>(&bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn prop_roundtrip_signed_tx_and_block(
        stx in arb_signed_tx(),
        block in arb_block(),
        cut in any::<usize>(),
    ) {
        assert_codec_roundtrip(&stx.tx, cut)?;
        assert_codec_roundtrip(&stx, cut)?;
        assert_codec_roundtrip(&block.header, cut)?;
        assert_codec_roundtrip(&block, cut)?;
    }
}
