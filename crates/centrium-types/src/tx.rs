#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use bytes::BufMut;
use centrium_crypto::{
    AlgId, ChainedSignature, CryptoError, DomainTag, KeyEntry, SlhSignature, prehash,
};
use commonware_codec::{
    Buf, Copying, DecodeExt, Encode, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read,
    ReadExt, Write,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::account::AccountPolicy;
use crate::codec_helpers::{
    encode_size_chained_sig, encode_size_key_entry, encode_size_slh_sig, read_chained_sig,
    read_key_entry, read_slh_sig, write_chained_sig, write_key_entry, write_slh_sig,
};
use crate::ids::{AccountId, Hash32, Lane, MAX_GUARDIANS};

/// Domain-separated Proof-of-Possession prehash for `CreateAccount`.
pub fn create_account_pop_prehash(
    chain_id: u64,
    policy: &AccountPolicy,
) -> Result<[u8; 64], CryptoError> {
    let pk_hash = policy.hot.pk_hash()?;
    let encoded_policy = policy.encode();
    let mut payload = Vec::with_capacity(7 + encoded_policy.len());
    payload.extend_from_slice(b"CRX-POP");
    payload.extend_from_slice(encoded_policy.as_ref());
    prehash(
        DomainTag::Tx,
        chain_id,
        policy.hot.alg_id(),
        &pk_hash,
        &payload,
    )
}

/// Supported `$CRX v3` transaction payloads (Part B.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxKind {
    /// Register a new account with Proof-of-Possession signature (`Lane 1`).
    CreateAccount {
        /// Initial policy defining `AccountId = SHA-256("CRX-ACC" || encode(policy))`.
        policy: AccountPolicy,
        /// Proof-of-Possession chained signature by `policy.hot`.
        pop: ChainedSignature,
    },
    /// Transfer `$CRX` to `to` (`Lane 1`; large non-contact transfers enter `Pending`).
    Transfer {
        /// Recipient account identifier.
        to: AccountId,
        /// Amount in base units (`1 CRX = 10^9`).
        amount: u64,
    },
    /// Frontier v1 (Lane 1). The state transition validates the entire tagged payload.
    Frontier {
        /// Canonical CFP1, CFB1 or CFR1 bytes, bounded before allocation.
        payload: Vec<u8>,
    },
    /// Cancel a `Pending` transfer prior to `release_h` (`Lane 0`, hot or guardians).
    CancelPending {
        /// Pending transfer identifier (`Pending::id`).
        pending_id: Hash32,
    },
    /// Freeze an account against outgoing `Transfer` (`Lane 0`, hot or guardians).
    Freeze {
        /// Account to freeze.
        account: AccountId,
    },
    /// Unfreeze an account (`Lane 0`, recovery `SLH-DSA` only; starts 60-block cooldown).
    Unfreeze {
        /// Account to unfreeze.
        account: AccountId,
    },
    /// Rotate hot key (`Lane 0`, recovery `SLH-DSA` only).
    RotateKey {
        /// Replacement hot key entry.
        new_hot: KeyEntry,
    },
    /// Self-migrate when current hot algorithm is in `sunset_algs` (`Lane 0`, recovery `SLH-DSA`).
    MigrateToSelf {
        /// Replacement hot key entry on a non-sunset algorithm.
        new_hot: KeyEntry,
    },
}

impl TxKind {
    const fn tag(&self) -> u8 {
        match self {
            Self::CreateAccount { .. } => 0x01,
            Self::Transfer { .. } => 0x02,
            Self::Frontier { .. } => 0x20,
            Self::CancelPending { .. } => 0x03,
            Self::Freeze { .. } => 0x04,
            Self::Unfreeze { .. } => 0x05,
            Self::RotateKey { .. } => 0x06,
            Self::MigrateToSelf { .. } => 0x07,
        }
    }

    /// Returns the execution [`Lane`] required for this transaction kind.
    pub const fn lane(&self) -> Lane {
        match self {
            Self::CancelPending { .. }
            | Self::Freeze { .. }
            | Self::Unfreeze { .. }
            | Self::RotateKey { .. }
            | Self::MigrateToSelf { .. } => Lane::Lane0,
            Self::CreateAccount { .. } | Self::Transfer { .. } | Self::Frontier { .. } => {
                Lane::Lane1
            }
        }
    }
}

impl EncodeSize for TxKind {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::CreateAccount { policy, .. } => policy.encode_size() + encode_size_chained_sig(),
            Self::Transfer { to, amount } => to.encode_size() + amount.encode_size(),
            Self::Frontier { payload } => 2 + payload.len(),
            Self::CancelPending { pending_id } => pending_id.encode_size(),
            Self::Freeze { account } | Self::Unfreeze { account } => account.encode_size(),
            Self::RotateKey { new_hot } | Self::MigrateToSelf { new_hot } => {
                encode_size_key_entry(new_hot)
            }
        }
    }
}

impl Write for TxKind {
    fn write(&self, buf: &mut impl BufMut) {
        self.tag().write(buf);
        match self {
            Self::CreateAccount { policy, pop } => {
                policy.write(buf);
                write_chained_sig(pop, buf);
            }
            Self::Transfer { to, amount } => {
                to.write(buf);
                amount.write(buf);
            }
            Self::Frontier { payload } => {
                u16::try_from(payload.len()).unwrap_or(u16::MAX).write(buf);
                buf.put_slice(payload);
            }
            Self::CancelPending { pending_id } => {
                pending_id.write(buf);
            }
            Self::Freeze { account } | Self::Unfreeze { account } => {
                account.write(buf);
            }
            Self::RotateKey { new_hot } | Self::MigrateToSelf { new_hot } => {
                write_key_entry(new_hot, buf);
            }
        }
    }
}

impl Read for TxKind {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0x01 => Ok(Self::CreateAccount {
                policy: AccountPolicy::read(buf)?,
                pop: read_chained_sig(buf)?,
            }),
            0x02 => Ok(Self::Transfer {
                to: AccountId::read(buf)?,
                amount: u64::read(buf)?,
            }),
            0x20 => {
                let len = usize::from(u16::read(buf)?);
                if !(4..=centrium_frontier::MAX_PAYLOAD).contains(&len) {
                    return Err(CodecError::InvalidLength(len));
                }
                if buf.remaining() < len {
                    return Err(CodecError::EndOfBuffer);
                }
                let mut payload = vec![0u8; len];
                buf.copy_to_slice(&mut payload);
                Ok(Self::Frontier { payload })
            }
            0x03 => Ok(Self::CancelPending {
                pending_id: Hash32::read(buf)?,
            }),
            0x04 => Ok(Self::Freeze {
                account: AccountId::read(buf)?,
            }),
            0x05 => Ok(Self::Unfreeze {
                account: AccountId::read(buf)?,
            }),
            0x06 => Ok(Self::RotateKey {
                new_hot: read_key_entry(buf)?,
            }),
            0x07 => Ok(Self::MigrateToSelf {
                new_hot: read_key_entry(buf)?,
            }),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// Unsigned Centrium L1 transaction payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tx {
    /// Network chain ID bound into the Wire v3.1.1 prehash.
    pub chain_id: u64,
    /// Transaction sender account (pays fee and advances nonce).
    pub sender: AccountId,
    /// Monotonic sender nonce.
    pub nonce: u64,
    /// Total fee in `$CRX` base units (`min_base_fee` burned + tip to proposer).
    pub fee: u64,
    /// Specific transaction operation.
    pub kind: TxKind,
}

impl Tx {
    /// Returns the execution [`Lane`] for this transaction.
    pub const fn lane(&self) -> Lane {
        self.kind.lane()
    }

    /// Computes the Wire v3.1.1 `DomainTag::Tx` 64-byte signing prehash `M'`.
    pub fn signing_prehash(&self, alg: AlgId, pk_hash: &[u8; 32]) -> Result<[u8; 64], CryptoError> {
        let payload = self.encode();
        prehash(DomainTag::Tx, self.chain_id, alg, pk_hash, payload.as_ref())
    }
}

impl EncodeSize for Tx {
    fn encode_size(&self) -> usize {
        self.chain_id.encode_size()
            + self.sender.encode_size()
            + self.nonce.encode_size()
            + self.fee.encode_size()
            + self.kind.encode_size()
    }
}

impl Write for Tx {
    fn write(&self, buf: &mut impl BufMut) {
        self.chain_id.write(buf);
        self.sender.write(buf);
        self.nonce.write(buf);
        self.fee.write(buf);
        self.kind.write(buf);
    }
}

impl Read for Tx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            chain_id: u64::read(buf)?,
            sender: AccountId::read(buf)?,
            nonce: u64::read(buf)?,
            fee: u64::read(buf)?,
            kind: TxKind::read(buf)?,
        })
    }
}

/// Individual guardian approval carried inside [`TxSignature::Guardians`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianApproval {
    /// Guardian account identifier (must be in target account's `policy.guardians`).
    pub guardian: AccountId,
    /// Guardian hot chained signature over the `Tx` prehash.
    pub signature: ChainedSignature,
}

impl FixedSize for GuardianApproval {
    const SIZE: usize = AccountId::SIZE + encode_size_chained_sig();
}

impl Write for GuardianApproval {
    fn write(&self, buf: &mut impl BufMut) {
        self.guardian.write(buf);
        write_chained_sig(&self.signature, buf);
    }
}

impl Read for GuardianApproval {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            guardian: AccountId::read(buf)?,
            signature: read_chained_sig(buf)?,
        })
    }
}

/// Authorization signature attached to a [`SignedTx`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxSignature {
    /// Chained hot-key signature (`alg_id = 0x01`).
    Hot(ChainedSignature),
    /// Cold recovery signature (`SLH-DSA-SHA2-192s`, `alg_id = 0x02`).
    Recovery(SlhSignature),
    /// Threshold guardian approvals (`1..=3` distinct guardian signatures).
    Guardians(Vec<GuardianApproval>),
}

impl EncodeSize for TxSignature {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Hot(_) => encode_size_chained_sig(),
            Self::Recovery(_) => encode_size_slh_sig(),
            Self::Guardians(approvals) => approvals.encode_size(),
        }
    }
}

impl Write for TxSignature {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Hot(sig) => {
                0x01u8.write(buf);
                write_chained_sig(sig, buf);
            }
            Self::Recovery(sig) => {
                0x02u8.write(buf);
                write_slh_sig(sig, buf);
            }
            Self::Guardians(approvals) => {
                0x03u8.write(buf);
                approvals.write(buf);
            }
        }
    }
}

impl Read for TxSignature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            0x01 => Ok(Self::Hot(read_chained_sig(buf)?)),
            0x02 => Ok(Self::Recovery(read_slh_sig(buf)?)),
            0x03 => Ok(Self::Guardians(Vec::<GuardianApproval>::read_cfg(
                buf,
                &(RangeCfg::new(1..=MAX_GUARDIANS), ()),
            )?)),
            other => Err(CodecError::InvalidEnum(other)),
        }
    }
}

/// Signed transaction transmitted on P2P, mempool, and blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTx {
    /// Unsigned transaction body.
    pub tx: Tx,
    /// Authorizing signature(s).
    pub signature: TxSignature,
}

impl SignedTx {
    /// Computes the canonical transaction hash (`SHA-256("CRX-TX" || encode(self))`).
    pub fn tx_hash(&self) -> Hash32 {
        let encoded = self.encode();
        let digest: [u8; 32] = Sha256::new()
            .chain_update(b"CRX-TX")
            .chain_update(encoded.as_ref())
            .finalize()
            .into();
        Hash32(digest)
    }

    /// Decodes a [`SignedTx`] from an exact byte slice, rejecting trailing bytes.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        Self::decode(Copying(bytes))
    }
}

impl EncodeSize for SignedTx {
    fn encode_size(&self) -> usize {
        self.tx.encode_size() + self.signature.encode_size()
    }
}

impl Write for SignedTx {
    fn write(&self, buf: &mut impl BufMut) {
        self.tx.write(buf);
        self.signature.write(buf);
    }
}

impl Read for SignedTx {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            tx: Tx::read(buf)?,
            signature: TxSignature::read(buf)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use centrium_crypto::{HybridKeypair, SlhKeypair};

    #[test]
    fn all_tx_kinds_and_signature_variants_roundtrip() {
        let hot_kp = HybridKeypair::from_seeds([1u8; 32], [2u8; 32]).expect("hybrid");
        let rec_kp = SlhKeypair::from_seeds([3u8; 24], [4u8; 24], [5u8; 24]).expect("slh");
        let policy = AccountPolicy::new(
            hot_kp.public_key().to_key_entry(),
            *rec_kp.public_key(),
            vec![AccountId([7u8; 32])],
            1,
        )
        .expect("policy");
        let acc_id = AccountId::from_policy(&policy);

        let pop_m = create_account_pop_prehash(1, &policy).expect("pop prehash");
        let pop = hot_kp.sign_chained_deterministic(&pop_m).expect("pop");
        let chained = hot_kp
            .sign_chained_deterministic(&[9u8; 64])
            .expect("chained");
        let slh_sig = rec_kp.sign_deterministic(&[10u8; 64]).expect("slh");

        let kinds = [
            (
                TxKind::CreateAccount {
                    policy,
                    pop: pop.clone(),
                },
                Lane::Lane1,
                TxSignature::Hot(chained.clone()),
            ),
            (
                TxKind::Transfer {
                    to: AccountId([8u8; 32]),
                    amount: 1_000,
                },
                Lane::Lane1,
                TxSignature::Hot(chained.clone()),
            ),
            (
                TxKind::CancelPending {
                    pending_id: Hash32([0x11; 32]),
                },
                Lane::Lane0,
                TxSignature::Guardians(vec![GuardianApproval {
                    guardian: AccountId([7u8; 32]),
                    signature: chained,
                }]),
            ),
            (
                TxKind::Freeze { account: acc_id },
                Lane::Lane0,
                TxSignature::Recovery(slh_sig.clone()),
            ),
            (
                TxKind::Unfreeze { account: acc_id },
                Lane::Lane0,
                TxSignature::Recovery(slh_sig.clone()),
            ),
            (
                TxKind::RotateKey {
                    new_hot: hot_kp.public_key().to_key_entry(),
                },
                Lane::Lane0,
                TxSignature::Recovery(slh_sig.clone()),
            ),
            (
                TxKind::MigrateToSelf {
                    new_hot: hot_kp.public_key().to_key_entry(),
                },
                Lane::Lane0,
                TxSignature::Recovery(slh_sig),
            ),
        ];

        for (idx, (kind, expected_lane, sig)) in kinds.into_iter().enumerate() {
            let tx = Tx {
                chain_id: 1,
                sender: acc_id,
                nonce: idx as u64,
                fee: 1_000,
                kind,
            };
            assert_eq!(tx.lane(), expected_lane);
            let stx = SignedTx { tx, signature: sig };
            let enc = stx.encode();
            assert_eq!(enc.len(), stx.encode_size());
            let dec = SignedTx::decode_bytes(enc.as_ref()).expect("decode signed tx");
            assert_eq!(dec, stx);
            assert_eq!(dec.tx_hash(), stx.tx_hash());
        }
    }

    #[test]
    fn rejects_invalid_tx_tags_and_empty_or_excess_guardians() {
        assert!(TxKind::decode(Copying(&[0x00u8][..])).is_err());
        assert!(TxKind::decode(Copying(&[0x08u8][..])).is_err());

        let zero_guardians = TxSignature::Guardians(vec![]);
        let enc_zero = zero_guardians.encode();
        assert!(TxSignature::decode(Copying(enc_zero.as_ref())).is_err());

        let sig = HybridKeypair::from_seeds([1u8; 32], [2u8; 32])
            .expect("hybrid")
            .sign_chained_deterministic(&[0u8; 64])
            .expect("sig");
        let four_guardians = TxSignature::Guardians(vec![
            GuardianApproval {
                guardian: AccountId::ZERO,
                signature: sig,
            };
            4
        ]);
        let enc_four = four_guardians.encode();
        assert!(TxSignature::decode(Copying(enc_four.as_ref())).is_err());
    }
}
