use std::fs;
use std::path::Path;

use centrium_crypto::{AlgId, HybridKeypair, SLH_SEED_PART_LEN, SlhKeypair};
use centrium_types::{
    AccountId, AccountPolicy, Hash32, SignedTx, Tx, TxKind, TxSignature, create_account_pop_prehash,
};
use serde::{Deserialize, Serialize};

use crate::types::{decode_hex, decode_hex_32, encode_hex};

/// Persistent Centrium L1 CLI wallet file storing Ed25519+ML-DSA hot and SLH-DSA recovery seeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletFile {
    /// Immutable `$CRX` account address (`SHA-256("CRX-ACC" || encode(initial_policy))`).
    pub account_id: String,
    /// Hex-encoded 32-byte Ed25519 hot seed.
    pub hot_ed_seed_hex: String,
    /// Hex-encoded 32-byte ML-DSA-65 hot seed.
    pub hot_pq_seed_hex: String,
    /// Hex-encoded 72-byte concatenated SLH-DSA-SHA2-192s recovery seed (`24 || 24 || 24`).
    pub recovery_slh_seed_hex: String,
    /// Hex-encoded 1984-byte active hybrid hot public key (`pk_ed[32] || pk_mldsa[1952]`).
    pub hot_pk_hex: String,
    /// Hex-encoded 48-byte cold SLH-DSA-SHA2-192s recovery public key.
    pub recovery_pk_hex: String,
}

impl WalletFile {
    /// Generates a fresh cryptographically random wallet using OS entropy (`getrandom`).
    pub fn generate_random() -> Result<Self, String> {
        let mut ed_seed = [0_u8; 32];
        let mut pq_seed = [0_u8; 32];
        let mut slh_seed = [0_u8; SLH_SEED_PART_LEN * 3];
        getrandom::fill(&mut ed_seed).map_err(|e| format!("getrandom ed_seed failed: {e}"))?;
        getrandom::fill(&mut pq_seed).map_err(|e| format!("getrandom pq_seed failed: {e}"))?;
        getrandom::fill(&mut slh_seed).map_err(|e| format!("getrandom slh_seed failed: {e}"))?;
        Self::from_seeds(ed_seed, pq_seed, slh_seed)
    }

    /// Generates the deterministic bucket/test wallet matching `centrium-node`'s `deterministic_bucket_policy(seed)`.
    ///
    /// Passing `seed = 1` reconstructs Genesis Bucket 0 (`PoP` / testnet faucet).
    pub fn from_deterministic_seed(seed: u8) -> Result<Self, String> {
        let mut ed_seed = [0_u8; 32];
        ed_seed[0] = seed;
        let mut pq_seed = [0_u8; 32];
        pq_seed[0] = seed.wrapping_add(100);
        let mut slh_seed = [0_u8; SLH_SEED_PART_LEN * 3];
        slh_seed[..SLH_SEED_PART_LEN].fill(seed);
        slh_seed[SLH_SEED_PART_LEN..SLH_SEED_PART_LEN * 2].fill(seed.wrapping_add(1));
        slh_seed[SLH_SEED_PART_LEN * 2..].fill(seed.wrapping_add(2));
        Self::from_seeds(ed_seed, pq_seed, slh_seed)
    }

    /// Builds a [`WalletFile`] from explicit raw seeds.
    pub fn from_seeds(
        ed_seed: [u8; 32],
        pq_seed: [u8; 32],
        slh_seed: [u8; SLH_SEED_PART_LEN * 3],
    ) -> Result<Self, String> {
        let hot = HybridKeypair::from_seeds(ed_seed, pq_seed)
            .map_err(|e| format!("hybrid keygen: {e}"))?;
        let (slh_a, slh_b, slh_c) = split_slh_seed(&slh_seed);
        let recovery =
            SlhKeypair::from_seeds(slh_a, slh_b, slh_c).map_err(|e| format!("slh keygen: {e}"))?;
        let policy = AccountPolicy::new(
            hot.public_key().to_key_entry(),
            *recovery.public_key(),
            Vec::new(),
            0,
        )
        .map_err(|e| format!("account policy: {e}"))?;
        let id = AccountId::from_policy(&policy);

        Ok(Self {
            account_id: encode_hex(id.as_bytes()),
            hot_ed_seed_hex: encode_hex(&ed_seed),
            hot_pq_seed_hex: encode_hex(&pq_seed),
            recovery_slh_seed_hex: encode_hex(&slh_seed),
            hot_pk_hex: encode_hex(&hot.public_key().to_bytes()),
            recovery_pk_hex: encode_hex(recovery.public_key().as_bytes()),
        })
    }

    /// Loads and parses a [`WalletFile`] from JSON on disk.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed reading wallet {}: {e}", path.as_ref().display()))?;
        let wallet: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid wallet JSON {}: {e}", path.as_ref().display()))?;
        let _ = wallet.account_id()?;
        let _ = wallet.hot_keypair()?;
        let _ = wallet.recovery_keypair()?;
        Ok(wallet)
    }

    /// Saves this [`WalletFile`] as pretty-printed JSON to disk.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating parent dir {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing wallet JSON: {e}"))?;
        fs::write(path.as_ref(), json)
            .map_err(|e| format!("failed writing wallet {}: {e}", path.as_ref().display()))
    }

    /// Returns the parsed immutable [`AccountId`].
    pub fn account_id(&self) -> Result<AccountId, String> {
        Ok(AccountId(decode_hex_32(&self.account_id)?))
    }

    /// Reconstructs the active hybrid `Ed25519 + ML-DSA-65` hot keypair.
    pub fn hot_keypair(&self) -> Result<HybridKeypair, String> {
        let ed_seed = decode_hex_32(&self.hot_ed_seed_hex)?;
        let pq_seed = decode_hex_32(&self.hot_pq_seed_hex)?;
        HybridKeypair::from_seeds(ed_seed, pq_seed)
            .map_err(|e| format!("invalid hot keypair seeds: {e}"))
    }

    /// Reconstructs the cold `SLH-DSA-SHA2-192s` recovery keypair.
    pub fn recovery_keypair(&self) -> Result<SlhKeypair, String> {
        let raw = decode_hex(&self.recovery_slh_seed_hex)?;
        let arr: [u8; SLH_SEED_PART_LEN * 3] = raw.try_into().map_err(|v: Vec<u8>| {
            format!(
                "invalid recovery_slh_seed_hex length {}, expected {}",
                v.len(),
                SLH_SEED_PART_LEN * 3
            )
        })?;
        let (a, b, c) = split_slh_seed(&arr);
        SlhKeypair::from_seeds(a, b, c).map_err(|e| format!("invalid recovery keypair seeds: {e}"))
    }

    /// Reconstructs the current [`AccountPolicy`] (with current active hot key and cold recovery key).
    pub fn policy(&self) -> Result<AccountPolicy, String> {
        let hot = self.hot_keypair()?;
        let rec = self.recovery_keypair()?;
        AccountPolicy::new(
            hot.public_key().to_key_entry(),
            *rec.public_key(),
            Vec::new(),
            0,
        )
        .map_err(|e| format!("invalid wallet policy: {e}"))
    }

    /// Returns a cloned wallet updated with new rotated hot key seeds (preserving `account_id` and `recovery`).
    pub fn with_rotated_hot(
        &self,
        new_ed_seed: [u8; 32],
        new_pq_seed: [u8; 32],
    ) -> Result<(Self, HybridKeypair), String> {
        let new_hot = HybridKeypair::from_seeds(new_ed_seed, new_pq_seed)
            .map_err(|e| format!("new hot keygen: {e}"))?;
        let mut updated = self.clone();
        updated.hot_ed_seed_hex = encode_hex(&new_ed_seed);
        updated.hot_pq_seed_hex = encode_hex(&new_pq_seed);
        updated.hot_pk_hex = encode_hex(&new_hot.public_key().to_bytes());
        Ok((updated, new_hot))
    }
}

fn split_slh_seed(
    all: &[u8; SLH_SEED_PART_LEN * 3],
) -> (
    [u8; SLH_SEED_PART_LEN],
    [u8; SLH_SEED_PART_LEN],
    [u8; SLH_SEED_PART_LEN],
) {
    let mut a = [0_u8; SLH_SEED_PART_LEN];
    let mut b = [0_u8; SLH_SEED_PART_LEN];
    let mut c = [0_u8; SLH_SEED_PART_LEN];
    a.copy_from_slice(&all[..SLH_SEED_PART_LEN]);
    b.copy_from_slice(&all[SLH_SEED_PART_LEN..SLH_SEED_PART_LEN * 2]);
    c.copy_from_slice(&all[SLH_SEED_PART_LEN * 2..]);
    (a, b, c)
}

/// Generates random or deterministic 32-byte Ed25519 + ML-DSA-65 seed pair for `RotateKey`.
pub fn generate_hot_seeds(deterministic_seed: Option<u8>) -> Result<([u8; 32], [u8; 32]), String> {
    let mut ed = [0_u8; 32];
    let mut pq = [0_u8; 32];
    match deterministic_seed {
        Some(seed) => {
            ed[0] = seed;
            ed[1] = 0xA5;
            pq[0] = seed.wrapping_add(100);
            pq[1] = 0x5A;
        }
        None => {
            getrandom::fill(&mut ed).map_err(|e| format!("getrandom ed: {e}"))?;
            getrandom::fill(&mut pq).map_err(|e| format!("getrandom pq: {e}"))?;
        }
    }
    Ok((ed, pq))
}

fn sign_with_hot(wallet: &WalletFile, tx: Tx) -> Result<SignedTx, String> {
    let kp = wallet.hot_keypair()?;
    let pk_hash = kp
        .public_key()
        .pk_hash()
        .map_err(|e| format!("hot pk_hash failed: {e}"))?;
    let prehash = tx
        .signing_prehash(AlgId::HybridEd25519MlDsa65, &pk_hash)
        .map_err(|e| format!("tx prehash failed: {e}"))?;
    let sig = kp
        .sign_chained(&prehash)
        .map_err(|e| format!("hot signing failed: {e}"))?;
    Ok(SignedTx {
        tx,
        signature: TxSignature::Hot(sig),
    })
}

fn sign_with_recovery(wallet: &WalletFile, tx: Tx) -> Result<SignedTx, String> {
    let kp = wallet.recovery_keypair()?;
    let pk_hash = kp
        .public_key()
        .pk_hash()
        .map_err(|e| format!("recovery pk_hash failed: {e}"))?;
    let prehash = tx
        .signing_prehash(AlgId::SlhDsaSha2_192s, &pk_hash)
        .map_err(|e| format!("tx prehash failed: {e}"))?;
    let sig = kp
        .sign(&prehash)
        .map_err(|e| format!("recovery SLH signing failed: {e}"))?;
    Ok(SignedTx {
        tx,
        signature: TxSignature::Recovery(sig),
    })
}

/// Builds and signs a `CreateAccount` transaction funded by `funder` for `target`.
pub fn build_create_account_tx(
    funder: &WalletFile,
    target: &WalletFile,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let policy = target.policy()?;
    let target_hot = target.hot_keypair()?;
    let pop_prehash = create_account_pop_prehash(chain_id, &policy)
        .map_err(|e| format!("create_account pop prehash failed: {e}"))?;
    let pop = target_hot
        .sign_chained(&pop_prehash)
        .map_err(|e| format!("create_account pop sign failed: {e}"))?;
    let sender = funder.account_id()?;
    sign_with_hot(
        funder,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::CreateAccount { policy, pop },
        },
    )
}

/// Sponsor account creation without transferring any of the mobile account's secrets.
pub fn build_mobile_registration(
    funder: &WalletFile,
    public_hex: &str,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<(SignedTx, AccountId), String> {
    use commonware_codec::{Copying, DecodeExt};
    if public_hex.len() > 12_000 {
        return Err("oversized registration".into());
    }
    let raw = decode_hex(public_hex)?;
    let kind = TxKind::decode(Copying(raw.as_slice())).map_err(|e| e.to_string())?;
    let TxKind::CreateAccount { policy, pop } = &kind else {
        return Err("only CreateAccount can be sponsored".into());
    };
    centrium_state::verify::verify_create_account_pop(chain_id, policy, pop)
        .map_err(|e| e.to_string())?;
    let target = policy.account_id();
    let tx = sign_with_hot(
        funder,
        Tx {
            chain_id,
            sender: funder.account_id()?,
            nonce,
            fee,
            kind,
        },
    )?;
    Ok((tx, target))
}

/// Sign a native Lane 1 Frontier operation, without granting a relay spending authority.
pub fn build_frontier_tx(
    wallet: &WalletFile,
    op: &centrium_frontier::Operation,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    sign_with_hot(
        wallet,
        Tx {
            chain_id,
            sender: wallet.account_id()?,
            nonce,
            fee,
            kind: TxKind::Frontier {
                payload: op.encode(),
            },
        },
    )
}

/// Builds and signs a hot-key `Transfer` transaction.
pub fn build_transfer_tx(
    sender_wallet: &WalletFile,
    to: AccountId,
    amount: u64,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let sender = sender_wallet.account_id()?;
    sign_with_hot(
        sender_wallet,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::Transfer { to, amount },
        },
    )
}

/// Builds and signs a `Lane 0` `CancelPending` transaction using `sender_wallet`'s hot key.
pub fn build_cancel_pending_tx(
    sender_wallet: &WalletFile,
    pending_id: Hash32,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let sender = sender_wallet.account_id()?;
    sign_with_hot(
        sender_wallet,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::CancelPending { pending_id },
        },
    )
}

/// Builds and signs a `Lane 0` `Freeze` transaction using `sender_wallet`'s hot key.
pub fn build_freeze_tx(
    sender_wallet: &WalletFile,
    target_account: AccountId,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let sender = sender_wallet.account_id()?;
    sign_with_hot(
        sender_wallet,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::Freeze {
                account: target_account,
            },
        },
    )
}

/// Builds and signs a `Lane 0` `Unfreeze` transaction using `sender_wallet`'s cold `SLH-DSA` key.
pub fn build_unfreeze_tx(
    sender_wallet: &WalletFile,
    target_account: AccountId,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let sender = sender_wallet.account_id()?;
    sign_with_recovery(
        sender_wallet,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::Unfreeze {
                account: target_account,
            },
        },
    )
}

/// Builds and signs a `Lane 0` `RotateKey` transaction using `sender_wallet`'s cold `SLH-DSA` key.
pub fn build_rotate_key_tx(
    sender_wallet: &WalletFile,
    new_hot: &HybridKeypair,
    chain_id: u64,
    nonce: u64,
    fee: u64,
) -> Result<SignedTx, String> {
    let sender = sender_wallet.account_id()?;
    sign_with_recovery(
        sender_wallet,
        Tx {
            chain_id,
            sender,
            nonce,
            fee,
            kind: TxKind::RotateKey {
                new_hot: new_hot.public_key().to_key_entry(),
            },
        },
    )
}

#[cfg(test)]
mod tests {
    use centrium_consensus::{BlockLimits, build_block};
    use centrium_state::{ChainParams, GenesisConfig, StateStore};
    use centrium_types::{ONE_CRX, Pending};

    use super::*;

    #[test]
    fn wallet_keygen_persistence_and_all_tx_builders_execute_cleanly() {
        let mut tmp = std::env::temp_dir();
        tmp.push(format!("centrium_wallet_test_{}.json", std::process::id()));

        let faucet = WalletFile::from_deterministic_seed(1).expect("faucet");
        let b2 = WalletFile::from_deterministic_seed(2).expect("b2");
        let b3 = WalletFile::from_deterministic_seed(3).expect("b3");
        let b4 = WalletFile::from_deterministic_seed(4).expect("b4");
        let b5 = WalletFile::from_deterministic_seed(5).expect("b5");
        let b6 = WalletFile::from_deterministic_seed(6).expect("b6");

        let alice = WalletFile::generate_random().expect("alice");
        alice.save(&tmp).expect("save alice");
        let loaded_alice = WalletFile::load(&tmp).expect("load alice");
        assert_eq!(loaded_alice, alice);
        let _ = fs::remove_file(&tmp);

        let chain_id = 11_u64;
        let params = ChainParams::default_for_chain(chain_id);
        let store = StateStore::in_memory().expect("store");
        let genesis = GenesisConfig::v01_six_buckets(
            params.clone(),
            1_765_000_000_000,
            [
                faucet.policy().expect("p1"),
                b2.policy().expect("p2"),
                b3.policy().expect("p3"),
                b4.policy().expect("p4"),
                b5.policy().expect("p5"),
                b6.policy().expect("p6"),
            ],
        );
        let mut prev = store.init_genesis(&genesis).expect("init genesis");
        let proposer = faucet.account_id().expect("faucet id");
        let fee = params.min_base_fee;

        // Block 1: CreateAccount(alice) + Transfer 5,000 CRX faucet -> alice
        let tx0 = build_create_account_tx(&faucet, &alice, chain_id, 0, fee).expect("create alice");
        let alice_id = alice.account_id().expect("alice id");
        let tx1 =
            build_transfer_tx(&faucet, alice_id, 5_000 * ONE_CRX, chain_id, 1, fee).expect("fund");
        let b1 = build_block(
            &store,
            prev,
            1,
            1_765_000_001_000,
            proposer,
            &[tx0, tx1],
            &BlockLimits::default(),
        )
        .expect("block 1");
        store.commit_block(&b1.outcome).expect("commit 1");
        prev = b1.block.header.block_hash();

        // Block 2: alice sends large transfer to b2 (Lane 1, nonce 0 -> enters Pending).
        let b2_id = b2.account_id().expect("b2 id");
        let tx_pending =
            build_transfer_tx(&alice, b2_id, 1_500 * ONE_CRX, chain_id, 0, fee).expect("pending");
        let pending_id = Pending::compute_id(&tx_pending.tx_hash());
        let block2 = build_block(
            &store,
            prev,
            2,
            1_765_000_002_000,
            proposer,
            &[tx_pending],
            &BlockLimits::default(),
        )
        .expect("block 2");
        store.commit_block(&block2.outcome).expect("commit 2");
        prev = block2.block.header.block_hash();

        // Block 3: Lane 0 ops (cancel pending, freeze, unfreeze, rotate hot key; nonces 1..4).
        let tx_cancel =
            build_cancel_pending_tx(&alice, pending_id, chain_id, 1, fee).expect("cancel");
        let tx_freeze = build_freeze_tx(&alice, alice_id, chain_id, 2, fee).expect("freeze");
        let tx_unfreeze = build_unfreeze_tx(&alice, alice_id, chain_id, 3, fee).expect("unfreeze");
        let (new_ed, new_pq) = generate_hot_seeds(Some(99)).expect("seeds");
        let (rotated_alice, new_hot) = alice.with_rotated_hot(new_ed, new_pq).expect("rotate");
        let tx_rotate = build_rotate_key_tx(&alice, &new_hot, chain_id, 4, fee).expect("rotate tx");

        let block3 = build_block(
            &store,
            prev,
            3,
            1_765_000_003_000,
            proposer,
            &[tx_cancel, tx_freeze, tx_unfreeze, tx_rotate],
            &BlockLimits::default(),
        )
        .expect("block 3");
        store.commit_block(&block3.outcome).expect("commit 3");
        prev = block3.block.header.block_hash();

        // Block 4: transfer signed with rotated hot key succeeds!
        let tx_after_rotate =
            build_transfer_tx(&rotated_alice, b2_id, 10 * ONE_CRX, chain_id, 5, fee)
                .expect("post-rotate transfer");
        let block4 = build_block(
            &store,
            prev,
            4,
            1_765_000_004_000,
            proposer,
            &[tx_after_rotate],
            &BlockLimits::default(),
        )
        .expect("block 4");
        store.commit_block(&block4.outcome).expect("commit 4");

        let b2_acc = store.get_account(&b2_id).expect("get b2").expect("exists");
        assert_eq!(b2_acc.balance % ONE_CRX, 0);
        let alice_acc = store
            .get_account(&alice_id)
            .expect("get alice")
            .expect("exists");
        assert_eq!(alice_acc.nonce, 6);
        assert!(!alice_acc.frozen);
        assert_eq!(alice_acc.locked, 0);
        assert!(store.get_pending(&pending_id).expect("pending").is_none());
    }
}
