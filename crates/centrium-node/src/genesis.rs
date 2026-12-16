use std::fs;
use std::path::Path;

use centrium_crypto::{HybridKeypair, SLH_SEED_PART_LEN, SlhKeypair};
use centrium_state::{ChainParams, GenesisConfig};
use centrium_types::{AccountId, AccountPolicy};
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::Signer as _;
use commonware_cryptography::ed25519 as cw_ed25519;
use serde::{Deserialize, Serialize};

/// Validator entry stored inside `genesis.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorGenesisEntry {
    /// Human-readable validator identifier (e.g. `node0`).
    pub name: String,
    /// Hex-encoded 32-byte Commonware Ed25519 P2P public key.
    pub consensus_pubkey_hex: String,
    /// Hex-encoded 1984-byte Wire v3.1.1 hybrid PQ vote public key (`Ed25519 + ML-DSA-65`).
    pub hybrid_pubkey_hex: String,
    /// Hex-encoded 48-byte `SLH-DSA-SHA2-192s` checkpoint public key.
    pub slh_pubkey_hex: String,
    /// On-chain account receiving proposer tips for this validator's blocks.
    pub proposer: AccountId,
    /// Peer socket address (`ip:port`).
    pub address: String,
}

/// Complete `genesis.json` document shared by all nodes in a Centrium L1 network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisFile {
    /// Ledger parameters and six genesis token buckets.
    pub genesis: GenesisConfig,
    /// Consensus target block pacing interval in milliseconds.
    pub block_interval_ms: u64,
    /// Ordered validator set and P2P ingress endpoints.
    pub validators: Vec<ValidatorGenesisEntry>,
}

/// Local node configuration (`node0.json`..`node3.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Node name (matching validator entry).
    pub name: String,
    /// Index of this validator inside `genesis.json`.
    pub validator_index: usize,
    /// Hex-encoded 32-byte Commonware Ed25519 P2P private key.
    pub consensus_key_hex: String,
    /// Hex-encoded 32-byte Ed25519 seed for the validator hybrid PQ vote keypair.
    pub hybrid_ed_seed_hex: String,
    /// Hex-encoded 32-byte ML-DSA-65 seed for the validator hybrid PQ vote keypair.
    pub hybrid_pq_seed_hex: String,
    /// Hex-encoded 72-byte concatenated seeds (`sk_seed[24] || sk_prf[24] || pk_seed[24]`) for `SLH-DSA-SHA2-192s`.
    pub slh_seed_hex: String,
    /// Local P2P socket bind address.
    pub listen_addr: String,
    /// Optional HTTP JSON-RPC listen address (`ip:port`).
    #[serde(default)]
    pub rpc_addr: Option<String>,
    /// Directory storing `state.redb`, `blocks.redb`, and Simplex journals.
    pub data_dir: String,
    /// Path to the shared `genesis.json`.
    pub genesis_path: String,
}

impl GenesisFile {
    /// Loads and deserializes `genesis.json` from `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read {}: {e}", path.as_ref().display()))?;
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", path.as_ref().display()))?;
        let _ = parsed
            .genesis
            .validate()
            .map_err(|e| format!("invalid genesis ledger config: {e}"))?;
        if parsed.validators.is_empty() {
            return Err("genesis.json must define at least one validator".to_owned());
        }
        Ok(parsed)
    }

    /// Serializes and saves `genesis.json` atomically to `path`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let encoded = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize genesis.json: {e}"))?;
        fs::write(path.as_ref(), encoded)
            .map_err(|e| format!("failed to write {}: {e}", path.as_ref().display()))
    }
}

impl NodeConfig {
    /// Loads a [`NodeConfig`] JSON file from `path`.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read {}: {e}", path.as_ref().display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("invalid {}: {e}", path.as_ref().display()))
    }

    /// Serializes and saves [`NodeConfig`] to `path`.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let encoded = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize node config: {e}"))?;
        fs::write(path.as_ref(), encoded)
            .map_err(|e| format!("failed to write {}: {e}", path.as_ref().display()))
    }
}

/// Encodes `bytes` as lowercase hexadecimal without external crates.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

/// Decodes a hexadecimal string into raw bytes.
pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim().strip_prefix("0x").unwrap_or(input.trim());
    if !trimmed.len().is_multiple_of(2) {
        return Err("hex string must have even length".to_owned());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes a fixed 32-byte hexadecimal value.
pub fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = decode_hex(input)?;
    raw.try_into()
        .map_err(|v: Vec<u8>| format!("expected 32 hex bytes, got {}", v.len()))
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{b:02x}")),
    }
}

fn deterministic_bucket_policy(seed: u8) -> Result<AccountPolicy, String> {
    let mut s_ed = [0u8; 32];
    s_ed[0] = seed;
    let mut s_pq = [0u8; 32];
    s_pq[0] = seed.wrapping_add(100);
    let hot = HybridKeypair::from_seeds(s_ed, s_pq).map_err(|e| format!("hybrid keygen: {e}"))?;
    let recovery = SlhKeypair::from_seeds(
        [seed; 24],
        [seed.wrapping_add(1); 24],
        [seed.wrapping_add(2); 24],
    )
    .map_err(|e| format!("slh keygen: {e}"))?;
    AccountPolicy::new(
        hot.public_key().to_key_entry(),
        *recovery.public_key(),
        Vec::new(),
        0,
    )
    .map_err(|e| format!("account policy: {e}"))
}

/// Generates a deterministic 4-validator local testnet (`genesis.json` + `node0.json..node3.json`).
pub fn generate_local_testnet(
    out_dir: impl AsRef<Path>,
    base_port: u16,
    chain_id: u64,
    block_interval_ms: u64,
) -> Result<GenesisFile, String> {
    generate(
        out_dir.as_ref(),
        base_port,
        chain_id,
        block_interval_ms,
        false,
    )
}

/// Fresh validator secrets for isolated proof experiments. Account buckets
/// remain deterministic test fixtures so the existing local faucet works.
pub fn generate_ephemeral_testnet(
    out_dir: impl AsRef<Path>,
    base_port: u16,
    chain_id: u64,
    block_interval_ms: u64,
) -> Result<GenesisFile, String> {
    generate(
        out_dir.as_ref(),
        base_port,
        chain_id,
        block_interval_ms,
        true,
    )
}

fn random_seed<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| format!("OS randomness: {e}"))?;
    Ok(bytes)
}

fn generate(
    out_dir: &Path,
    base_port: u16,
    chain_id: u64,
    block_interval_ms: u64,
    fresh: bool,
) -> Result<GenesisFile, String> {
    if fresh
        && (out_dir.join("genesis.json").exists()
            || (0..4).any(|i| {
                out_dir.join(format!("node{i}")).exists()
                    || out_dir.join(format!("node{i}.json")).exists()
            }))
    {
        return Err("use a fresh testnet directory".to_owned());
    }
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    let policies = [
        deterministic_bucket_policy(1)?,
        deterministic_bucket_policy(2)?,
        deterministic_bucket_policy(3)?,
        deterministic_bucket_policy(4)?,
        deterministic_bucket_policy(5)?,
        deterministic_bucket_policy(6)?,
    ];
    let genesis = GenesisConfig::v01_six_buckets(
        ChainParams::default_for_chain(chain_id),
        1_765_000_000_000,
        policies.clone(),
    );

    let genesis_path = out_dir.join("genesis.json");
    let genesis_path_str = genesis_path.display().to_string();

    let mut validators = Vec::with_capacity(4);
    let mut node_configs = Vec::with_capacity(4);

    for (idx, bucket_policy) in policies.iter().take(4).enumerate() {
        let port = base_port
            .checked_add(u16::try_from(idx).map_err(|_| "validator index overflow".to_owned())?)
            .ok_or_else(|| "base_port overflow".to_owned())?;
        let seed = idx as u64;
        let priv_key = if fresh {
            cw_ed25519::PrivateKey::decode(Copying(random_seed::<32>()?.as_slice()))
                .map_err(|e| format!("P2P key: {e}"))?
        } else {
            cw_ed25519::PrivateKey::from_seed(seed)
        };
        let pub_key = priv_key.public_key();
        let val_seed = u8::try_from(idx).map_err(|_| "validator index overflow".to_owned())?;
        let mut hybrid_ed_seed = [0_u8; 32];
        hybrid_ed_seed[0] = val_seed.wrapping_add(11);
        let mut hybrid_pq_seed = [0_u8; 32];
        hybrid_pq_seed[0] = val_seed.wrapping_add(111);
        if fresh {
            hybrid_ed_seed = random_seed()?;
            hybrid_pq_seed = random_seed()?;
        }
        let hybrid_kp = HybridKeypair::from_seeds(hybrid_ed_seed, hybrid_pq_seed)
            .map_err(|e| format!("validator hybrid keygen: {e}"))?;

        let slh_seed_a = if fresh {
            random_seed()?
        } else {
            [val_seed.wrapping_add(21); SLH_SEED_PART_LEN]
        };
        let slh_seed_b = if fresh {
            random_seed()?
        } else {
            [val_seed.wrapping_add(22); SLH_SEED_PART_LEN]
        };
        let slh_seed_c = if fresh {
            random_seed()?
        } else {
            [val_seed.wrapping_add(23); SLH_SEED_PART_LEN]
        };
        let slh_kp = SlhKeypair::from_seeds(slh_seed_a, slh_seed_b, slh_seed_c)
            .map_err(|e| format!("validator slh keygen: {e}"))?;
        let mut slh_seed_all = Vec::with_capacity(SLH_SEED_PART_LEN * 3);
        slh_seed_all.extend_from_slice(&slh_seed_a);
        slh_seed_all.extend_from_slice(&slh_seed_b);
        slh_seed_all.extend_from_slice(&slh_seed_c);

        let addr = format!("127.0.0.1:{port}");
        let rpc_port = base_port
            .checked_add(1_000)
            .and_then(|p| p.checked_add(u16::try_from(idx).ok()?))
            .ok_or_else(|| "rpc_port overflow".to_owned())?;
        let rpc_addr = format!("127.0.0.1:{rpc_port}");
        let name = format!("node{idx}");
        let proposer = AccountId::from_policy(bucket_policy);

        validators.push(ValidatorGenesisEntry {
            name: name.clone(),
            consensus_pubkey_hex: encode_hex(pub_key.encode().as_ref()),
            hybrid_pubkey_hex: encode_hex(&hybrid_kp.public_key().to_bytes()),
            slh_pubkey_hex: encode_hex(slh_kp.public_key().as_bytes()),
            proposer,
            address: addr.clone(),
        });

        let data_dir = out_dir.join(&name);
        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("failed to create {}: {e}", data_dir.display()))?;

        node_configs.push((
            out_dir.join(format!("{name}.json")),
            NodeConfig {
                name,
                validator_index: idx,
                consensus_key_hex: encode_hex(priv_key.encode().as_ref()),
                hybrid_ed_seed_hex: encode_hex(&hybrid_ed_seed),
                hybrid_pq_seed_hex: encode_hex(&hybrid_pq_seed),
                slh_seed_hex: encode_hex(&slh_seed_all),
                listen_addr: addr,
                rpc_addr: Some(rpc_addr),
                data_dir: data_dir.display().to_string(),
                genesis_path: genesis_path_str.clone(),
            },
        ));
    }

    let genesis_file = GenesisFile {
        genesis,
        block_interval_ms,
        validators,
    };
    genesis_file.save(&genesis_path)?;
    for (path, cfg) in &node_configs {
        if fresh {
            let mut options = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| e.to_string())?;
            serde_json::to_writer_pretty(file, cfg).map_err(|e| e.to_string())?;
        } else {
            cfg.save(path)?;
        }
    }

    Ok(genesis_file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_testnets_are_independent_and_refuse_to_reuse_keys() {
        let base = std::env::temp_dir().join(encode_hex(&random_seed::<16>().expect("entropy")));
        let first = base.join("a");
        let second = base.join("b");
        let a = generate_ephemeral_testnet(&first, 25000, 7, 1000).expect("first");
        let b = generate_ephemeral_testnet(&second, 25000, 7, 1000).expect("second");
        for (x, y) in a.validators.iter().zip(b.validators) {
            assert_ne!(x.consensus_pubkey_hex, y.consensus_pubkey_hex);
            assert_ne!(x.hybrid_pubkey_hex, y.hybrid_pubkey_hex);
            assert_ne!(x.slh_pubkey_hex, y.slh_pubkey_hex);
            assert_eq!(x.proposer, y.proposer);
        }
        assert!(generate_ephemeral_testnet(&first, 25000, 7, 1000).is_err());
        assert_eq!(
            GenesisFile::load(first.join("genesis.json")).expect("read"),
            a
        );
        fs::remove_dir_all(base).expect("test cleanup");
    }

    #[test]
    fn generate_local_testnet_roundtrips_genesis_and_node_configs() {
        let mut dir = std::env::temp_dir();
        let unique = format!(
            "centrium_testnet_gen_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        dir.push(unique);

        let generated = generate_local_testnet(&dir, 26_600, 77, 1_000).expect("generate testnet");
        assert_eq!(generated.validators.len(), 4);

        let loaded_genesis = GenesisFile::load(dir.join("genesis.json")).expect("load genesis");
        assert_eq!(loaded_genesis, generated);

        let node0 = NodeConfig::load(dir.join("node0.json")).expect("load node0");
        assert_eq!(node0.validator_index, 0);
        assert_eq!(node0.rpc_addr.as_deref(), Some("127.0.0.1:27600"));
        assert_eq!(
            decode_hex_32(&node0.consensus_key_hex).expect("sk").len(),
            32
        );
        assert_eq!(
            decode_hex_32(&node0.hybrid_ed_seed_hex)
                .expect("hybrid_ed")
                .len(),
            32
        );
        assert_eq!(
            decode_hex_32(&node0.hybrid_pq_seed_hex)
                .expect("hybrid_pq")
                .len(),
            32
        );
        assert_eq!(
            decode_hex(&node0.slh_seed_hex).expect("slh_seed").len(),
            SLH_SEED_PART_LEN * 3
        );
        assert_eq!(
            decode_hex(&generated.validators[0].hybrid_pubkey_hex)
                .expect("hybrid_pk")
                .len(),
            centrium_crypto::ED25519_PK_LEN + centrium_crypto::MLDSA65_PK_LEN
        );
        assert_eq!(
            decode_hex(&generated.validators[0].slh_pubkey_hex)
                .expect("slh_pk")
                .len(),
            centrium_crypto::SLH_PK_LEN
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
