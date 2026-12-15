#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::env;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use centrium_rpc::{
    AccountView, CrxRpcClient, FinalityView, WalletFile, build_cancel_pending_tx,
    build_create_account_tx, build_freeze_tx, build_mobile_registration, build_rotate_key_tx,
    build_transfer_tx, build_unfreeze_tx, decode_hex_32, generate_hot_seeds,
};
use centrium_types::{AccountId, Hash32, SignedTx};
use serde::Serialize;

const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(250);

fn print_usage() {
    eprintln!(
        "Usage:\n  \
        crx-wallet keygen --out <wallet.json> [--seed <u8>]\n  \
        crx-wallet create-account --rpc <url> --wallet <funder.json> (--target-wallet <new.json> | --mobile-public <registration.hex>) [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet send --rpc <url> --wallet <sender.json> --to <account_id_hex> --amount <u64> [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet cancel --rpc <url> --wallet <sender.json> --pending-id <hash_hex> [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet freeze --rpc <url> --wallet <sender.json> [--account <hex>] [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet unfreeze --rpc <url> --wallet <sender.json> [--account <hex>] [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet rotate --rpc <url> --wallet <sender.json> [--new-hot-seed <u8>] [--fee <u64>] [--nonce <u64>] [--wait]\n  \
        crx-wallet account --rpc <url> --id <account_id_hex>\n  \
        crx-wallet pending --rpc <url> [--id <hex>]\n  \
        crx-wallet block --rpc <url> [--height <u64> | --hash <hex>]\n  \
        crx-wallet finality --rpc <url> [--height <u64>]"
    );
}

fn next_arg(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn parse_u64_flag(args: &[String], idx: usize, flag: &str) -> Result<u64, String> {
    let raw = next_arg(args, idx, flag)?;
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer '{raw}' for {flag}"))
}

fn parse_u8_flag(args: &[String], idx: usize, flag: &str) -> Result<u8, String> {
    let raw = next_arg(args, idx, flag)?;
    raw.parse::<u8>()
        .map_err(|_| format!("invalid u8 '{raw}' for {flag}"))
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed formatting JSON output: {e}"))?;
    println!("{json}");
    Ok(())
}

async fn resolve_tx_context(
    client: &CrxRpcClient,
    sender_id: &AccountId,
    fee_override: Option<u64>,
    nonce_override: Option<u64>,
) -> Result<(u64, u64, u64), String> {
    let finality: FinalityView = client.get_finality(None).await?;
    let fee = fee_override.unwrap_or(finality.min_base_fee);
    let nonce = match nonce_override {
        Some(n) => n,
        None => {
            let acc = client
                .get_account(sender_id)
                .await?
                .ok_or_else(|| format!("sender account {} not found on chain", sender_id))?;
            acc.nonce
        }
    };
    Ok((finality.chain_id, nonce, fee))
}

async fn wait_for_sender_nonce(
    client: &CrxRpcClient,
    sender_id: &AccountId,
    expected_min_nonce: u64,
    tx_hash_hex: &str,
) -> Result<AccountView, String> {
    let deadline = Instant::now() + DEFAULT_WAIT_TIMEOUT;
    loop {
        if let Some(acc) = client.get_account(sender_id).await?
            && acc.nonce >= expected_min_nonce
        {
            return Ok(acc);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out after {}s waiting for tx {tx_hash_hex} confirmation (expected nonce >= {expected_min_nonce})",
                DEFAULT_WAIT_TIMEOUT.as_secs()
            ));
        }
        tokio::time::sleep(WAIT_POLL_INTERVAL).await;
    }
}

async fn submit_and_maybe_wait(
    client: &CrxRpcClient,
    sender_id: &AccountId,
    stx: &SignedTx,
    wait: bool,
) -> Result<(centrium_rpc::SendTxResponse, Option<AccountView>), String> {
    let resp = client.send_tx(stx).await?;
    if !wait {
        return Ok((resp, None));
    }
    let acc = wait_for_sender_nonce(client, sender_id, stx.tx.nonce + 1, &resp.tx_hash).await?;
    Ok((resp, Some(acc)))
}

#[derive(Serialize)]
struct TxSubmitReport {
    tx: centrium_rpc::SendTxResponse,
    sender_account: Option<AccountView>,
    target_account: Option<AccountView>,
}

async fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };

    match cmd {
        "keygen" => {
            let mut out: Option<String> = None;
            let mut seed: Option<u8> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--out" => {
                        out = Some(next_arg(&args, i, "--out")?);
                        i += 2;
                    }
                    "--seed" => {
                        seed = Some(parse_u8_flag(&args, i, "--seed")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for keygen")),
                }
            }
            let out_path = out.ok_or_else(|| "--out <wallet.json> is required".to_owned())?;
            let wallet = match seed {
                Some(s) => WalletFile::from_deterministic_seed(s)?,
                None => WalletFile::generate_random()?,
            };
            wallet.save(&out_path)?;
            print_json(&serde_json::json!({
                "wallet_path": out_path,
                "account_id": wallet.account_id,
                "hot_pk_hex": wallet.hot_pk_hex,
                "recovery_pk_hex": wallet.recovery_pk_hex,
            }))
        }
        "create-account" => {
            let mut rpc: Option<String> = None;
            let mut wallet_path: Option<String> = None;
            let mut target_path: Option<String> = None;
            let mut mobile_path: Option<String> = None;
            let mut fee: Option<u64> = None;
            let mut nonce: Option<u64> = None;
            let mut wait = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--wallet" => {
                        wallet_path = Some(next_arg(&args, i, "--wallet")?);
                        i += 2;
                    }
                    "--mobile-public" => {
                        mobile_path = Some(next_arg(&args, i, "--mobile-public")?);
                        i += 2;
                    }
                    "--target-wallet" => {
                        target_path = Some(next_arg(&args, i, "--target-wallet")?);
                        i += 2;
                    }
                    "--fee" => {
                        fee = Some(parse_u64_flag(&args, i, "--fee")?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_u64_flag(&args, i, "--nonce")?);
                        i += 2;
                    }
                    "--wait" => {
                        wait = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag '{other}' for create-account")),
                }
            }

            let rpc_url = rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?;
            let funder = WalletFile::load(
                wallet_path.ok_or_else(|| "--wallet <funder.json> is required".to_owned())?,
            )?;
            let client = CrxRpcClient::connect(&rpc_url)?;
            let funder_id = funder.account_id()?;
            let (chain_id, resolved_nonce, resolved_fee) =
                resolve_tx_context(&client, &funder_id, fee, nonce).await?;
            let (stx, target_id) = match (target_path, mobile_path) {
                (Some(path), None) => {
                    let target = WalletFile::load(path)?;
                    (
                        build_create_account_tx(
                            &funder,
                            &target,
                            chain_id,
                            resolved_nonce,
                            resolved_fee,
                        )?,
                        target.account_id()?,
                    )
                }
                (None, Some(path)) => {
                    if std::fs::metadata(&path).map_err(|e| e.to_string())?.len() > 12_000 {
                        return Err("oversized registration".into());
                    }
                    let public = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
                    build_mobile_registration(
                        &funder,
                        public.trim(),
                        chain_id,
                        resolved_nonce,
                        resolved_fee,
                    )?
                }
                _ => return Err("pass exactly one of --mobile-public or --target-wallet".into()),
            };
            let (tx_resp, sender_account) =
                submit_and_maybe_wait(&client, &funder_id, &stx, wait).await?;
            let target_account = if wait {
                client.get_account(&target_id).await?
            } else {
                None
            };
            print_json(&TxSubmitReport {
                tx: tx_resp,
                sender_account,
                target_account,
            })
        }
        "send" => {
            let mut rpc: Option<String> = None;
            let mut wallet_path: Option<String> = None;
            let mut to_hex: Option<String> = None;
            let mut amount: Option<u64> = None;
            let mut fee: Option<u64> = None;
            let mut nonce: Option<u64> = None;
            let mut wait = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--wallet" => {
                        wallet_path = Some(next_arg(&args, i, "--wallet")?);
                        i += 2;
                    }
                    "--to" => {
                        to_hex = Some(next_arg(&args, i, "--to")?);
                        i += 2;
                    }
                    "--amount" => {
                        amount = Some(parse_u64_flag(&args, i, "--amount")?);
                        i += 2;
                    }
                    "--fee" => {
                        fee = Some(parse_u64_flag(&args, i, "--fee")?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_u64_flag(&args, i, "--nonce")?);
                        i += 2;
                    }
                    "--wait" => {
                        wait = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag '{other}' for send")),
                }
            }

            let rpc_url = rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?;
            let sender = WalletFile::load(
                wallet_path.ok_or_else(|| "--wallet <sender.json> is required".to_owned())?,
            )?;
            let to = AccountId(decode_hex_32(
                &to_hex.ok_or_else(|| "--to <account_id_hex> is required".to_owned())?,
            )?);
            let amt = amount.ok_or_else(|| "--amount <u64> is required".to_owned())?;

            let client = CrxRpcClient::connect(&rpc_url)?;
            let sender_id = sender.account_id()?;
            let (chain_id, resolved_nonce, resolved_fee) =
                resolve_tx_context(&client, &sender_id, fee, nonce).await?;
            let stx = build_transfer_tx(&sender, to, amt, chain_id, resolved_nonce, resolved_fee)?;
            let (tx_resp, sender_account) =
                submit_and_maybe_wait(&client, &sender_id, &stx, wait).await?;
            let target_account = if wait {
                client.get_account(&to).await?
            } else {
                None
            };
            print_json(&TxSubmitReport {
                tx: tx_resp,
                sender_account,
                target_account,
            })
        }
        "cancel" => {
            let mut rpc: Option<String> = None;
            let mut wallet_path: Option<String> = None;
            let mut pending_hex: Option<String> = None;
            let mut fee: Option<u64> = None;
            let mut nonce: Option<u64> = None;
            let mut wait = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--wallet" => {
                        wallet_path = Some(next_arg(&args, i, "--wallet")?);
                        i += 2;
                    }
                    "--pending-id" => {
                        pending_hex = Some(next_arg(&args, i, "--pending-id")?);
                        i += 2;
                    }
                    "--fee" => {
                        fee = Some(parse_u64_flag(&args, i, "--fee")?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_u64_flag(&args, i, "--nonce")?);
                        i += 2;
                    }
                    "--wait" => {
                        wait = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag '{other}' for cancel")),
                }
            }

            let rpc_url = rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?;
            let sender = WalletFile::load(
                wallet_path.ok_or_else(|| "--wallet <sender.json> is required".to_owned())?,
            )?;
            let pending_id =
                Hash32(decode_hex_32(&pending_hex.ok_or_else(|| {
                    "--pending-id <hash_hex> is required".to_owned()
                })?)?);

            let client = CrxRpcClient::connect(&rpc_url)?;
            let sender_id = sender.account_id()?;
            let (chain_id, resolved_nonce, resolved_fee) =
                resolve_tx_context(&client, &sender_id, fee, nonce).await?;
            let stx = build_cancel_pending_tx(
                &sender,
                pending_id,
                chain_id,
                resolved_nonce,
                resolved_fee,
            )?;
            let (tx_resp, sender_account) =
                submit_and_maybe_wait(&client, &sender_id, &stx, wait).await?;
            print_json(&TxSubmitReport {
                tx: tx_resp,
                sender_account,
                target_account: None,
            })
        }
        "freeze" | "unfreeze" => {
            let is_freeze = cmd == "freeze";
            let mut rpc: Option<String> = None;
            let mut wallet_path: Option<String> = None;
            let mut target_hex: Option<String> = None;
            let mut fee: Option<u64> = None;
            let mut nonce: Option<u64> = None;
            let mut wait = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--wallet" => {
                        wallet_path = Some(next_arg(&args, i, "--wallet")?);
                        i += 2;
                    }
                    "--account" => {
                        target_hex = Some(next_arg(&args, i, "--account")?);
                        i += 2;
                    }
                    "--fee" => {
                        fee = Some(parse_u64_flag(&args, i, "--fee")?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_u64_flag(&args, i, "--nonce")?);
                        i += 2;
                    }
                    "--wait" => {
                        wait = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag '{other}' for {cmd}")),
                }
            }

            let rpc_url = rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?;
            let sender = WalletFile::load(
                wallet_path.ok_or_else(|| "--wallet <sender.json> is required".to_owned())?,
            )?;
            let sender_id = sender.account_id()?;
            let target = match target_hex {
                Some(h) => AccountId(decode_hex_32(&h)?),
                None => sender_id,
            };

            let client = CrxRpcClient::connect(&rpc_url)?;
            let (chain_id, resolved_nonce, resolved_fee) =
                resolve_tx_context(&client, &sender_id, fee, nonce).await?;
            let stx = if is_freeze {
                build_freeze_tx(&sender, target, chain_id, resolved_nonce, resolved_fee)?
            } else {
                build_unfreeze_tx(&sender, target, chain_id, resolved_nonce, resolved_fee)?
            };
            let (tx_resp, sender_account) =
                submit_and_maybe_wait(&client, &sender_id, &stx, wait).await?;
            print_json(&TxSubmitReport {
                tx: tx_resp,
                sender_account,
                target_account: None,
            })
        }
        "rotate" => {
            let mut rpc: Option<String> = None;
            let mut wallet_path: Option<String> = None;
            let mut new_hot_seed: Option<u8> = None;
            let mut fee: Option<u64> = None;
            let mut nonce: Option<u64> = None;
            let mut wait = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--wallet" => {
                        wallet_path = Some(next_arg(&args, i, "--wallet")?);
                        i += 2;
                    }
                    "--new-hot-seed" => {
                        new_hot_seed = Some(parse_u8_flag(&args, i, "--new-hot-seed")?);
                        i += 2;
                    }
                    "--fee" => {
                        fee = Some(parse_u64_flag(&args, i, "--fee")?);
                        i += 2;
                    }
                    "--nonce" => {
                        nonce = Some(parse_u64_flag(&args, i, "--nonce")?);
                        i += 2;
                    }
                    "--wait" => {
                        wait = true;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag '{other}' for rotate")),
                }
            }

            let rpc_url = rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?;
            let path =
                wallet_path.ok_or_else(|| "--wallet <sender.json> is required".to_owned())?;
            let sender = WalletFile::load(&path)?;
            let sender_id = sender.account_id()?;

            let (new_ed, new_pq) = generate_hot_seeds(new_hot_seed)?;
            let (updated_wallet, new_hot_kp) = sender.with_rotated_hot(new_ed, new_pq)?;

            let client = CrxRpcClient::connect(&rpc_url)?;
            let (chain_id, resolved_nonce, resolved_fee) =
                resolve_tx_context(&client, &sender_id, fee, nonce).await?;
            let stx =
                build_rotate_key_tx(&sender, &new_hot_kp, chain_id, resolved_nonce, resolved_fee)?;
            let (tx_resp, sender_account) =
                submit_and_maybe_wait(&client, &sender_id, &stx, wait).await?;
            updated_wallet.save(&path)?;
            print_json(&TxSubmitReport {
                tx: tx_resp,
                sender_account,
                target_account: None,
            })
        }
        "account" => {
            let mut rpc: Option<String> = None;
            let mut id_hex: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--id" => {
                        id_hex = Some(next_arg(&args, i, "--id")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for account")),
                }
            }
            let client =
                CrxRpcClient::connect(&rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?)?;
            let id = AccountId(decode_hex_32(
                &id_hex.ok_or_else(|| "--id <account_id_hex> is required".to_owned())?,
            )?);
            let acc = client.get_account(&id).await?;
            print_json(&acc)
        }
        "pending" => {
            let mut rpc: Option<String> = None;
            let mut query_hex: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--id" => {
                        query_hex = Some(next_arg(&args, i, "--id")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for pending")),
                }
            }
            let client =
                CrxRpcClient::connect(&rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?)?;
            let items = client.get_pending(query_hex.as_deref()).await?;
            print_json(&items)
        }
        "block" => {
            let mut rpc: Option<String> = None;
            let mut height: Option<u64> = None;
            let mut hash_hex: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--height" => {
                        height = Some(parse_u64_flag(&args, i, "--height")?);
                        i += 2;
                    }
                    "--hash" => {
                        hash_hex = Some(next_arg(&args, i, "--hash")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for block")),
                }
            }
            let client =
                CrxRpcClient::connect(&rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?)?;
            let blk = match hash_hex {
                Some(h) => {
                    client
                        .get_block_by_hash(&Hash32(decode_hex_32(&h)?))
                        .await?
                }
                None => client.get_block_by_height(height).await?,
            };
            print_json(&blk)
        }
        "finality" => {
            let mut rpc: Option<String> = None;
            let mut height: Option<u64> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--rpc" => {
                        rpc = Some(next_arg(&args, i, "--rpc")?);
                        i += 2;
                    }
                    "--height" => {
                        height = Some(parse_u64_flag(&args, i, "--height")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for finality")),
                }
            }
            let client =
                CrxRpcClient::connect(&rpc.ok_or_else(|| "--rpc <url> is required".to_owned())?)?;
            let finality = client.get_finality(height).await?;
            print_json(&finality)
        }
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
