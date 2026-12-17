#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod receipt;
mod relay;

use std::env;
use std::process::ExitCode;

use centrium_node::{NodeConfig, generate_local_testnet, run_node};

fn print_usage() {
    eprintln!(
        "Usage:\n  centrium-node verify-receipt --proof <file.cfw> --pin <hex> [--min-height <u64>] [--plan <hex> --recipient <hex> --amount <base units>]\n  centrium-node relay --path <file.cfr> --pin <hex> --min-height <u64> (--proof <file.cfw> | --rpc <url>) [--submit <path_sha256> --wallet <file.json> --max-fee <u64>] [--out <receipt.cfw>]\n  centrium-node init-testnet --out <dir> [--fresh-validators] [--base-port <u16>] [--chain-id <u64>] [--block-interval-ms <u64>]\n  centrium-node run --config <node.json> [--max-height <u64>] [--rpc-addr <ip:port>]"
    );
}

fn next_arg(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx + 1)
        .cloned()
        .ok_or_else(|| format!("missing value after {flag}"))
}

fn run_cli() -> Result<(), String> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();

    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };

    match cmd {
        "init-testnet" => {
            let mut out_dir: Option<String> = None;
            let mut base_port: u16 = 26_600;
            let mut chain_id: u64 = 1;
            let mut block_interval_ms: u64 = 1_000;
            let mut fresh = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--fresh-validators" => {
                        fresh = true;
                        i += 1;
                    }
                    "--out" => {
                        out_dir = Some(next_arg(&args, i, "--out")?);
                        i += 2;
                    }
                    "--base-port" => {
                        let raw = next_arg(&args, i, "--base-port")?;
                        base_port = raw
                            .parse()
                            .map_err(|_| format!("invalid --base-port '{raw}'"))?;
                        i += 2;
                    }
                    "--chain-id" => {
                        let raw = next_arg(&args, i, "--chain-id")?;
                        chain_id = raw
                            .parse()
                            .map_err(|_| format!("invalid --chain-id '{raw}'"))?;
                        i += 2;
                    }
                    "--block-interval-ms" => {
                        let raw = next_arg(&args, i, "--block-interval-ms")?;
                        block_interval_ms = raw
                            .parse()
                            .map_err(|_| format!("invalid --block-interval-ms '{raw}'"))?;
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for init-testnet")),
                }
            }

            let out = out_dir.ok_or_else(|| "--out <dir> is required".to_owned())?;
            let genesis = if fresh {
                centrium_node::genesis::generate_ephemeral_testnet(
                    &out,
                    base_port,
                    chain_id,
                    block_interval_ms,
                )?
            } else {
                generate_local_testnet(&out, base_port, chain_id, block_interval_ms)?
            };
            println!(
                "Initialized {}-validator testnet in {out} (chain_id={chain_id}, base_port={base_port})",
                genesis.validators.len()
            );
            Ok(())
        }
        "relay" => relay::command(&args[2..]),
        "verify-receipt" => receipt::command(&args[2..]),
        "run" => {
            let mut config_path: Option<String> = None;
            let mut max_height: Option<u64> = None;
            let mut rpc_addr: Option<String> = None;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--config" => {
                        config_path = Some(next_arg(&args, i, "--config")?);
                        i += 2;
                    }
                    "--max-height" => {
                        let raw = next_arg(&args, i, "--max-height")?;
                        let h: u64 = raw
                            .parse()
                            .map_err(|_| format!("invalid --max-height '{raw}'"))?;
                        max_height = Some(h);
                        i += 2;
                    }
                    "--rpc-addr" => {
                        rpc_addr = Some(next_arg(&args, i, "--rpc-addr")?);
                        i += 2;
                    }
                    other => return Err(format!("unknown flag '{other}' for run")),
                }
            }

            let path = config_path.ok_or_else(|| "--config <node.json> is required".to_owned())?;
            let mut config = NodeConfig::load(&path)?;
            if let Some(addr) = rpc_addr {
                config.rpc_addr = Some(addr);
            }
            run_node(config, max_height)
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

fn main() -> ExitCode {
    match run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
