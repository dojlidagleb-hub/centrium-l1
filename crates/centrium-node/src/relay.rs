//! A courier pays only the outer fee. Never sign an operation supplied as opaque bytes.
use crate::receipt::{self, Checked};
use centrium_frontier::{Id, MAX_PAYLOAD, Operation, Path};
use centrium_node::{decode_hex_32, encode_hex};
use centrium_rpc::{CrxRpcClient, WalletFile, build_frontier_tx};
use centrium_types::Hash32;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{Read, Write},
    time::Duration,
};

struct Submission<'a> {
    wallet: &'a str,
    max_fee: u64,
}

// At tip H-1 even the next block will close the plan before presentation.
fn can_include(tip: u64, deadline: u64) -> bool {
    deadline.saturating_sub(tip) > 1
}

struct Request<'a> {
    path: Path,
    pin: Id,
    min_height: u64,
    proof: Option<&'a str>,
    rpc: Option<&'a str>,
    submit: Option<Submission<'a>>,
    out: Option<&'a str>,
}

impl<'a> Request<'a> {
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let mut fields = BTreeMap::new();
        for pair in args.chunks(2) {
            if pair.len() != 2
                || !matches!(
                    pair[0].as_str(),
                    "--path"
                        | "--pin"
                        | "--min-height"
                        | "--proof"
                        | "--rpc"
                        | "--submit"
                        | "--wallet"
                        | "--max-fee"
                        | "--out"
                )
                || fields.insert(pair[0].as_str(), pair[1].as_str()).is_some()
            {
                return Err("invalid or duplicate relay option".into());
            }
        }
        let get = |name: &str| fields.get(name).copied();
        let pin = decode_hex_32(get("--pin").ok_or("missing --pin")?)?;
        let min_height = get("--min-height")
            .ok_or("missing --min-height")?
            .parse()
            .map_err(|_| "invalid --min-height")?;
        let (rpc, proof) = (get("--rpc"), get("--proof"));
        if rpc.is_some() == proof.is_some() {
            return Err("provide exactly one of --rpc or --proof".into());
        }
        let mut bytes = Vec::new();
        File::open(get("--path").ok_or("missing --path")?)
            .map_err(|e| e.to_string())?
            .take(MAX_PAYLOAD as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        let path = Path::decode(&bytes).map_err(|e| e.to_string())?;
        let submit = match (get("--submit"), get("--wallet"), get("--max-fee")) {
            (None, None, None) => None,
            (Some(hash), Some(wallet), Some(fee)) if rpc.is_some() => {
                if decode_hex_32(hash)? != <[u8; 32]>::from(Sha256::digest(&bytes)) {
                    return Err("path differs from approved SHA-256".into());
                }
                Some(Submission {
                    wallet,
                    max_fee: fee.parse().map_err(|_| "invalid --max-fee")?,
                })
            }
            _ => {
                return Err(
                    "submission requires --rpc, --submit, --wallet and --max-fee together".into(),
                );
            }
        };
        Ok(Self {
            path,
            pin,
            min_height,
            proof,
            rpc,
            submit,
            out: get("--out"),
        })
    }

    fn check(&self, raw: &[u8]) -> Result<Checked, String> {
        let checked = receipt::verify(raw, &self.pin)?;
        if checked.book.plan().id() != self.path.id() || checked.header.height < self.min_height {
            return Err("unexpected plan or snapshot below minimum height".into());
        }
        Ok(checked)
    }

    async fn fetch(&self, client: &CrxRpcClient) -> Result<Vec<u8>, String> {
        client
            .get_frontier_proof(&Hash32(self.path.id()))
            .await?
            .ok_or("plan unavailable".into())
    }

    // Only a newer, independently checked snapshot can confirm a new payout.
    async fn wait_for_credit(
        &self,
        client: &CrxRpcClient,
        height: u64,
        bit: u16,
    ) -> Result<(Vec<u8>, u64), String> {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let Ok(bytes) = self.fetch(client).await else {
                continue;
            };
            let snapshot = self.check(&bytes)?;
            if snapshot.header.height > height && snapshot.book.paid() & bit != 0 {
                return Ok((bytes, snapshot.header.height));
            }
            if snapshot.book.closed() {
                return Err("plan closed without payout".into());
            }
        }
    }

    async fn run(&self) -> Result<(), String> {
        let client = self.rpc.map(CrxRpcClient::connect).transpose()?;
        let raw = match (self.proof, &client) {
            (Some(file), None) => receipt::read_file(file)?,
            (None, Some(c)) => self.fetch(c).await?,
            _ => return Err("invalid proof source".into()),
        };
        let checked = self.check(&raw)?;
        let height = checked.header.height;
        let slot = usize::from(self.path.last());
        let bit = 1u16 << slot;
        let plan = checked.book.plan();
        if checked.book.closed() {
            return Err("plan closed, check the final credit with verify-receipt".into());
        }
        if plan.sinks() & bit == 0 {
            return Err("courier requires a terminal recipient with no outgoing edges".into());
        }
        let recipient = plan.vertices()[slot];
        let mut report = json!({
            "plan": encode_hex(&self.path.id()), "chain": plan.chain(), "height": height,
            "deadline": plan.deadline(), "recipient": encode_hex(&recipient.account),
            "amount": recipient.weight, "path_sha256": encode_hex(&Sha256::digest(self.path.encode())),
        });
        let paid = if checked.book.paid() & bit != 0 {
            // Do not spend another fee even if a different route adds new edges.
            self.path.verify(&checked.book).map_err(|e| e.to_string())?;
            report["status"] = json!("already_paid");
            raw
        } else {
            if !can_include(height, plan.deadline()) {
                return Err("no remaining inclusion block before deadline".into());
            }
            let mut projected = checked.book.clone();
            let delta = projected.present(&self.path).map_err(|e| e.to_string())?;
            if delta.paid != bit {
                return Err("path does not produce the expected new credit".into());
            }
            let (Some(submit), Some(client)) = (&self.submit, &client) else {
                if self.out.is_some() {
                    return Err("unpaid preview has no receipt to export".into());
                }
                report["status"] = json!("preview");
                report["projected_refund"] = json!(delta.refund);
                report["projected_locked"] = json!(projected.locked());
                println!("{report}");
                return Ok(());
            };
            if let Some(file) = self.out
                && std::path::Path::new(file)
                    .try_exists()
                    .map_err(|e| e.to_string())?
            {
                return Err("receipt destination exists".into());
            }
            let (tx, fee) = submit.send(client, &self.path, &checked).await?;
            report["submitted_tx"] = json!(tx);
            report["signed_fee"] = json!(fee);
            let (proof, confirmed) = tokio::time::timeout(
                Duration::from_secs(30),
                self.wait_for_credit(client, height, bit),
            )
            .await
            .map_err(|_| format!("transaction {tx} submitted, payout unconfirmed after 30s"))?
            .map_err(|e| format!("transaction {tx} submitted, payout unconfirmed: {e}"))?;
            report["height"] = json!(confirmed);
            report["status"] = json!("paid");
            proof
        };
        report["credit_id"] = json!(receipt::credit_id(
            &self.pin,
            &self.path.id(),
            &recipient.account
        ));
        if let Some(file) = self.out {
            File::create_new(file)
                .and_then(|mut f| f.write_all(&paid))
                .map_err(|e| format!("payout verified but receipt export failed: {e}"))?;
        }
        println!("{report}");
        Ok(())
    }
}

impl Submission<'_> {
    async fn send(
        &self,
        client: &CrxRpcClient,
        path: &Path,
        checked: &Checked,
    ) -> Result<(String, u64), String> {
        let plan = checked.book.plan();
        let tip = client.get_finality(None).await?;
        let fee = tip.min_base_fee;
        if fee > self.max_fee {
            return Err("base fee exceeds --max-fee".into());
        }
        if tip.chain_id != plan.chain()
            || tip.finalized_height < checked.header.height
            || !can_include(tip.finalized_height, plan.deadline())
        {
            return Err("inconsistent chain or tip outside relay window".into());
        }
        let wallet = WalletFile::load(self.wallet)?;
        let id = wallet.account_id()?;
        let account = client
            .get_account(&id)
            .await?
            .ok_or("unknown courier account")?;
        if decode_hex_32(&account.account_id)? != id.0
            || account.chain_height < tip.finalized_height
            || !can_include(account.chain_height, plan.deadline())
            || account.frozen
            || account.balance < fee
        {
            return Err("courier unavailable, insufficient funds or inconsistent height".into());
        }
        let stx = build_frontier_tx(
            &wallet,
            &Operation::Present(path.clone()),
            plan.chain(),
            account.nonce,
            fee,
        )?;
        let hash = encode_hex(stx.tx_hash().as_bytes());
        let response = client.send_tx(&stx).await.map_err(|_| {
            format!("submission of {hash} not acknowledged, check payout before retrying")
        })?;
        if response.tx_hash != hash || response.lane != 1 || response.pending_id.is_some() {
            return Err(format!(
                "unexpected RPC acknowledgement for {hash}, check payout before retrying"
            ));
        }
        Ok((hash, fee))
    }
}

pub(super) fn command(args: &[String]) -> Result<(), String> {
    let request = Request::parse(args)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(request.run())
}

#[test]
fn inclusion_must_precede_scheduled_close() {
    assert!(can_include(98, 100));
    assert!(!can_include(99, 100));
    assert!(!can_include(100, 100));
    assert!(!can_include(u64::MAX, 100));
}
