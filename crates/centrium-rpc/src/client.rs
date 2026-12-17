use centrium_types::{AccountId, Hash32, SignedTx};
use commonware_codec::Encode;
use jsonrpsee::core::client::{ClientT, Error as ClientError};
use jsonrpsee::core::params::ArrayParams;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};

use crate::types::{AccountView, BlockView, FinalityView, PendingView, SendTxResponse, encode_hex};

/// Typed HTTP JSON-RPC client for `centrium-node` (`crx_*` namespace).
pub struct CrxRpcClient {
    inner: HttpClient,
}

impl CrxRpcClient {
    /// Connects to a Centrium JSON-RPC HTTP endpoint (e.g. `http://127.0.0.1:27600`).
    pub fn connect(url: &str) -> Result<Self, String> {
        let inner = HttpClientBuilder::default()
            .build(url)
            .map_err(|e| format!("failed creating HTTP RPC client for {url}: {e}"))?;
        Ok(Self { inner })
    }

    /// Calls `crx_sendTx` with a canonically encoded [`SignedTx`].
    pub async fn send_tx(&self, stx: &SignedTx) -> Result<SendTxResponse, String> {
        let tx_hex = encode_hex(stx.encode().as_ref());
        let mut params = ArrayParams::new();
        params
            .insert(tx_hex)
            .map_err(|e| format!("encode crx_sendTx params: {e}"))?;
        self.inner
            .request("crx_sendTx", params)
            .await
            .map_err(|e| format!("crx_sendTx failed: {e}"))
    }

    /// Returns only finalized data, or None for an unknown plan.
    pub async fn get_frontier(
        &self,
        id: &Hash32,
    ) -> Result<Option<crate::types::FrontierView>, String> {
        let mut params = ArrayParams::new();
        params
            .insert(encode_hex(id.as_bytes()))
            .map_err(|e| e.to_string())?;
        self.inner
            .request("crx_getFrontier", params)
            .await
            .map_err(|e| e.to_string())
    }

    /// Fetches untrusted CFW1 bytes. Callers must verify the committee pin,
    /// inclusion, plan ID and height before using this snapshot.
    pub async fn get_frontier_proof(&self, id: &Hash32) -> Result<Option<Vec<u8>>, String> {
        let mut retries = 3;
        loop {
            let mut params = ArrayParams::new();
            params
                .insert(encode_hex(id.as_bytes()))
                .map_err(|e| e.to_string())?;
            let result: Result<Option<String>, _> =
                self.inner.request("crx_getFrontierProof", params).await;
            match result {
                Ok(proof) => return proof.as_deref().map(crate::decode_hex).transpose(),
                // A block can commit between the state and certificate writes.
                Err(ClientError::Call(e)) if e.code() == -32002 && retries > 0 => {
                    retries -= 1;
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Err(e) => return Err(format!("crx_getFrontierProof failed: {e}")),
            }
        }
    }

    /// Calls `crx_getAccount` for `id`.
    pub async fn get_account(&self, id: &AccountId) -> Result<Option<AccountView>, String> {
        let mut params = ArrayParams::new();
        params
            .insert(encode_hex(id.as_bytes()))
            .map_err(|e| format!("encode crx_getAccount params: {e}"))?;
        self.inner
            .request("crx_getAccount", params)
            .await
            .map_err(|e| format!("crx_getAccount failed: {e}"))
    }

    /// Returns the indexed finalized height, or None for an unknown transaction.
    pub async fn get_tx_height(&self, hash: &Hash32) -> Result<Option<u64>, String> {
        let mut params = ArrayParams::new();
        params
            .insert(encode_hex(hash.as_bytes()))
            .map_err(|e| e.to_string())?;
        self.inner
            .request("crx_getTxHeight", params)
            .await
            .map_err(|e| e.to_string())
    }

    /// Calls `crx_getPending` optionally filtered by `pending_id` or `AccountId` hex.
    pub async fn get_pending(&self, query_hex: Option<&str>) -> Result<Vec<PendingView>, String> {
        let mut params = ArrayParams::new();
        if let Some(q) = query_hex {
            params
                .insert(q)
                .map_err(|e| format!("encode crx_getPending params: {e}"))?;
        }
        self.inner
            .request("crx_getPending", params)
            .await
            .map_err(|e| format!("crx_getPending failed: {e}"))
    }

    /// Calls `crx_getBlock` by height (or `"latest"` when `None`).
    pub async fn get_block_by_height(
        &self,
        height: Option<u64>,
    ) -> Result<Option<BlockView>, String> {
        let mut params = ArrayParams::new();
        match height {
            Some(h) => params
                .insert(h)
                .map_err(|e| format!("encode crx_getBlock params: {e}"))?,
            None => params
                .insert("latest")
                .map_err(|e| format!("encode crx_getBlock params: {e}"))?,
        }
        self.inner
            .request("crx_getBlock", params)
            .await
            .map_err(|e| format!("crx_getBlock failed: {e}"))
    }

    /// Calls `crx_getBlock` by 32-byte canonical block hash.
    pub async fn get_block_by_hash(&self, hash: &Hash32) -> Result<Option<BlockView>, String> {
        let mut params = ArrayParams::new();
        params
            .insert(encode_hex(hash.as_bytes()))
            .map_err(|e| format!("encode crx_getBlock params: {e}"))?;
        self.inner
            .request("crx_getBlock", params)
            .await
            .map_err(|e| format!("crx_getBlock failed: {e}"))
    }

    /// Calls `crx_getFinality` at `height` (or latest tip when `None`).
    pub async fn get_finality(&self, height: Option<u64>) -> Result<FinalityView, String> {
        let mut params = ArrayParams::new();
        if let Some(h) = height {
            params
                .insert(h)
                .map_err(|e| format!("encode crx_getFinality params: {e}"))?;
        }
        self.inner
            .request("crx_getFinality", params)
            .await
            .map_err(|e| format!("crx_getFinality failed: {e}"))
    }
}
