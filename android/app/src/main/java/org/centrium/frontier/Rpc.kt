package org.centrium.frontier

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.atomic.AtomicLong
import org.json.JSONArray
import org.json.JSONObject

internal const val LOCAL_RPC = "http://127.0.0.1:27700"

internal class RpcFailure(val method: String, val code: Int) :
    IOException("$method · RPC $code")

internal data class Tip(val chain: Long, val height: Long, val fee: Long)
internal data class Funds(val available: Long, val locked: Long, val nonce: Long, val frozen: Boolean, val height: Long)

/** Tips and accounts remain trusted reads. Pinned plan reads require a CFW1 proof. */
internal class Rpc(address: String, private val log: Trace, private val pin: String? = null) {
    companion object { private val serial = AtomicLong(0) }

    private val url = URI(address.trim()).also { uri ->
        require(uri.host != null && uri.userInfo == null && uri.fragment == null && uri.query == null)
        require(uri.scheme == "https" || (uri.scheme == "http" && uri.host in listOf("127.0.0.1", "localhost"))) {
            "Remote RPC requires HTTPS"
        }
    }.toURL()

    private fun call(method: String, param: Any? = null): Any? = timed(log, "RPC", method) {
        val id = serial.incrementAndGet()
        val obj = JSONObject().put("jsonrpc", "2.0").put("id", id).put("method", method)
        if (param != null) obj.put("params", JSONArray().put(param))
        val data = obj.toString().toByteArray(Charsets.UTF_8)
        val http = url.openConnection() as HttpURLConnection
        try {
            http.connectTimeout = 7_000
            http.readTimeout = 18_000
            http.requestMethod = "POST"
            http.instanceFollowRedirects = false
            http.useCaches = false
            http.doOutput = true
            http.setFixedLengthStreamingMode(data.size)
            http.setRequestProperty("Content-Type", "application/json")
            http.outputStream.use { it.write(data) }
            val status = http.responseCode
            if (status != 200) throw IOException("HTTP $status")
            val body = ByteArrayOutputStream()
            http.inputStream.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(body.size() + count <= 2 * 1024 * 1024) { "Response too large" }
                    body.write(buffer, 0, count)
                }
            }
            val result = JSONObject(body.toString("UTF-8"))
            require(result.getString("jsonrpc") == "2.0" && result.getLong("id") == id)
            result.optJSONObject("error")?.let { throw RpcFailure(method, it.getInt("code")) }
            require(result.has("result"))
            if (result.isNull("result")) null else result.get("result")
        } finally {
            http.disconnect()
        }
    }

    fun tip(): Tip {
        val v = call("crx_getFinality") as JSONObject
        return Tip(v.getLong("chain_id"), v.getLong("finalized_height"), v.getLong("min_base_fee")).also {
            require(it.chain >= 0 && it.height >= 0 && it.fee in 1..Long.MAX_VALUE / 16)
        }
    }

    fun funds(policy: Policy): Funds? {
        val address = policy.account.hex()
        val v = (call("crx_getAccount", address) ?: return null) as JSONObject
        require(v.getString("account_id") == address && v.getInt("hot_alg_id") == 1 &&
            v.getString("hot_pk_hash") == policy.hash.hex()) { "The active account key has changed" }
        return Funds(v.getLong("balance"), v.getLong("locked"), v.getLong("nonce"),
            v.getBoolean("frozen"), v.getLong("chain_height")).also {
            require(it.available >= 0 && it.locked >= 0 && it.nonce >= 0 && it.height >= 0)
        }
    }

    fun plan(id: String, chain: Long): Snapshot? {
        require(id.unhex(32).hex() == id)
        if (pin != null) {
            val raw = proof(id) ?: return null
            return timed(log, "CFW1", "Verifying plan · ${raw.size} B") {
                Witness.verify(raw, pin, id, chain).snapshot
            }
        }
        val v = (call("crx_getFrontier", id) ?: return null) as JSONObject
        return Snapshot(v, id, chain)
    }

    fun proof(id: String): ByteArray? {
        require(id.unhex(32).hex() == id)
        repeat(4) { attempt ->
            try {
                val hex = (call("crx_getFrontierProof", id) ?: return null) as String
                require(hex.length <= 2 * Witness.MAX_BYTES)
                return hex.unhex()
            } catch (e: RpcFailure) {
                if (e.code != -32002 || attempt == 3) throw e
                Thread.sleep(200L shl attempt)
            }
        }
        error("Block verification unavailable")
    }

    fun requireRecipient(to: String, minHeight: Long) {
        val v = call("crx_getAccount", to) as? JSONObject ?: error("Recipient is not registered")
        require(v.getString("account_id") == to && v.getLong("chain_height") >= minHeight) {
            "Wrong recipient or stale account snapshot"
        }
    }

    fun txHeight(hash: String): Long? {
        val height = call("crx_getTxHeight", hash) ?: return null
        return height.toString().toLong().also { require(it > 0) }
    }

    fun outgoing(account: String, minHeight: Long): List<HeldTransfer> {
        val rows = call("crx_getPending", account) as JSONArray
        return List(rows.length()) { rows.getJSONObject(it) }.filter { it.getString("from") == account }.map {
            val height = it.getLong("current_height")
            val held = HeldTransfer.fromJson(it)
            require(height >= minHeight && held.release > height) { "Stale pending transfer" }
            held
        }
    }

    fun submit(signed: ByteArray, lane: Int = 1): String {
        val expected = signed.transactionHash()
        val reply = call("crx_sendTx", signed.hex()) as JSONObject
        require(reply.getInt("lane") == lane && reply.getString("tx_hash") == expected) { "RPC transaction hash mismatch" }
        log("MEMPOOL", "${signed.size} B · ${expected.take(12)} · awaiting block")
        return expected
    }

    fun block(height: Long): Pair<String, String> {
        val v = call("crx_getBlock", height) as JSONObject
        require(v.getLong("height") == height)
        return v.getString("block_hash").unhex(32).hex() to v.getString("state_root").unhex(32).hex()
    }

    fun challenge(): ByteArray = (call("crx_deviceChallenge") as String).unhex(32)

    fun attest(challenge: ByteArray, device: Device, certs: List<ByteArray>): String {
        require(challenge.size == 32 && certs.size in 2..8 && certs.all { it.size <= 8192 })
        val proof = device.sign("CFD1".ascii() + challenge + device.point)
        val req = JSONObject()
            .put("challenge_hex", challenge.hex()).put("device_hex", device.point.hex())
            .put("signature_hex", proof.hex()).put("chain_hex", JSONArray(certs.map { it.hex() }))
        val reply = call("crx_verifyDevice", req) as JSONObject
        require(reply.getString("device_hex") == device.point.hex() && reply.getString("challenge_hex") == challenge.hex())
        return reply.getString("level").also { require(it == "STRONGBOX" || it == "TEE") }
    }
}
