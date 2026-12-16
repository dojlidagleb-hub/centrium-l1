package org.centrium.frontier

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import org.json.JSONArray
import org.json.JSONObject

/** A verified statement about ONE finalized height. No RPC, clock, disk or wallet dependency. */
internal class Witness private constructor(
    val snapshot: Snapshot, val signers: Int, val size: Int, val block: String,
    val timestamp: Long, val fingerprint: String
) {
    companion object {
        const val MAX_BYTES = 700_000
        private const val KEY = 1984
        private val namespace = "CENTRIUM-SIMPLEX-V01_FINALIZE".ascii()

        fun read(input: InputStream): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n < 0) return out.toByteArray()
                require(n > 0 && out.size() + n <= MAX_BYTES) { "Invalid CFW1 file size" }
                out.write(buf, 0, n)
            }
        }

        // Commonware UInt<u64>. The Android profile accepts 0..Long.MAX_VALUE.
        private fun uint(value: Long): ByteArray {
            require(value >= 0)
            var n = value
            val out = ByteArrayOutputStream()
            while (n >= 128) {
                out.write((n.toInt() and 127) or 128)
                n = n ushr 7
            }
            out.write(n.toInt())
            return out.toByteArray()
        }

        fun verify(raw: ByteArray, pin: String, expectedId: String? = null, chain: Long? = null): Witness {
            require(raw.size <= MAX_BYTES)
            val r = raw.reader("CFW1")
            val network = r.long
            require(network >= 0 && (chain == null || chain == network)) { "Wrong network" }
            val n = r.u8()
            require(n in 4..128) { "Invalid committee size" }
            val keys = List(n) { r.bytes(KEY) }
            val fingerprint = ("CRX-COMMITTEE-1".ascii() + raw.copyOfRange(4, r.position())).sha256()
            require(MessageDigest.isEqual(fingerprint, pin.unhex(32))) { "Committee fingerprint mismatch" }
            require(keys.map { it.copyOf(32).hex() }.distinct().size == n &&
                keys.map { it.copyOfRange(32, KEY).sha256().hex() }.distinct().size == n) { "Repeated key" }
            val header = r.bytes(144)
            val h = java.nio.ByteBuffer.wrap(header)
            val height = h.long
            require(height > 0)
            h.position(40)
            val time = h.long
            val stateRoot = h.bytes(32)
            val block = ("CRX-BLK".ascii() + header).sha256()
            val view = r.long
            val parent = r.long
            require(parent in 0 until view) { "Invalid Simplex round" }
            val proposal = u8(0) + uint(view) + uint(parent) + block
            val payload = le32(namespace.size) + namespace + proposal
            val votes = r.u8()
            require(votes in n - (n - 1) / 3..n) { "Not enough votes" }
            var last = -1
            repeat(votes) {
                val i = r.u8()
                require(i in last + 1 until n) { "Repeated or out-of-order votes" }
                last = i
                val key = keys[i]
                val pkHash = (u8(1) + key).sha512().copyOf(32)
                val prehash = ("CENTRIUM-V3.1.1\u0000".ascii() + u8(2) + le64(network) + u8(1) +
                    pkHash + le32(payload.size) + payload).sha512()
                verifyHybrid(key.copyOf(32), key.copyOfRange(32, KEY), prehash, r.bytes(3373))
            }

            val len = r.u16()
            require(len in 144..4708)
            val value = r.bytes(len)
            val book = value.reader("CFS1")
            val locked = book.long
            val closed = book.u8().also { require(it in 0..1) } == 1
            val planBytes = book.bytes(book.u16())
            val id = planBytes.sha256()
            require(expectedId == null || expectedId == id.hex()) { "Receipt for another plan" }
            val key = (if (closed) "cf1/closed/" else "cf1/live/").ascii() + id
            val leaf = ("CRX-STATE-LEAF".ascii() + le32(4) + "meta".ascii() + le32(key.size) +
                key + le32(value.size) + value).sha256()
            var hash = (u8(0) + leaf).sha256()
            val depth = r.u8()
            require(depth <= 64 && r.remaining() == depth * 33) { "Invalid Merkle path length" }
            repeat(depth) {
                val side = r.u8()
                require(side in 0..1)
                val sibling = r.bytes(32)
                hash = (u8(1) + if (side == 1) sibling + hash else hash + sibling).sha256()
            }
            require(MessageDigest.isEqual(stateRoot, hash)) { "State does not match the block" }

            // Derive the wallet view exclusively from authenticated CFS1, never RPC JSON fields.
            val plan = Plan.decode(planBytes)
            require(plan.chain == network)
            val rows = JSONArray()
            val edges = JSONArray()
            var sources = 1
            var heads = 0
            var forks = 0
            var ready = !closed
            repeat(plan.n) { i ->
                val mask = book.u16()
                edges.put(mask)
                if (mask != 0) sources = sources or bit(i)
                heads = heads or mask
                if (Integer.bitCount(mask) > 1) forks = forks or bit(i)
                val binding = book.bytes(book.u16())
                if (binding.isEmpty()) ready = false
                rows.put(if (binding.isEmpty()) JSONObject.NULL else binding.hex())
            }
            require(!book.hasRemaining())
            val terminals = heads and sources.inv()
            val paid = if (closed) terminals else terminals and plan.sinks
            val record = JSONObject().put("id", id.hex()).put("height", height)
                .put("plan_hex", planBytes.hex()).put("closed", closed).put("locked", locked)
                .put("paid_mask", paid).put("terminal_mask", terminals).put("fork_mask", forks)
                .put("refunded", plan.reserve - locked - plan.weight(paid))
                .put("ready", ready).put("rows", rows).put("edges", edges)
            return Witness(Snapshot(record, id.hex(), network), votes, n, block.hex(), time, fingerprint.hex())
        }
    }
}
