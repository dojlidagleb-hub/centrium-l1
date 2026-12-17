package org.centrium.frontier

import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONObject

/** Stable filenames are authenticated as AAD. Rollback by a compromised OS remains possible. */
internal class Journal(
    private val dir: File,
    private val key: SecretKey,
    private val syncDirectory: (File) -> Unit
) {
    companion object {
        // App and WorkManager share a single process. No network calls under this lock.
        private val writer = Any()
        private val idPattern = Regex("[0-9a-f]{64}")
        private val archivePattern = Regex("retired-(plan|order)-[0-9a-f]{64}")
    }

    init { check(dir.isDirectory || dir.mkdirs()) { "Storage unavailable" } }

    fun seal(label: String, raw: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key)
        c.updateAAD("centrium/1/$label".ascii())
        check(c.iv.size == 12)
        return c.iv + c.doFinal(raw)
    }

    fun unseal(label: String, blob: ByteArray): ByteArray {
        require(blob.size >= 28) { "Truncated record" }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
        c.updateAAD("centrium/1/$label".ascii())
        return c.doFinal(blob, 12, blob.size - 12)
    }

    private fun file(name: String): File {
        require(name == "identity" || name == "settings" || name == "orders" || name == "activity" ||
            idPattern.matches(name) || archivePattern.matches(name))
        return File(dir, "$name.cfj")
    }

    fun ids(): List<String> = synchronized(writer) {
        requireNotNull(dir.list()).filter { it.endsWith(".cfj") }
            .map { it.removeSuffix(".cfj") }.filter { idPattern.matches(it) }.sorted()
    }

    fun read(name: String): JSONObject? = synchronized(writer) {
        val path = file(name)
        if (!path.exists()) return@synchronized null
        require(path.length() in 28L..131072L) { "Damaged journal" }
        val raw = unseal("data/$name", path.readBytes())
        try {
            JSONObject(raw.toString(Charsets.UTF_8))
        } finally {
            raw.fill(0)
        }
    }

    /** Caller gets no result on a write failure, including failure after rename. */
    fun <T> update(name: String, change: (JSONObject) -> T): T = synchronized(writer) {
        val data = read(name) ?: JSONObject()
        val result = change(data)
        val raw = data.toString().toByteArray(Charsets.UTF_8)
        val blob = try { seal("data/$name", raw) } finally { raw.fill(0) }
        require(blob.size <= 131072)
        val dest = file(name)
        val temp = File(dir, "$name.next")
        FileOutputStream(temp).use {
            it.write(blob)
            it.fd.sync()
        }
        Files.move(temp.toPath(), dest.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        syncDirectory(dir)
        result
    }
}

internal fun JSONObject.bin(name: String) = getString(name).unhex()
internal fun JSONObject.optionalBytes(name: String): ByteArray? = if (isNull(name)) null else bin(name)

/** Validate the trusted RPC's encoding and all locally checkable settlement arithmetic. */
internal class Snapshot(val json: JSONObject, id: String, chain: Long) {
    val plan = Plan.decode(json.bin("plan_hex"))
    val height = json.getLong("height")
    val closed = json.getBoolean("closed")
    val book: Book
    val edges: List<Int>
    val paid = json.getInt("paid_mask")
    val terminal = json.getInt("terminal_mask")
    val forks = json.getInt("fork_mask")
    val liability: Liability?
    val locked = json.getLong("locked")
    val refunded = json.getLong("refunded")
    val ready: Boolean get() = book.ready && !closed

    init {
        require(plan.id.hex() == id && json.getString("id") == id && plan.chain == chain) { "Plan or network mismatch" }
        require(height >= 0 && plan.deadline > 0 && closed == (height >= plan.deadline)) { "Invalid closing height" }
        val r = json.getJSONArray("rows")
        val e = json.getJSONArray("edges")
        require(r.length() == plan.n && e.length() == plan.n)
        book = Book(plan, List(plan.n) { if (r.isNull(it)) null else r.getString(it).unhex() })
        require(ready == json.getBoolean("ready"))
        // Final receipts discard commitment rows. Edges and allocations remain verifiable.
        require(!closed || book.rows.all { it == null })
        edges = List(plan.n) { e.getInt(it) }
        var sources = 1
        var heads = 0
        var forkMask = 0
        for ((i, row) in edges.withIndex()) {
            require(row and plan.nodes[i].outgoing == row) { "Unknown link in the RPC response" }
            if (row != 0) {
                require((closed || book.ready) && (i == 0 || heads and bit(i) != 0)) { "Disconnected branch" }
                sources = sources or bit(i)
                heads = heads or row
                if (Integer.bitCount(row) > 1) forkMask = forkMask or bit(i)
            }
        }
        require(forks == forkMask && terminal == heads and sources.inv())
        require(paid == if (closed) terminal else terminal and plan.sinks)
        liability = if (closed) null else if (sources == 1) plan.initial else plan.liability(sources)
        val balance = if (liability == null) 0L else liability.total - plan.weight(paid)
        require(locked == balance && refunded == plan.reserve - locked - plan.weight(paid)) { "Reserve mismatch" }
    }

    fun follows(old: Snapshot) {
        require(plan.id.contentEquals(old.plan.id) && height >= old.height && (!old.closed || closed)) {
            "The RPC returned an older snapshot"
        }
        if (height == old.height || old.closed) {
            require(edges == old.edges && book.rows.map { it != null } == old.book.rows.map { it != null }) {
                "The finalized snapshot changed"
            }
        }
        for (i in edges.indices) {
            require(edges[i] and old.edges[i] == old.edges[i]) { "Proof rollback detected" }
            if (closed) continue
            val row = old.book.rows[i] ?: continue
            require(row.encode(plan, i).contentEquals(book.row(i).encode(plan, i))) { "Key substitution detected" }
        }
    }

    fun occupied(i: Int) = edges.any { it and bit(i) != 0 }
}
