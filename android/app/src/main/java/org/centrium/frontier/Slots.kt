package org.centrium.frontier

import org.json.JSONObject

internal typealias Trace = (stage: String, detail: String) -> Unit

internal inline fun <T> timed(log: Trace, stage: String, name: String, block: () -> T): T {
    val begin = System.nanoTime()
    var ok = false
    try {
        val result = block()
        ok = true
        return result
    } finally {
        val outcome = if (ok) "OK" else "ERROR"
        log(stage, "$outcome · $name · ${(System.nanoTime() - begin) / 1000} µs")
    }
}

internal fun JSONObject.snapshot(id: String, chain: Long) = Snapshot(getJSONObject("snapshot"), id, chain)

internal class Accepted(val ack: ByteArray, val duplicate: Boolean)

/** A durable one-in, one-out slot. An outbound intent is irrevocable, even without ACK. */
internal class Slots(
    private val disk: Journal,
    private val device: Device,
    private val account: ByteArray,
    private val chain: Long,
    private val log: Trace
) {
    fun cache(snap: Snapshot) {
        val plan = snap.plan
        val id = plan.id.hex()
        val i = plan.index(account)
        require(plan.chain == chain)
        if (snap.book.rows[i] != null) snap.book.checkDevice(i, device)
        disk.update(id) { rec ->
            if (rec.has("snapshot")) snap.follows(rec.snapshot(id, chain))
            rec.put("snapshot", snap.json)
            rec.put("observed", System.currentTimeMillis())
        }
        log("L1", "H=${snap.height} · ${snap.book.rows.count { it != null }}/${plan.n} rows · ready ${snap.ready}")
    }

    private fun <T> commit(id: String, event: String, work: (JSONObject, Snapshot, Int) -> T): T =
        timed(log, "DISK", event) {
            disk.update(id) { rec ->
                val snap = rec.snapshot(id, chain)
                val me = snap.plan.index(account)
                require(snap.ready) { "Incomplete snapshot or closed plan" }
                require(snap.book.row(me).point.contentEquals(device.point)) { "Unexpected key binding" }
                work(rec, snap, me)
            }
        }

    fun request(id: String) = commit(id, "Invoice saved before advertising") { rec, snap, me ->
        require(me > 0) { "The sponsor cannot receive" }
        val previous = rec.optionalBytes("invoice")
        if (previous != null) {
            Packets.verifyInvoice(snap.book, me, previous)
            previous
        } else {
            require(canInclude(snap.height, snap.plan.deadline)) { "Too late to submit" }
            require(!snap.occupied(me)) { "Slot already presented" }
            val ask = timed(log, "P256", "Signing CFI1") { Packets.invoice(snap.book, me, device) }
            rec.put("invoice", ask.hex())
            ask
        }
    }

    fun prepare(id: String, to: Int, request: ByteArray): ByteArray =
        commit(id, "Saving outgoing CFM1 before the first ATT write") { rec, snap, me ->
            val book = snap.book
            timed(log, "P256", "Checking CFI1, #$to") { Packets.verifyInvoice(book, to, request) }
            val previous = rec.optionalBytes("out")
            if (previous != null) {
                require(rec.getInt("to") == to && request.contentEquals(rec.bin("outInvoice"))) {
                    "Outgoing slot in use. Retry with the original recipient"
                }
                Packets.verifyPayment(book, to, request, previous)
                log("RETRY", "Resending saved ${previous.size} B")
                previous
            } else {
                require(canInclude(snap.height, snap.plan.deadline)) { "Too late to submit" }
                require(!snap.occupied(to) && snap.edges[me] == 0) { "Slot already used" }
                val prefix = if (me == 0) null else Route.decode(
                    requireNotNull(rec.optionalBytes("path")) { "Receive a payment first" }
                )
                require((prefix?.target ?: 0) == me)
                val path = timed(log, "HMAC", "Opening #$me → #$to") { Route.issue(book, prefix, to, device) }
                val packet = timed(log, "P256", "Signing CFM1") { Packets.payment(book, request, path, device) }
                rec.put("out", packet.hex()).put("outInvoice", request.hex()).put("to", to)
                    .put("outAt", System.currentTimeMillis())
                packet
            }
        }

    fun accept(id: String, packet: ByteArray): Accepted = commit(id, "Incoming path and ACK") { rec, snap, me ->
        val old = rec.optionalBytes("in")
        if (old != null) {
            require(old.contentEquals(packet)) { "A different payment occupies the incoming slot" }
            log("RETRY", "Duplicate CFM1 · returning original ACK")
            Accepted(rec.bin("ack"), duplicate = true)
        } else {
            require(canInclude(snap.height, snap.plan.deadline)) { "Too late to submit" }
            require(!snap.occupied(me)) { "Slot already presented" }
            val route = timed(log, "VERIFY", "Path, challenge, commitments and P-256") {
                Packets.verifyPayment(snap.book, me, rec.bin("invoice"), packet)
            }
            val ack = timed(log, "P256", "Signing CFA1") { device.packet(Packets.ackBody(packet)) }
            rec.put("in", packet.hex()).put("path", route.encode().hex()).put("ack", ack.hex())
                .put("inAt", System.currentTimeMillis())
            Accepted(ack, duplicate = false)
        }
    }

    fun acknowledge(id: String, ack: ByteArray) {
        commit(id, "Sender ACK") { rec, snap, _ ->
            val to = rec.getInt("to")
            val packet = rec.bin("out")
            timed(log, "VERIFY", "CFA1 · P-256 and SHA-256") { Packets.verifyAck(snap.book, to, packet, ack) }
            val route = Packets.verifyPayment(snap.book, to, rec.bin("outInvoice"), packet)
            rec.put("receipt", ack.hex()).put("relay", route.encode().hex())
                .put("ackAt", System.currentTimeMillis())
        }
    }

    /** A signed ACK authorizes relay of the longer path. Never publish an unacknowledged extension. */
    fun due(rec: JSONObject, snap: Snapshot): Route? {
        if (!snap.ready || !canInclude(snap.height, snap.plan.deadline)) return null
        val bytes = rec.optionalBytes("relay") ?: rec.optionalBytes("path") ?: return null
        val route = Route.decode(bytes)
        route.verify(snap.book)
        return route.takeUnless { it.included(snap.edges) }
    }
}
