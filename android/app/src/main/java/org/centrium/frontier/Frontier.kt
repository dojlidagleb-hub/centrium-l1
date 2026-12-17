package org.centrium.frontier

import java.nio.ByteBuffer
import java.security.MessageDigest

internal const val UNIT = 1_000_000_000L
internal const val MAX_RESERVE = 1000 * UNIT
internal fun bit(i: Int) = 1 shl i
internal fun bits(mask: Int) = (0 until 12).filter { mask and bit(it) != 0 }
internal fun canInclude(height: Long, deadline: Long): Boolean = height >= 0L && deadline > 1L && height < deadline - 1L

internal fun creditId(pin: ByteArray, planId: ByteArray, recipient: ByteArray): String {
    require(pin.size == 32 && planId.size == 32 && recipient.size == 32) { "Invalid credit ID input" }
    return ("CRX-FRONTIER-CREDIT-1".ascii() + pin + planId + recipient).sha256().hex()
}

internal fun creditId(pinHex: String, planIdHex: String, recipientHex: String): String =
    creditId(pinHex.unhex(32), planIdHex.unhex(32), recipientHex.unhex(32))
internal data class Liability(val inside: Int, val recipients: Int, val total: Long)
internal class Vertex(val account: ByteArray, val weight: Long, val outgoing: Int)

internal class Plan(val chain: Long, val nonce: Long, val deadline: Long, val nodes: List<Vertex>) {
    val n = nodes.size
    val all = bit(n) - 1
    val initial: Liability
    val reserve: Long
    val id: ByteArray
    val sinks: Int

    init {
        require(n in 2..12) { "Choose 2 to 12 accounts" }
        var reached = 1
        var leaves = 0
        for ((i, v) in nodes.withIndex()) {
            require(v.account.size == 32 && nodes.take(i).none { it.account.contentEquals(v.account) }) {
                "Each account must be unique"
            }
            require(reached and bit(i) != 0) { "No path to #$i" }
            require(if (i == 0) v.weight == 0L else v.weight in 1..MAX_RESERVE) { "Invalid amount for #$i" }
            val validMask = bit(n) - bit(i + 1)
            require(v.outgoing and validMask == v.outgoing) { "Invalid destination from #$i" }
            if (v.outgoing == 0) leaves = leaves or bit(i)
            if (i > 0) for (j in bits(v.outgoing)) {
                require(nodes[j].weight <= v.weight) { "The amount increases from #$i to #$j" }
            }
            reached = reached or v.outgoing
        }
        sinks = leaves
        initial = liability(1)
        reserve = initial.total
        require(reserve in 1_000_000L..MAX_RESERVE) { "Reserve must be 0.001 to 1,000 CRX" }
        id = encode().sha256()
    }

    fun weight(mask: Int) = nodes.indices.sumOf { if (mask and bit(it) != 0) nodes[it].weight else 0L }

    // Independent enumeration of rooted supersets of observed spenders.
    fun envelope(sources: Int) = liability(sources).total

    fun liability(sources: Int): Liability {
        require(sources and 1 == 1 && sources and all == sources)
        var best = Liability(all, 0, 0L)
        for (s in 1..all step 2) {
            if (s and sources != sources) continue
            var heads = 0
            for (i in nodes.indices) if (s and bit(i) != 0) heads = heads or nodes[i].outgoing
            if (s and (heads or 1) == s) {
                val recipients = heads and s.inv()
                val total = weight(recipients)
                if (total > best.total || total == best.total && s < best.inside) {
                    best = Liability(s, recipients, total)
                }
            }
        }
        return best
    }

    fun encode(): ByteArray {
        val out = ByteBuffer.allocate(37 + 42 * n)
        out.put("CFP1".ascii()).putLong(chain).putLong(nonce).putLong(deadline).putLong(reserve).put(n.toByte())
        for (v in nodes) out.put(v.account).putLong(v.weight).putShort(v.outgoing.toShort())
        return out.array()
    }

    fun index(account: ByteArray) = nodes.indexOfFirst { it.account.contentEquals(account) }.also {
        require(it >= 0) { "This account is outside the plan" }
    }

    companion object {
        fun decode(raw: ByteArray): Plan {
            require(raw.size in 121..541)
            val r = raw.reader("CFP1")
            val chain = r.long
            val nonce = r.long
            val deadline = r.long
            val reserve = r.long
            val n = r.u8()
            require(n in 2..12 && r.remaining() == 42 * n)
            val plan = Plan(chain, nonce, deadline, List(n) { Vertex(r.bytes(32), r.long, r.u16()) })
            require(plan.reserve == reserve) { "Incorrect reserve" }
            return plan
        }
    }
}

internal fun openingInput(plan: Plan, i: Int, j: Int) = "CFX1".ascii() + plan.id + u8(i) + u8(j)
internal fun commitment(plan: Plan, i: Int, j: Int, x: ByteArray): ByteArray {
    require(x.size == 32)
    return ("CFC1".ascii() + plan.id + u8(i) + u8(j) + x).sha256()
}

internal class Binding private constructor(
    val point: ByteArray,
    val commits: Map<Int, ByteArray>,
    val signature: ByteArray
) {
    fun encode(plan: Plan, i: Int) = body(plan, i, point, commits) + signature

    fun check(plan: Plan, i: Int, j: Int, x: ByteArray) {
        val hash = requireNotNull(commits[j]) { "No link from #$i to #$j" }
        require(MessageDigest.isEqual(hash, commitment(plan, i, j, x))) { "The link secret does not match" }
    }

    companion object {
        private fun body(plan: Plan, i: Int, point: ByteArray, hashes: Map<Int, ByteArray>): ByteArray {
            var out = "CFB1".ascii() + plan.id + u8(i) + point
            for (j in bits(plan.nodes[i].outgoing)) out += hashes.getValue(j)
            return out
        }

        fun create(plan: Plan, i: Int, key: Device): ByteArray {
            val hashes = bits(plan.nodes[i].outgoing).associateWith { j ->
                val x = key.hmac(openingInput(plan, i, j))
                try {
                    commitment(plan, i, j, x)
                } finally {
                    x.fill(0)
                }
            }
            return key.packet(body(plan, i, key.point, hashes))
        }

        fun decode(plan: Plan, i: Int, raw: ByteArray): Binding {
            val targets = bits(plan.nodes[i].outgoing)
            require(raw.size == 166 + 32 * targets.size) { "Invalid row length for #$i" }
            val r = raw.reader("CFB1")
            require(r.bytes(32).contentEquals(plan.id) && r.u8() == i) { "Plan or index mismatch" }
            val point = r.bytes(65)
            val commits = targets.associateWith { r.bytes(32) }
            val distinct = commits.values.map { it.hex() }.toSet()
            require(distinct.size == targets.size && commits.values.none { c -> c.all { it == 0.toByte() } })
            P256.body(point, raw)
            return Binding(point, commits, r.bytes(64))
        }
    }
}

/** A trusted online snapshot, never assembled from unauthenticated BLE data. */
internal class Book(val plan: Plan, encodedRows: List<ByteArray?>) {
    init { require(encodedRows.size == plan.n) }
    val rows = encodedRows.mapIndexed { i, raw -> raw?.let { Binding.decode(plan, i, it) } }
    val ready = rows.all { it != null }

    init {
        val points = rows.filterNotNull().map { it.point.hex() }
        require(points.distinct().size == points.size) { "Two participants share a key" }
    }

    fun row(i: Int) = requireNotNull(rows.getOrNull(i)) { "Missing row #$i" }

    fun checkDevice(i: Int, device: Device) {
        val row = row(i)
        require(device.point.contentEquals(row.point)) { "This plan is bound to a different key" }
        for (j in row.commits.keys) {
            val x = device.hmac(openingInput(plan, i, j))
            try {
                row.check(plan, i, j, x)
            } finally {
                x.fill(0)
            }
        }
    }
}

internal class Route private constructor(val id: ByteArray, val mask: Int, private val openings: List<ByteArray>) {
    val nodes = bits(mask)
    val target = nodes.last()
    val sender = nodes[nodes.lastIndex - 1]
    val hops = openings.size

    fun encode() = openings.fold("CFR1".ascii() + id + be16(mask)) { bytes, x -> bytes + x }

    fun verify(book: Book) {
        require(book.ready && book.plan.id.contentEquals(id) && mask and book.plan.all == mask) {
            "Incorrect or incomplete plan"
        }
        nodes.zipWithNext().forEachIndexed { k, (i, j) -> book.row(i).check(book.plan, i, j, openings[k]) }
    }

    fun included(edges: List<Int>) = nodes.zipWithNext().all { (i, j) -> edges[i] and bit(j) != 0 }

    companion object {
        fun decode(raw: ByteArray): Route {
            require(raw.size in 70..390)
            val r = raw.reader("CFR1")
            val id = r.bytes(32)
            val mask = r.u16()
            val hops = Integer.bitCount(mask) - 1
            require(mask in 3..4095 && mask and 1 == 1 && r.remaining() == 32 * hops)
            return Route(id, mask, List(hops) { r.bytes(32) })
        }

        fun issue(book: Book, previous: Route?, target: Int, device: Device): Route {
            previous?.verify(book)
            val i = previous?.target ?: 0
            require(target in i + 1 until book.plan.n && target in book.row(i).commits)
            require(book.row(i).point.contentEquals(device.point)) { "Sender mismatch" }
            val x = device.hmac(openingInput(book.plan, i, target))
            return Route(book.plan.id, (previous?.mask ?: 1) or bit(target), previous?.openings.orEmpty() + x)
                .also { it.verify(book) }
        }
    }
}
