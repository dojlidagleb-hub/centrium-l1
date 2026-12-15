package org.centrium.frontier

import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import javax.crypto.KeyGenerator
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

internal fun syncTestDirectory(dir: File) {
    FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
}

class JournalAndRadioTest {
    @get:Rule val folder = TemporaryFolder()

    private val devices = List(4) { JcaDevice() }
    private val keys = List(4) { KeyGenerator.getInstance("AES").apply { init(256) }.generateKey() }
    private val plan = Plan(17, 0, 100, List(4) { i ->
        Vertex(randomBytes(32), listOf(0L, 9L, 7L, 4L)[i] * UNIT, listOf(6, 8, 8, 0)[i])
    })
    private val id = plan.id.hex()
    private val rows = devices.mapIndexed { i, key -> Binding.create(plan, i, key) }
    private val book = Book(plan, rows)
    private fun snapshot(height: Int = 9) = JSONObject().apply {
        put("id", id).put("plan_hex", plan.encode().hex()).put("height", height)
        put("rows", JSONArray(rows.map { it.hex() })).put("edges", JSONArray(List(4) { 0 }))
        put("ready", true).put("closed", false).put("locked", plan.reserve).put("refunded", 0)
        put("paid_mask", 0).put("terminal_mask", 0).put("fork_mask", 0)
    }
    private fun disk(i: Int, sync: (File) -> Unit = ::syncTestDirectory) =
        Journal(File(folder.root, i.toString()), keys[i], sync)
    private fun app(i: Int, sync: (File) -> Unit = ::syncTestDirectory) =
        Slots(disk(i, sync), devices[i], plan.nodes[i].account, 17) { _, _ -> }
    private fun setup() {
        for (i in devices.indices) app(i).cache(Snapshot(snapshot(), id, 17))
    }

    @Test fun persistedRetryAfterRenameBeforeAckAndIndependentForwarding() {
        setup()
        val ask = app(1).request(id)
        val other = app(2).request(id)
        assertArrayEquals(ask, app(1).request(id))
        rejected { app(0) { throw IOException("sync failure") }.prepare(id, 1, ask) }
        rejected { app(0).prepare(id, 2, other) }
        val pay = app(0).prepare(id, 1, ask)
        assertArrayEquals(pay, app(0).prepare(id, 1, ask))
        rejected { app(1) { throw IOException("lost ACK") }.accept(id, pay) }
        val recovered = app(1).accept(id, pay)
        assertTrue(recovered.duplicate)
        val ack = recovered.ack
        assertArrayEquals(ack, app(1).accept(id, pay).ack)
        val double = Packets.payment(book, ask, Route.issue(book, null, 1, devices[0]), devices[0])
        if (!double.contentEquals(pay)) rejected { app(1).accept(id, double) }
        val state = Snapshot(snapshot(), id, 17)
        assertNull(app(0).due(disk(0).read(id)!!, state))
        rejected { app(0).acknowledge(id, ack.clone().also { it[10]++ }) }
        app(0).acknowledge(id, ack)
        assertEquals(1, app(0).due(disk(0).read(id)!!, state)!!.hops)
        val forward = app(1).prepare(id, 3, app(3).request(id))
        val accepted = app(3).accept(id, forward)
        assertFalse(accepted.duplicate)
        val last = accepted.ack
        app(1).acknowledge(id, last)
        assertEquals(2, app(1).due(disk(1).read(id)!!, state)!!.hops)
        assertEquals(2, app(3).due(disk(3).read(id)!!, state)!!.hops)
        val alternate = Route.issue(book, Route.issue(book, null, 2, devices[0]), 3, devices[2])
        val clone = Packets.payment(book, app(3).request(id), alternate, devices[2])
        rejected { app(3).accept(id, clone) }
        assertArrayEquals(last, app(3).accept(id, forward).ack)
        val done = snapshot(10).put("edges", JSONArray(listOf(2, 8, 0, 0)))
            .put("terminal_mask", 8).put("paid_mask", 8).put("locked", 7 * UNIT).put("refunded", 5 * UNIT)
        val included = Snapshot(done, id, 17)
        rejected { app(3).cache(Snapshot(JSONObject(done.toString()).put("height", 9), id, 17)) }
        app(3).cache(included)
        assertNull(app(3).due(disk(3).read(id)!!, included))
        rejected { app(3).cache(state) }
        rejected { app(3).cache(Snapshot(snapshot(11), id, 17)) }
        val closed = JSONObject(done.toString()).put("height", 100).put("closed", true)
            .put("ready", false).put("rows", JSONArray("[null,null,null,null]"))
            .put("locked", 0).put("refunded", 12 * UNIT)
        app(3).cache(Snapshot(closed, id, 17))
        rejected { app(3).cache(included) }
        val mutated = JSONObject(closed.toString()).put("height", 101)
            .put("edges", JSONArray(listOf(6, 8, 8, 0))).put("fork_mask", 1)
        val later = Snapshot(mutated, id, 17)
        rejected { app(3).cache(later) }
        rejected { app(3).request(id) }
    }

    @Test fun unsuccessfulWritesAreNeverReportedAsSuccessful() {
        setup()
        val stages = mutableListOf<String>()
        val broken = Slots(disk(1) { throw IOException("fsync") }, devices[1], plan.nodes[1].account, 17) {
            stage, msg -> if (stage == "DISK") stages.add(msg)
        }
        rejected { broken.request(id) }
        assertTrue(stages.single().startsWith("ОШИБКА"))
    }

    @Test fun concurrentTargetsExactlyOneIrrevocableIntent() {
        setup()
        val asks = listOf(1, 2).associateWith { app(it).request(id) }
        val go = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val futures = asks.map { (to, ask) ->
                pool.submit<Boolean> {
                    go.await()
                    try {
                        app(0).prepare(id, to, ask)
                        true
                    } catch (_: IllegalArgumentException) {
                        false
                    }
                }
            }
            go.countDown()
            assertEquals(1, futures.count { it.get() })
            val to = disk(0).read(id)!!.getInt("to")
            val retry = app(0).prepare(id, to, asks.getValue(to))
            assertArrayEquals(retry, disk(0).read(id)!!.bin("out"))
        } finally {
            pool.shutdownNow()
        }
    }

    @Test fun interruptedOrCorruptEncryptedSlotsFailClosed() {
        setup()
        val pay = app(0).prepare(id, 1, app(1).request(id))
        val file = File(folder.root, "0/$id.cfj")
        val stored = file.readBytes()
        assertFalse(stored.hex().contains(pay.hex()))
        assertFalse(stored.hex().contains(pay.hex().ascii().hex()))
        val copied = randomBytes(32).hex()
        File(file.parentFile, "$copied.cfj").writeBytes(stored)
        rejected { disk(0).read(copied) }
        file.writeBytes(stored.clone().also { it[it.lastIndex]++ })
        rejected { app(0).prepare(id, 1, app(1).request(id)) }
        file.writeBytes(stored.copyOf(stored.size / 2))
        rejected { disk(0).read(id) }
        file.writeBytes(stored)
        assertArrayEquals(pay, app(0).prepare(id, 1, app(1).request(id)))
    }

    @Test fun allByteCutsAtFourMtusAndCorruptedOrReorderedFrames() {
        val ask = Packets.invoice(book, 1, devices[1])
        val packet = Packets.payment(book, ask, Route.issue(book, null, 1, devices[0]), devices[0])
        for (mtu in listOf(23, 185, 247, 517)) {
            val frames = Packets.frames(packet, mtu)
            for ((i, frame) in frames.withIndex()) for (cut in frame.indices) {
                val reader = Reassembler()
                for (prefix in frames.take(i)) assertNull(reader.push(mtu, prefix))
                val partial = runCatching { reader.push(mtu, frame.copyOf(cut)) }.getOrNull()
                assertNull(partial)
                reader.reset()
                assertArrayEquals(packet, frames.mapNotNull { reader.push(mtu, it) }.single())
                val bad = frames.map { it.clone() }
                bad[i][cut] = (bad[i][cut].toInt() xor 1).toByte()
                val accepted = try { bad.mapNotNull { reader.push(mtu, it) } } catch (_: IllegalArgumentException) { emptyList() }
                assertTrue(accepted.isEmpty())
            }
            if (frames.size > 1) rejected { Reassembler().push(mtu, frames.last()) }
        }
        for (cut in packet.indices) rejected { Packets.verifyPayment(book, 1, ask, packet.copyOf(cut)) }
        rejected { Packets.verifyPayment(book, 1, Packets.invoice(book, 1, devices[1]), packet) }
        rejected { Book(plan, rows.reversed()) }
        rejected { Plan.decode(plan.encode().also { it[35]++ }) }
    }
}
