package org.centrium.frontier

import android.net.ConnectivityManager
import android.os.Build
import android.os.Bundle
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.security.KeyStore
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class OnDeviceTest {
    private val runner get() = InstrumentationRegistry.getInstrumentation()
    private val app get() = runner.targetContext.applicationContext

    private fun report(key: String, data: String) {
        runner.sendStatus(2, Bundle().apply { putString("frontier_$key", data) })
    }

    private fun measure(name: String, n: Int, block: () -> Unit) {
        repeat(2) { block() }
        val values = LongArray(n) {
            val t = System.nanoTime()
            block()
            (System.nanoTime() - t) / 1000
        }.sorted()
        report(name, "n=$n p50_us=${values[(n - 1) / 2]} p95_us=${values[(n * 95 + 99) / 100 - 1]}")
    }

    @Test fun keystoreJournalAndHybridTiming() {
        val suffix = UUID.randomUUID().toString()
        val namespace = "centrium.frontier.v1.test-$suffix"
        val dir = File(app.cacheDir, "bench-$suffix")
        val scopes = listOf("$namespace-a", "$namespace-b")
        try {
            val a = AndroidDevice.provision(app, null, Inspector::log, scopes[0])
            val b = AndroidDevice.provision(app, null, Inspector::log, scopes[1])
            report("device", "${Build.MANUFACTURER} ${Build.MODEL} API ${Build.VERSION.SDK_INT} ${a.hardware()}")
            assertArrayEquals(a.point, AndroidDevice.load(scopes[0]).point)
            val disk = a.journal(dir)
            val owner = Identity.create(disk, a, Tip(1, 0, 1000), LOCAL_RPC, null, Inspector::log)
            val plan = Plan(1, 0, 100, listOf(Vertex(owner.policy.account, 0L, 2), Vertex(randomBytes(32), UNIT, 0)))
            val rows = listOf(Binding.create(plan, 0, a), Binding.create(plan, 1, b))
            val book = Book(plan, rows)
            val path = Route.issue(book, null, 1, a)
            val ask = Packets.invoice(book, 1, b)
            val pay = Packets.payment(book, ask, path, a)
            val ack = b.packet(Packets.ackBody(pay))
            measure("p256_sign", 25) { a.sign(ask) }
            measure("hmac", 25) { a.hmac(openingInput(plan, 0, 1)) }
            measure("receiver_verify", 25) { Packets.verifyPayment(book, 1, ask, pay) }
            measure("ack_verify", 25) { Packets.verifyAck(book, 1, pay, ack) }
            measure("hot_tx_sign_verify", 12) { owner.hot.transaction(1, 0, 3000, plan.encode()) }
            measure("sealed_write", 25) { disk.update("settings") { it.put("sample", pay.hex()) } }
            val snap = JSONObject().put("id", plan.id.hex()).put("plan_hex", plan.encode().hex())
                .put("height", 2).put("closed", false).put("ready", true)
                .put("rows", JSONArray(rows.map { it.hex() })).put("edges", JSONArray("[0,0]"))
                .put("paid_mask", 0).put("terminal_mask", 0).put("fork_mask", 0)
                .put("locked", UNIT).put("refunded", 0)
            val id = plan.id.hex()
            val source = Slots(disk, a, plan.nodes[0].account, 1, Inspector::log)
            val sink = Slots(b.journal(File(dir, "sink")), b, plan.nodes[1].account, 1, Inspector::log)
            for (slot in listOf(source, sink)) slot.cache(Snapshot(snap, id, 1))
            val invoice = sink.request(id)
            val packet = source.prepare(id, 1, invoice)
            val receipt = sink.accept(id, packet)
            assertFalse(receipt.duplicate)
            val again = sink.accept(id, packet)
            assertTrue(again.duplicate)
            assertArrayEquals(receipt.ack, again.ack)
            source.acknowledge(id, receipt.ack)
            assertArrayEquals(packet, source.prepare(id, 1, invoice))
            assertEquals(owner.policy.account.hex(), Identity.load(a.journal(dir), a).policy.account.hex())
        } finally {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            for (scope in scopes) for (type in listOf("sign", "hmac", "wrap")) {
                if (ks.containsAlias("$scope.$type")) ks.deleteEntry("$scope.$type")
            }
            // UUID-named benchmark directory under the instrumentation target's cache only.
            if (dir.canonicalFile.parentFile == app.cacheDir.canonicalFile) dir.deleteRecursively()
        }
    }

    /** Explicitly invoked on two fresh lab installs. Refuse all pre-existing ordinary wallets. */
    @Test fun pairLab() {
        val args = InstrumentationRegistry.getArguments()
        val phase = args.getString("phase")
        assumeTrue("Requires scripts/android_pair.py and two dedicated devices", phase != null)
        val marker = File(app.noBackupFilesDir, "pair-lab-owner")
        if (phase == "create") {
            check(Installation.open(app) == null && !marker.exists()) { "Use a fresh dedicated installation" }
            val info = Installation.create(app, LOCAL_RPC, false)
            val pin = requireNotNull(args.getString("committee"))
            info.wallet.pinCommittee(pin)
            check(info.wallet.view().pin == pin)
            report("committee", pin)
            val profile = info.wallet.identity
            marker.writeText(profile.policy.account.hex())
            File(app.cacheDir, "pair-registration.hex").writeText(profile.registration.hex())
            report("address", profile.policy.account.hex())
            report("hardware", "${info.hardware} remote=${profile.attested ?: "NONE"}")
            return
        }
        check(marker.isFile)
        val wallet = requireNotNull(Installation.open(app)).wallet
        check(marker.readText() == wallet.identity.policy.account.hex())
        val id = args.getString("id") ?: ""
        when (phase) {
            "open" -> {
                val dest = requireNotNull(args.getString("recipient")).unhex(32)
                val sponsor = Vertex(wallet.identity.policy.account, 0, 2)
                val middle = args.getString("middle")?.unhex(32)
                val vertices = if (middle != null) {
                    listOf(sponsor, Vertex(middle, 9 * UNIT, 4), Vertex(dest, 4 * UNIT, 0))
                } else listOf(sponsor, Vertex(dest, UNIT, 0))
                report("plan", wallet.open(vertices, 7200))
            }
            "bind" -> {
                wallet.importPlan(id)
                wallet.bind(id)
            }
            "cache" -> check(wallet.importPlan(id).ready)
            "receive", "send", "interrupt" -> {
                check(Radio.granted(app))
                val rx = phase == "receive"
                val strict = args.getString("offline") == "true"
                val network = requireNotNull(app.getSystemService(ConnectivityManager::class.java))
                if (strict) check(network.activeNetwork == null) { "Android still has an active network" }
                val radio = Radio(app, requestLargerMtu = args.getString("small") != "true")
                try {
                    val target = args.getString("target")?.toInt() ?: 1
                    radio.start(wallet, id, if (rx) null else target)
                    val until = System.nanoTime() + 100_000_000_000L
                    var started = false
                    var success = false
                    var ready = false
                    while (System.nanoTime() < until) {
                        val status = radio.status.value
                        val events = Inspector.events.value
                        if (!ready && events.any { it.stage == "ADV" }) {
                            ready = true
                            report("advertising", "READY")
                        }
                        if (strict) check(network.activeNetwork == null) { "Network returned in the BLE phase" }
                        if (rx) {
                            val read = events.lastOrNull { it.stage == "READ" && it.detail.startsWith("CFA1") }
                            if (read != null && events.any {
                                it.seq > read.seq && it.stage == "BLE" && it.detail.startsWith("Disconnected")
                            }) {
                                success = wallet.view().received
                                if (success) break
                            }
                        } else if (phase == "interrupt") {
                            if (events.any { it.stage == "ATT" && it.detail.startsWith("Frame acknowledged") }) {
                                radio.stop()
                                repeat(40) { if (radio.status.value.running) Thread.sleep(25) }
                                val view = wallet.view()
                                success = !radio.status.value.running && view.sentTo == target && !view.receipt
                                break
                            }
                        } else if (!status.running && events.any {
                            it.stage == "BLE" && it.detail.startsWith("Receipt verified")
                        }) {
                            success = wallet.view().receipt
                            break
                        }
                        if (status.running) started = true else if (started || events.any { it.stage == "ERROR" }) break
                        Thread.sleep(if (phase == "interrupt") 2 else 50)
                    }
                    report("radio", "phase=$phase success=$success noActiveNetwork=${network.activeNetwork == null}")
                    check(success) { radio.status.value.text }
                } finally {
                    radio.close()
                    report("trace", Inspector.export().takeLast(12000))
                }
            }
            "sync" -> {
                check(!wallet.sync())
                val view = wallet.view()
                val snap = requireNotNull(view.snapshot)
                require(snap.plan.id.hex() == id && snap.paid == bit(snap.plan.n - 1) && snap.locked == 0L)
                val pin = requireNotNull(view.pin)
                val (proof, verified) = wallet.fetchProof(id, pin)
                check(verified.snapshot.paid == snap.paid)
                report("proof", "bytes=${proof.size} signatures=${verified.signers}/${verified.size} height=${verified.snapshot.height}")
                measure("verifyProof", 21) { Witness.verify(proof, pin, id, wallet.identity.chain) }
                report("paid", "mask=${snap.paid} locked=${snap.locked} balance=${view.funds?.available}")
            }
            else -> error("Invalid phase")
        }
    }
}
