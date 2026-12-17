package org.centrium.frontier

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SafetyAndRedactionTest {
    @get:Rule val folder = TemporaryFolder()

    private fun newKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private class MockRpcServer : AutoCloseable {
        val methodsCalled = CopyOnWriteArrayList<String>()
        var handler: (method: String, params: JSONArray?) -> Pair<Int, String> = { _, _ ->
            200 to JSONObject().put("jsonrpc", "2.0").put("id", 1).put("result", JSONObject.NULL).toString()
        }
        private val closed = AtomicBoolean(false)
        private val socket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val url: String = "http://127.0.0.1:${socket.localPort}"

        private val worker = Thread {
            while (!closed.get()) {
                val client = try {
                    socket.accept()
                } catch (_: Exception) {
                    break
                }
                try {
                    client.use { s ->
                        val input = BufferedInputStream(s.getInputStream())
                        val headerBuf = ByteArrayOutputStream()
                        var match = 0
                        while (true) {
                            val b = input.read()
                            if (b < 0) break
                            headerBuf.write(b)
                            if ((match == 0 && b == '\r'.code) ||
                                (match == 1 && b == '\n'.code) ||
                                (match == 2 && b == '\r'.code) ||
                                (match == 3 && b == '\n'.code)
                            ) {
                                match++
                                if (match == 4) break
                            } else {
                                match = if (b == '\r'.code) 1 else 0
                            }
                        }
                        val headerText = headerBuf.toByteArray().toString(Charsets.US_ASCII)
                        val contentLength = headerText.lineSequence()
                            .firstOrNull { it.lowercase().startsWith("content-length:") }
                            ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
                        val bodyBytes = ByteArray(contentLength)
                        var read = 0
                        while (read < contentLength) {
                            val n = input.read(bodyBytes, read, contentLength - read)
                            if (n < 0) break
                            read += n
                        }
                        val req = JSONObject(bodyBytes.decodeToString())
                        val reqId = req.getLong("id")
                        val method = req.getString("method")
                        methodsCalled.add(method)
                        val params = req.optJSONArray("params")
                        val (status, rawReply) = handler(method, params)
                        val replyBytes = try {
                            val parsed = JSONObject(rawReply)
                            parsed.put("id", reqId)
                            parsed.toString().toByteArray(Charsets.UTF_8)
                        } catch (_: Exception) {
                            rawReply.toByteArray(Charsets.UTF_8)
                        }
                        val reason = if (status == 200) "OK" else "Error"
                        val respHead = ("HTTP/1.1 $status $reason\r\n" +
                            "Content-Type: application/json\r\n" +
                            "Content-Length: ${replyBytes.size}\r\n" +
                            "Connection: close\r\n\r\n").toByteArray(Charsets.US_ASCII)
                        val out = s.getOutputStream()
                        out.write(respHead)
                        out.write(replyBytes)
                        out.flush()
                    }
                } catch (_: Exception) {
                }
            }
        }.apply {
            isDaemon = true
            start()
        }

        override fun close() {
            closed.set(true)
            runCatching { socket.close() }
            runCatching { worker.join(500) }
        }
    }

    private fun rpcOk(result: Any?): Pair<Int, String> =
        200 to JSONObject().put("jsonrpc", "2.0").put("id", 0).put("result", result ?: JSONObject.NULL).toString()

    private fun rpcErr(code: Int, msg: String = "err"): Pair<Int, String> =
        200 to JSONObject().put("jsonrpc", "2.0").put("id", 0)
            .put("error", JSONObject().put("code", code).put("message", msg)).toString()

    private fun snapshotJson(
        plan: Plan,
        height: Long,
        rows: List<ByteArray?>,
        edges: List<Int> = List(plan.n) { 0 },
        closed: Boolean = false
    ): JSONObject {
        var sources = 1
        var heads = 0
        var forks = 0
        for ((i, row) in edges.withIndex()) {
            if (row != 0) {
                sources = sources or bit(i)
                heads = heads or row
                if (Integer.bitCount(row) > 1) forks = forks or bit(i)
            }
        }
        val terminal = heads and sources.inv()
        val paid = if (closed) terminal else terminal and plan.sinks
        val liability = if (closed) null else if (sources == 1) plan.initial else plan.liability(sources)
        val locked = if (liability == null) 0L else liability.total - plan.weight(paid)
        val refunded = plan.reserve - locked - plan.weight(paid)
        return JSONObject()
            .put("id", plan.id.hex())
            .put("plan_hex", plan.encode().hex())
            .put("height", height)
            .put("rows", JSONArray(rows.map { it?.hex() ?: JSONObject.NULL }))
            .put("edges", JSONArray(edges))
            .put("ready", !closed && rows.all { it != null })
            .put("closed", closed)
            .put("locked", locked)
            .put("refunded", refunded)
            .put("paid_mask", paid)
            .put("terminal_mask", terminal)
            .put("fork_mask", forks)
    }

    @Test fun hMinusOneCutoffBlocksSlotsAndWalletSubmissions() {
        assertTrue(canInclude(98L, 100L))
        assertFalse(canInclude(99L, 100L))
        assertFalse(canInclude(100L, 100L))
        assertTrue(canInclude(0L, 2L))
        assertFalse(canInclude(1L, 2L))
        assertFalse(canInclude(0L, 1L))

        val devices = List(2) { JcaDevice() }
        val plan = Plan(17L, 0L, 100L, listOf(
            Vertex(randomBytes(32), 0L, 2),
            Vertex(randomBytes(32), 2 * UNIT, 0)
        ))
        val id = plan.id.hex()
        val rows = devices.mapIndexed { i, d -> Binding.create(plan, i, d) }
        val key0 = newKey()
        val key1 = newKey()
        val slots0 = Slots(Journal(File(folder.root, "s0"), key0, ::syncTestDirectory), devices[0], plan.nodes[0].account, 17L) { _, _ -> }
        val slots1 = Slots(Journal(File(folder.root, "s1"), key1, ::syncTestDirectory), devices[1], plan.nodes[1].account, 17L) { _, _ -> }

        // Prepare valid request at height 98, then advance snapshot to 99 (H-1)
        val snap98 = Snapshot(snapshotJson(plan, 98L, rows), id, 17L)
        slots0.cache(snap98)
        slots1.cache(snap98)
        val earlyInvoice = slots1.request(id)
        val earlyPay = slots0.prepare(id, 1, earlyInvoice)
        val earlyAck = slots1.accept(id, earlyPay).ack
        slots0.acknowledge(id, earlyAck)

        val snap99 = Snapshot(snapshotJson(plan, 99L, rows), id, 17L)
        slots0.cache(snap99)
        slots1.cache(snap99)

        assertNull(slots0.due(Journal(File(folder.root, "s0"), key0, ::syncTestDirectory).read(id)!!, snap99))
        val freshKey = newKey()
        val freshSlots1 = Slots(Journal(File(folder.root, "s1-fresh"), freshKey, ::syncTestDirectory), devices[1], plan.nodes[1].account, 17L) { _, _ -> }
        freshSlots1.cache(snap99)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            freshSlots1.request(id)
        }.message!!.contains("Too late to submit"))

        val freshSlots0 = Slots(Journal(File(folder.root, "s0-fresh"), newKey(), ::syncTestDirectory), devices[0], plan.nodes[0].account, 17L) { _, _ -> }
        freshSlots0.cache(snap99)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            freshSlots0.prepare(id, 1, earlyInvoice)
        }.message!!.contains("Too late to submit"))
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            freshSlots1.accept(id, earlyPay)
        }.message!!.contains("Too late to submit"))

        // Full Wallet test against mock RPC at H-1 for both bind() and sync()
        Inspector.clear()
        val txCount = AtomicInteger(0)
        val chainHeight = AtomicLong(10L)
        val peer = JcaDevice()
        val peerAccount = randomBytes(32)
        val diskDir = File(folder.root, "w-cutoff")
        val dev0 = JcaDevice()
        val disk = Journal(diskDir, newKey(), ::syncTestDirectory)
        lateinit var walletPlan: Plan
        lateinit var walletRows: List<ByteArray?>

        MockRpcServer().use { server ->
            val snapHeight = AtomicLong(98L)
            val advanceOnFrontier = AtomicBoolean(false)
            lateinit var activePlan: Plan
            lateinit var activeRows: List<ByteArray?>

            server.handler = { method, _ ->
                when (method) {
                    "crx_getFinality" -> rpcOk(
                        JSONObject().put("chain_id", 17L).put("finalized_height", chainHeight.get()).put("min_base_fee", 1000L)
                    )
                    "crx_getAccount" -> rpcOk(
                        JSONObject().put("account_id", Identity.load(disk, dev0).policy.account.hex())
                            .put("hot_alg_id", 1)
                            .put("hot_pk_hash", Identity.load(disk, dev0).policy.hash.hex())
                            .put("balance", 50 * UNIT).put("locked", 0L).put("nonce", 1L)
                            .put("frozen", false).put("chain_height", chainHeight.get())
                    )
                    "crx_getFrontier" -> {
                        val h = snapHeight.get()
                        if (advanceOnFrontier.getAndSet(false)) {
                            chainHeight.set(99L)
                        }
                        rpcOk(snapshotJson(activePlan, h, activeRows))
                    }
                    "crx_sendTx" -> {
                        txCount.incrementAndGet()
                        rpcErr(-32000, "unexpected tx")
                    }
                    else -> rpcOk(null)
                }
            }
            val tip = Tip(17L, 10L, 1000L)
            val idObj = Identity.create(disk, dev0, tip, server.url, null) { s, d -> Inspector.log(s, d) }
            val wallet = Wallet(idObj, disk, dev0, { s, d -> Inspector.log(s, d) }) {}
            walletPlan = Plan(17L, 0L, 100L, listOf(
                Vertex(idObj.policy.account, 0L, 2),
                Vertex(peerAccount, 2 * UNIT, 0)
            ))
            walletRows = listOf(Binding.create(walletPlan, 0, dev0), Binding.create(walletPlan, 1, peer))

            // 1. Simulate ready plan with a due ACKed route at snap height 98; tip advances to 99 (H-1) before submission
            chainHeight.set(98L)
            snapHeight.set(98L)
            activePlan = walletPlan
            activeRows = walletRows
            wallet.importPlan(walletPlan.id.hex())
            val peerSlots = Slots(Journal(File(folder.root, "peer-cutoff"), newKey(), ::syncTestDirectory), peer, peerAccount, 17L) { _, _ -> }
            peerSlots.cache(Snapshot(snapshotJson(walletPlan, 98L, walletRows), walletPlan.id.hex(), 17L))
            val inv = peerSlots.request(walletPlan.id.hex())
            val pkt = wallet.slots.prepare(walletPlan.id.hex(), 1, inv)
            val ack = peerSlots.accept(walletPlan.id.hex(), pkt).ack
            wallet.slots.acknowledge(walletPlan.id.hex(), ack)

            advanceOnFrontier.set(true)
            assertFalse(wallet.sync())
            assertTrue(wallet.lastSyncHitCutoff)
            assertTrue(wallet.view().tooLateToSubmit)
            assertEquals(0, txCount.get())
            assertTrue(Inspector.export().contains("Too late to submit"))

            // 2. Import an unbound plan with deadline 102 at height 99, advance to 101 (H-1) -> bind() blocks with "Too late to submit"
            val bindPlan = Plan(17L, 1L, 102L, listOf(
                Vertex(idObj.policy.account, 0L, 2),
                Vertex(peerAccount, 2 * UNIT, 0)
            ))
            activePlan = bindPlan
            activeRows = listOf(null, Binding.create(bindPlan, 1, peer))
            snapHeight.set(99L)
            wallet.importPlan(bindPlan.id.hex())
            chainHeight.set(101L)
            snapHeight.set(101L)
            val bindErr = assertThrows(IllegalArgumentException::class.java) { wallet.bind(bindPlan.id.hex()) }
            assertTrue(bindErr.message!!.contains("Too late to submit"))
            assertEquals(0, txCount.get())
        }
    }

    @Test fun staleRpcRejectionLinkFailurePreservationAndPinnedNoFallback() {
        val dev = JcaDevice()
        val disk = Journal(File(folder.root, "w-rpc"), newKey(), ::syncTestDirectory)
        val tipHeight = AtomicLong(10L)
        val acctHeight = AtomicLong(10L)
        val acctNonce = AtomicLong(2L)
        val snapHeight = AtomicLong(10L)
        val failSend = AtomicBoolean(false)
        val failProof = AtomicBoolean(false)
        val peer = JcaDevice()
        lateinit var plan: Plan
        lateinit var rows: List<ByteArray?>

        MockRpcServer().use { server ->
            server.handler = { method, params ->
                when (method) {
                    "crx_getFinality" -> rpcOk(
                        JSONObject().put("chain_id", 17L).put("finalized_height", tipHeight.get()).put("min_base_fee", 1000L)
                    )
                    "crx_getAccount" -> {
                        val idObj = Identity.load(disk, dev)
                        rpcOk(
                            JSONObject().put("account_id", idObj.policy.account.hex())
                                .put("hot_alg_id", 1)
                                .put("hot_pk_hash", idObj.policy.hash.hex())
                                .put("balance", 50 * UNIT).put("locked", 0L).put("nonce", acctNonce.get())
                                .put("frozen", false).put("chain_height", acctHeight.get())
                        )
                    }
                    "crx_getFrontier" -> rpcOk(snapshotJson(plan, snapHeight.get(), rows))
                    "crx_getFrontierProof" -> {
                        if (failProof.get()) rpcErr(-32000, "no proof") else rpcOk(JSONObject.NULL)
                    }
                    "crx_sendTx" -> {
                        if (failSend.get()) 500 to "Server Error"
                        else {
                            val signed = params!!.getString(0).unhex()
                            val txHash = ("CRX-TX".ascii() + signed).sha256().hex()
                            rpcOk(JSONObject().put("lane", 1).put("tx_hash", txHash))
                        }
                    }
                    else -> rpcOk(null)
                }
            }

            val idObj = Identity.create(disk, dev, Tip(17L, 10L, 1000L), server.url, null) { _, _ -> }
            val wallet = Wallet(idObj, disk, dev, { _, _ -> }) {}
            plan = Plan(17L, 0L, 100L, listOf(
                Vertex(idObj.policy.account, 0L, 2),
                Vertex(randomBytes(32), 2 * UNIT, 0)
            ))
            rows = listOf(Binding.create(plan, 0, dev), Binding.create(plan, 1, peer))

            assertFalse(wallet.sync())
            assertEquals(10L, wallet.view().height)

            // 1. Stale tip height rejected
            tipHeight.set(9L)
            assertTrue(assertThrows(IllegalArgumentException::class.java) {
                wallet.sync()
            }.message!!.contains("RPC behind saved height"))
            assertEquals(10L, wallet.view().height)
            tipHeight.set(10L)

            // 2. Stale account height & nonce rejected
            acctHeight.set(9L)
            assertTrue(assertThrows(IllegalArgumentException::class.java) {
                wallet.sync()
            }.message!!.contains("RPC behind saved height"))
            acctHeight.set(10L)
            acctNonce.set(1L)
            assertTrue(assertThrows(IllegalArgumentException::class.java) {
                wallet.sync()
            }.message!!.contains("RPC behind saved height"))
            acctNonce.set(2L)

            // 3. Stale snapshot height rejected
            snapHeight.set(9L)
            assertTrue(assertThrows(IllegalArgumentException::class.java) {
                wallet.importPlan(plan.id.hex())
            }.message!!.contains("RPC behind saved height"))
            snapHeight.set(10L)

            // 4. Link failure during submit preserves pending & out slot
            wallet.importPlan(plan.id.hex())
            val peerSlots = Slots(Journal(File(folder.root, "peer-link"), newKey(), ::syncTestDirectory), peer, plan.nodes[1].account, 17L) { _, _ -> }
            peerSlots.cache(Snapshot(snapshotJson(plan, 10L, rows), plan.id.hex(), 17L))
            val inv = peerSlots.request(plan.id.hex())
            val pkt = wallet.slots.prepare(plan.id.hex(), 1, inv)
            assertNotNull(disk.read(plan.id.hex())!!.optionalBytes("out"))

            failSend.set(true)
            val newVertices = listOf(Vertex(idObj.policy.account, 0L, 2), Vertex(randomBytes(32), UNIT, 0))
            assertThrows(java.io.IOException::class.java) {
                wallet.open(newVertices, 20L)
            }
            // Pending outbox and previously saved `out` packet are both preserved on link failure
            assertNotNull(disk.read("settings")!!.optJSONObject("pending"))
            assertNotNull(wallet.view().pending)
            assertNotNull(disk.read(plan.id.hex())!!.optionalBytes("out"))

            // 5. Pinned mode NEVER falls back to crx_getFrontier when crx_getFrontierProof fails
            val pinnedDisk = Journal(File(folder.root, "w-pinned"), newKey(), ::syncTestDirectory)
            val pinnedId = Identity.create(pinnedDisk, dev, Tip(17L, 10L, 1000L), server.url, null) { _, _ -> }
            val pinnedWallet = Wallet(pinnedId, pinnedDisk, dev, { _, _ -> }) {}
            pinnedWallet.pinCommittee("aa".repeat(32))
            failProof.set(true)
            server.methodsCalled.clear()
            assertThrows(RpcFailure::class.java) {
                pinnedWallet.importPlan(plan.id.hex())
            }
            assertTrue(server.methodsCalled.contains("crx_getFrontierProof"))
            assertFalse(server.methodsCalled.contains("crx_getFrontier"))
        }
    }

    @Test fun corruptPlanAndOrdersIsolationPreservesHealthyRecordsWithoutCrashing() {
        val dev = JcaDevice()
        val dir = File(folder.root, "w-corrupt")
        val disk = Journal(dir, newKey(), ::syncTestDirectory)
        val idObj = Identity.create(disk, dev, Tip(17L, 5L, 1000L), LOCAL_RPC, null) { _, _ -> }
        val wallet = Wallet(idObj, disk, dev, { _, _ -> }) {}

        val planA = Plan(17L, 1L, 100L, listOf(Vertex(idObj.policy.account, 0L, 2), Vertex(randomBytes(32), UNIT, 0)))
        val planB = Plan(17L, 2L, 100L, listOf(Vertex(idObj.policy.account, 0L, 2), Vertex(randomBytes(32), 2 * UNIT, 0)))
        val idA = planA.id.hex()
        val idB = planB.id.hex()
        val rowsA = listOf(Binding.create(planA, 0, dev), Binding.create(planA, 1, JcaDevice()))
        val rowsB = listOf(Binding.create(planB, 0, dev), Binding.create(planB, 1, JcaDevice()))
        wallet.slots.cache(Snapshot(snapshotJson(planA, 10L, rowsA), idA, 17L))
        wallet.slots.cache(Snapshot(snapshotJson(planB, 10L, rowsB), idB, 17L))
        wallet.select(idA)
        wallet.createOrder("ORD-1", idA, UNIT, 10L, "bb".repeat(32))

        // Leftover *.next temp file must not affect valid journal
        File(dir, "$idA.next").writeBytes(randomBytes(64))
        assertNotNull(disk.read(idA))

        // Corrupt planB.cfj -> wallet.view() isolates corruption and keeps planA + orders
        val planBFile = File(dir, "$idB.cfj")
        val planBBackup = planBFile.readBytes()
        val tamperedB = planBBackup.clone().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        planBFile.writeBytes(tamperedB)

        val view1 = wallet.view()
        assertEquals(listOf(idB), view1.corruptedPlans)
        assertEquals(listOf(idA), view1.ids)
        assertEquals(1, view1.orders.size)
        assertNotNull(view1.storageError)
        assertTrue(view1.storageError!!.contains("Storage error"))
        // File preserved untouched
        assertArrayEquals(tamperedB, planBFile.readBytes())

        // Wallet.sync() still throws AEADBadTagException on corrupt plan file (MobileClusterTest contract)
        MockRpcServer().use { server ->
            server.handler = { method, _ ->
                when (method) {
                    "crx_getFinality" -> rpcOk(JSONObject().put("chain_id", 17L).put("finalized_height", 10L).put("min_base_fee", 1000L))
                    "crx_getAccount" -> rpcOk(JSONObject.NULL)
                    else -> rpcOk(null)
                }
            }
            wallet.endpoint(server.url)
            assertThrows(AEADBadTagException::class.java) { wallet.sync() }
        }

        // Restore planB and corrupt orders.cfj -> view() still loads both healthy plans and flags orders
        planBFile.writeBytes(planBBackup)
        val ordersFile = File(dir, "orders.cfj")
        val tamperedOrders = ordersFile.readBytes().clone().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        ordersFile.writeBytes(tamperedOrders)

        val view2 = wallet.view()
        assertTrue(view2.corruptedPlans.isEmpty())
        assertEquals(setOf(idA, idB), view2.ids.toSet())
        assertTrue(view2.orders.isEmpty())
        assertNotNull(view2.storageError)
        assertTrue(view2.storageError!!.contains("orders"))
        assertArrayEquals(tamperedOrders, ordersFile.readBytes())
    }

    @Test fun secretAndEdgeOpeningHexNeverAppearInInspectorOrActivity() {
        Inspector.clear()
        val disk0 = Journal(File(folder.root, "red0"), newKey(), ::syncTestDirectory)
        val disk1 = Journal(File(folder.root, "red1"), newKey(), ::syncTestDirectory)
        val dev0 = JcaDevice()
        val dev1 = JcaDevice()

        var rawHotSeed = byteArrayOf()
        var rawSlhKey = byteArrayOf()
        val policy0 = Policy.generate(
            { rawHotSeed = it.clone() },
            { rawSlhKey = it.clone() }
        )

        try {
            val hotSeedHex = rawHotSeed.hex()
            val edSeedHex = rawHotSeed.copyOfRange(0, 32).hex()
            val mlSeedHex = rawHotSeed.copyOfRange(32, 64).hex()
            val slhKeyHex = rawSlhKey.hex()
            assertTrue(policy0.account.size == 32)

            val identity0 = Identity.create(disk0, dev0, Tip(17L, 5L, 1000L), LOCAL_RPC, null) { s, d -> Inspector.log(s, d) }
            val identity1 = Identity.create(disk1, dev1, Tip(17L, 5L, 1000L), LOCAL_RPC, null) { s, d -> Inspector.log(s, d) }
            val wallet0 = Wallet(identity0, disk0, dev0, { s, d -> Inspector.log(s, d) }) {}
            val wallet1 = Wallet(identity1, disk1, dev1, { s, d -> Inspector.log(s, d) }) {}
            val plan = Plan(17L, 0L, 100L, listOf(
                Vertex(identity0.policy.account, 0L, 2),
                Vertex(identity1.policy.account, 4 * UNIT, 0)
            ))
            val id = plan.id.hex()
            val rows = listOf(Binding.create(plan, 0, dev0), Binding.create(plan, 1, dev1))
            val snap = Snapshot(snapshotJson(plan, 10L, rows), id, 17L)

            wallet0.slots.cache(snap)
            wallet1.slots.cache(snap)

            val invoice = wallet1.slots.request(id)
            val packet = wallet0.slots.prepare(id, 1, invoice)
            val ack = wallet1.slots.accept(id, packet).ack
            wallet0.slots.acknowledge(id, ack)

            val openingXHex = dev0.hmac(openingInput(plan, 0, 1)).hex()
            val cfrBytes = wallet1.prepareRouteCfr(id)
            val cfrHex = cfrBytes.hex()
            val cfmHex = packet.hex()
            val cfiHex = invoice.hex()

            val activityStore = ActivityStore(disk0)
            activityStore.recordSubmission(id, "CFR1", "ab".repeat(32), 1000L)
            activityStore.recordVerifiedProof(id, 11L)
            wallet0.createOrder("ORD-REDACT", id, 4 * UNIT, 10L, "cc".repeat(32))

            // Even if someone passes sensitive hex to Inspector.log / Throwable.display(), it is redacted
            Inspector.log("TEST", "leak attempt $hotSeedHex $openingXHex $cfrHex $cfmHex")
            Inspector.log("CFR1", "Exported ${cfrBytes.size} B route for ${id.take(12)}")
            val syntheticErr = IllegalArgumentException("secret $slhKeyHex")
            Inspector.log("ERR", syntheticErr.display())

            val logExport = Inspector.export().lowercase()
            val view = wallet0.view()
            val activitySerialized = view.activities.joinToString("\n") { it.toSafeJson().toString() }.lowercase()
            val activityDisk = disk0.read("activity")?.toString()?.lowercase().orEmpty()

            val forbiddenSecrets = listOf(
                hotSeedHex.lowercase(),
                edSeedHex.lowercase(),
                mlSeedHex.lowercase(),
                slhKeyHex.lowercase(),
                openingXHex.lowercase(),
                cfrHex.lowercase(),
                cfmHex.lowercase(),
                cfiHex.lowercase()
            )
            for (secret in forbiddenSecrets) {
                assertTrue(secret.length >= 64)
                assertFalse("Inspector leaked secret prefix ${secret.take(12)}", logExport.contains(secret))
                assertFalse("Activity JSON leaked secret prefix ${secret.take(12)}", activitySerialized.contains(secret))
                assertFalse("Activity journal leaked secret prefix ${secret.take(12)}", activityDisk.contains(secret))
            }
        } finally {
            rawHotSeed.fill(0)
            rawSlhKey.fill(0)
        }
    }

    @Test fun unpinnedPayoutVerifiedFalsePromotionAndOrderProofPrecedence() {
        val vectors = JSONObject(requireNotNull(javaClass.getResourceAsStream("/cfw1/vectors.json")).bufferedReader().readText())

        // Part A: Unpaid CFW1 snapshot (ready.cfw, paid == 0) followed by unpinned RPC reporting paid != 0 -> REPORTED_BY_NODE, verifiedByCfw1 == false
        val readyEntry = vectors.getJSONObject("ready")
        val readyExp = readyEntry.getJSONObject("expected")
        val readyPin = readyEntry.getString("pin")
        val readyPlanId = readyExp.getString("plan")
        val readyRaw = requireNotNull(javaClass.getResourceAsStream("/cfw1/ready.cfw")).use(Witness::read)
        val receiptRaw = requireNotNull(javaClass.getResourceAsStream("/cfw1/receipt.cfw")).use(Witness::read)

        val readyWitness = Witness.verify(readyRaw, readyPin, readyPlanId, 17L)
        assertEquals(0, readyWitness.snapshot.paid)
        val receiptWitness = Witness.verify(receiptRaw, readyPin, readyPlanId, 17L)
        val sinkSlot = bits(receiptWitness.snapshot.paid and readyWitness.snapshot.plan.sinks).first()
        val sinkAccount = readyWitness.snapshot.plan.nodes[sinkSlot].account

        val diskA = Journal(File(folder.root, "reg-unpinned"), newKey(), ::syncTestDirectory)
        val storeA = ActivityStore(diskA)
        storeA.recordVerifiedProof(readyPlanId, readyWitness.snapshot.height, readyWitness.snapshot.paid)

        val unpinnedPaidJson = snapshotJson(
            plan = readyWitness.snapshot.plan,
            height = 35L,
            rows = readyWitness.snapshot.book.rows.mapIndexed { i, b -> b?.encode(readyWitness.snapshot.plan, i) },
            edges = receiptWitness.snapshot.edges,
            closed = false
        )
        diskA.update(readyPlanId) { it.put("snapshot", unpinnedPaidJson) }

        val itemsA = storeA.project(
            plans = listOf(readyPlanId to diskA.read(readyPlanId)!!),
            pendingPlanId = null,
            orders = emptyList(),
            account = sinkAccount,
            chain = 17L,
            pin = null,
            fee = 1000L
        )
        assertEquals(1, itemsA.size)
        assertEquals(DeliveryState.REPORTED_BY_NODE, itemsA[0].state)
        assertFalse(itemsA[0].verifiedByCfw1)

        // Part B: Local <planId>.cfj snapshot still has paid == 0, while OrderRegister verifies block101.cfw -> PAYOUT_VERIFIED
        val b101Entry = vectors.getJSONObject("block101")
        val b101Exp = b101Entry.getJSONObject("expected")
        val b101Pin = b101Entry.getString("pin")
        val b101PlanId = b101Exp.getString("plan")
        val b101Credit = b101Exp.getJSONArray("credits").getJSONObject(0)
        val b101Recipient = b101Credit.getString("account")
        val b101Amount = b101Credit.getLong("amount")
        val b101CreditId = b101Credit.getString("credit_id")
        val b101Raw = requireNotNull(javaClass.getResourceAsStream("/cfw1/block101.cfw")).use(Witness::read)
        val b101Witness = Witness.verify(b101Raw, b101Pin, b101PlanId, 1L)
        val b101Plan = b101Witness.snapshot.plan

        val diskB = Journal(File(folder.root, "reg-order-prec"), newKey(), ::syncTestDirectory)
        val unpaidSnapshotJson = snapshotJson(
            plan = b101Plan,
            height = 90L,
            rows = b101Witness.snapshot.book.rows.mapIndexed { i, b -> b?.encode(b101Plan, i) },
            edges = List(b101Plan.n) { 0 },
            closed = false
        )
        diskB.update(b101PlanId) { it.put("snapshot", unpaidSnapshotJson) }

        val orderRegB = OrderRegister(diskB)
        orderRegB.createOrder("ORD-PRECEDENCE", 1L, b101PlanId, b101Recipient, b101Amount, 101L, b101Pin)
        val accepted = orderRegB.acceptProof("ORD-PRECEDENCE", b101Raw)
        assertTrue(accepted is OrderImportResult.Accepted)

        val itemsB = ActivityStore(diskB).project(
            plans = listOf(b101PlanId to diskB.read(b101PlanId)!!),
            pendingPlanId = null,
            orders = orderRegB.list(),
            account = b101Recipient.unhex(32),
            chain = 1L,
            pin = null,
            fee = 1000L
        )
        assertEquals(1, itemsB.size)
        assertEquals(DeliveryState.PAYOUT_VERIFIED, itemsB[0].state)
        assertTrue(itemsB[0].verifiedByCfw1)
        assertEquals(b101CreditId, itemsB[0].creditId)
    }

    @Test fun walletSyncAndDeliverBlockAtHMinusOneWhenSnapAlreadyAtCutoff() {
        Inspector.clear()
        val txCount = AtomicInteger(0)
        val chainHeight = AtomicLong(98L)
        val snapHeight = AtomicLong(98L)
        val peer = JcaDevice()
        val peerAccount = randomBytes(32)
        val dev0 = JcaDevice()
        val disk = Journal(File(folder.root, "w-sync-h1"), newKey(), ::syncTestDirectory)
        lateinit var plan: Plan
        lateinit var rows: List<ByteArray?>

        MockRpcServer().use { server ->
            server.handler = { method, _ ->
                when (method) {
                    "crx_getFinality" -> rpcOk(
                        JSONObject().put("chain_id", 17L).put("finalized_height", chainHeight.get()).put("min_base_fee", 1000L)
                    )
                    "crx_getAccount" -> rpcOk(
                        JSONObject().put("account_id", Identity.load(disk, dev0).policy.account.hex())
                            .put("hot_alg_id", 1)
                            .put("hot_pk_hash", Identity.load(disk, dev0).policy.hash.hex())
                            .put("balance", 50 * UNIT).put("locked", 0L).put("nonce", 1L)
                            .put("frozen", false).put("chain_height", chainHeight.get())
                    )
                    "crx_getFrontier" -> rpcOk(snapshotJson(plan, snapHeight.get(), rows))
                    "crx_sendTx" -> {
                        txCount.incrementAndGet()
                        rpcErr(-32000, "unexpected tx")
                    }
                    else -> rpcOk(null)
                }
            }
            val idObj = Identity.create(disk, dev0, Tip(17L, 98L, 1000L), server.url, null) { s, d -> Inspector.log(s, d) }
            val wallet = Wallet(idObj, disk, dev0, { s, d -> Inspector.log(s, d) }) {}
            plan = Plan(17L, 0L, 100L, listOf(
                Vertex(idObj.policy.account, 0L, 2),
                Vertex(peerAccount, 2 * UNIT, 0)
            ))
            rows = listOf(Binding.create(plan, 0, dev0), Binding.create(plan, 1, peer))

            wallet.importPlan(plan.id.hex())
            val peerSlots = Slots(Journal(File(folder.root, "peer-sync-h1"), newKey(), ::syncTestDirectory), peer, peerAccount, 17L) { _, _ -> }
            peerSlots.cache(Snapshot(snapshotJson(plan, 98L, rows), plan.id.hex(), 17L))
            val inv = peerSlots.request(plan.id.hex())
            val pkt = wallet.slots.prepare(plan.id.hex(), 1, inv)
            val ack = peerSlots.accept(plan.id.hex(), pkt).ack
            wallet.slots.acknowledge(plan.id.hex(), ack)

            // Part A: BOTH tip.height and snap.height are at 99 (H-1 for deadline 100)
            chainHeight.set(99L)
            snapHeight.set(99L)
            assertFalse(wallet.sync())
            assertTrue(wallet.lastSyncHitCutoff)
            assertTrue(wallet.view().tooLateToSubmit)
            assertEquals(0, txCount.get())
            assertTrue(Inspector.export().contains("Too late to submit"))

            // Part B: Pending CFR1 in outbox (expires = 100) at tip.height = 99 with observed == false -> deliver() blocks re-submit
            Inspector.clear()
            val route = Route.issue(Snapshot(snapshotJson(plan, 98L, rows), plan.id.hex(), 17L).book, null, 1, dev0)
            val pendingEntry = JSONObject()
                .put("plan", plan.id.hex())
                .put("expires", 100L)
                .put("nonce", 1L)
                .put("kind", "CFR1")
                .put("fee", 1000L)
                .put("op", route.encode().hex())
                .put("signed", "00".repeat(200))
            disk.update("settings") { it.put("pending", pendingEntry) }

            assertFalse(wallet.sync())
            assertEquals(0, txCount.get())
            assertTrue(wallet.lastSyncHitCutoff)
            assertNull(wallet.view().pending)
            assertTrue(Inspector.export().contains("Too late to submit"))
        }
    }
}
