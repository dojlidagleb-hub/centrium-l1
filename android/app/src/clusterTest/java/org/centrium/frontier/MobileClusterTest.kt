package org.centrium.frontier

import java.io.File
import java.util.concurrent.TimeUnit
import javax.crypto.KeyGenerator
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** Opt in with -PcentriumBin=/absolute/path/to/target/debug. Real loopback cluster and JCA. */
class MobileClusterTest {
    @get:Rule val folder = TemporaryFolder()
    private val bins = File(requireNotNull(System.getProperty("centrium.bin")))
    private val log: Trace = { tag, text -> if (tag != "RPC") println("$tag $text") }
    private val base = 24700
    private fun url(index: Int) = "http://127.0.0.1:${base + 1000 + index}"
    private val clients = List(4) { Rpc(url(it), log) }

    private fun process(name: String, vararg args: String) =
        ProcessBuilder(listOf(File(bins, name).absolutePath) + args)
            .directory(folder.root).redirectErrorStream(true)

    private fun command(name: String, vararg args: String) {
        val output = File(folder.root, "cli.log")
        val p = process(name, *args).redirectOutput(output).start()
        try {
            check(p.waitFor(45, TimeUnit.SECONDS) && p.exitValue() == 0) { "$name ${args.first()} failed · ${output.readText().takeLast(300)}" }
        } finally {
            if (p.isAlive) p.destroyForcibly()
        }
    }

    private fun await(seconds: Long, ok: () -> Boolean) {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
        do {
            if (ok()) return
            Thread.sleep(250)
        } while (System.nanoTime() < end)
        fail("No progress within $seconds seconds")
    }

    @Test(timeout = 240000)
    fun fourJcaWalletsOfflineForkAndRealSimplexSettlement() {
        val root = folder.root
        val nodes = mutableListOf<Process>()
        command("centrium-node", "init-testnet", "--fresh-validators", "--out", root.path, "--base-port", base.toString(),
            "--chain-id", "17", "--block-interval-ms", "350")
        try {
            for (i in clients.indices) {
                nodes += process("centrium-node", "run", "--config", File(root, "node$i.json").path)
                    .redirectOutput(File(root, "node$i.log")).start()
            }
            await(45) {
                check(nodes.all { it.isAlive })
                clients.all { try { it.tip().height >= 2 } catch (_: java.io.IOException) { false } }
            }
            val pin = (0..3).map { i ->
                val row = File(root, "node$i.log").readLines().first { it.startsWith("FRONTIER_COMMITTEE ") }
                row.substringAfter("pin=").trim().unhex(32).hex()
            }.distinct().single()
            val cli = "crx-wallet"
            val faucet = File(root, "faucet.json").path
            command(cli, "keygen", "--out", faucet, "--seed", "1")
            val devices = List(4) { JcaDevice() }
            val keys = List(4) { KeyGenerator.getInstance("AES").apply { init(256) }.generateKey() }
            fun disk(i: Int) = Journal(File(root, "wallet-$i"), keys[i], ::syncTestDirectory)
            fun load(i: Int): Wallet {
                val d = disk(i)
                return Wallet(Identity.load(d, devices[i]), d, devices[i], log) {}
            }
            val tip = clients[0].tip()
            assertEquals(17, tip.chain)
            assertEquals(1000, tip.fee)
            // The Rust CLI receives only a public Kotlin registration, never any mobile secret.
            val accounts = devices.mapIndexed { i, device ->
                val identity = Identity.create(disk(i), device, tip, url(0), null, log)
                val public = File(root, "$i.hex").apply { writeText(identity.registration.hex()) }
                command(cli, "create-account", "--rpc", url(0), "--wallet", faucet, "--mobile-public", public.path, "--wait")
                command(cli, "send", "--rpc", url(0), "--wallet", faucet,
                    "--to", identity.policy.account.hex(), "--amount", (100 * UNIT).toString(), "--wait")
                identity.policy.account
            }
            val vertices = accounts.mapIndexed { i, a ->
                Vertex(a, listOf(0L, 9L, 7L, 4L)[i] * UNIT, listOf(6, 8, 8, 0)[i])
            }
            val wallets = List(4) { load(it) }
            wallets.forEach { it.pinCommittee(pin) }
            assertEquals(pin, load(0).view().pin)
            val id = wallets[0].open(vertices, 130)
            for (w in wallets) {
                w.importPlan(id)
                w.bind(id)
            }
            val snapshots = wallets.map { it.importPlan(id) }
            assertTrue(snapshots.all { it.ready && it.locked == 16 * UNIT })
            assertThrows(IllegalArgumentException::class.java) { wallets[0].pinCommittee(randomBytes(32).hex()) }
            val (activeBytes, active) = load(1).fetchProof(id, pin)
            assertTrue(active.snapshot.ready)
            assertEquals(16 * UNIT, active.snapshot.locked)
            assertThrows(IllegalArgumentException::class.java) { Witness.verify(activeBytes, pin, id, 99) }
            val plan = snapshots.first().plan
            val book = snapshots.first().book
            val height = plan.deadline

            // Offline segment uses no RPC or radio mocks. Exercise the exact ATT byte codec and
            // journals with new wallet instances on either side of a lost acknowledgement.
            fun transfer(from: Int, to: Int, mtu: Int) {
                val ask = load(to).slots.request(id)
                val pay = load(from).slots.prepare(id, to, ask)
                val frames = Packets.frames(pay, mtu)
                val reader = Reassembler()
                val packet = frames.mapNotNull { reader.push(mtu, it) }.single()
                val ack = load(to).slots.accept(id, packet).ack
                val retry = load(from).slots.prepare(id, to, load(to).slots.request(id))
                assertArrayEquals(packet, retry)
                assertArrayEquals(ack, load(to).slots.accept(id, retry).ack)
                load(from).slots.acknowledge(id, ack)
            }
            transfer(0, 1, 23)
            transfer(1, 3, 185)
            // Full compromise of the *test* root: it can sign another branch outside its honest journal.
            val second = wallets[2].slots.request(id)
            val route = Route.issue(book, null, 2, devices[0])
            val branch = Packets.payment(book, second, route, devices[0])
            Packets.verifyAck(book, 2, branch, wallets[2].slots.accept(id, branch).ack)

            // An unrelated corrupt plan is reported, but the verified proof is still relayed.
            val damaged = File(root, "wallet-3/${randomBytes(32).hex()}.cfj").apply { writeBytes(randomBytes(31)) }
            assertThrows(javax.crypto.AEADBadTagException::class.java) { load(3).sync() }
            assertTrue(damaged.delete())
            assertFalse(load(3).sync())
            val early = requireNotNull(clients[0].plan(id, 17))
            assertEquals(8, early.paid)
            assertEquals(5 * UNIT, early.refunded)
            assertEquals(7 * UNIT, early.locked)
            assertFalse(load(2).sync())
            val fork = requireNotNull(clients[0].plan(id, 17))
            assertEquals(1, fork.forks)
            assertEquals(12, fork.terminal)
            assertEquals(8, fork.paid)
            // Subsequent relays see already-finalized edges and should not spend a duplicate fee.
            wallets.forEach { assertFalse(it.sync()) }
            await(110) { clients.all { it.tip().height >= height } }
            val roots = clients.map { it.block(height) }.distinct()
            assertEquals(1, roots.size)
            for (client in clients) {
                val receipt = requireNotNull(client.plan(id, 17))
                assertTrue(receipt.closed && !receipt.ready)
                assertEquals(12, receipt.paid)
                assertEquals(5 * UNIT, receipt.refunded)
                assertEquals(0, receipt.locked)
                assertEquals(1, receipt.forks)
            }
            val (raw, final) = load(3).fetchProof(id, pin)
            assertTrue(final.snapshot.closed)
            assertEquals(12, final.snapshot.paid)
            assertEquals(5 * UNIT, final.snapshot.refunded)
            assertEquals(4, final.size)
            assertTrue(final.signers >= 3)
            assertEquals(final.block, clients[0].block(final.snapshot.height).first)
            assertThrows(IllegalArgumentException::class.java) { active.snapshot.follows(final.snapshot) }
            val balances = wallets.map {
                assertFalse(it.sync())
                val view = it.view()
                assertTrue(view.snapshot!!.closed)
                val funds = view.funds!!
                assertEquals(0, funds.locked)
                funds.available
            }
            assertEquals(listOf(89 * UNIT - 6000, 100 * UNIT - 1000, 107 * UNIT - 2000, 104 * UNIT - 2000), balances)
            // Mobile Transfer (lane 1), delayed payment and CancelPending (lane 0).
            // Use distinct recipients: an existing contact bypasses the undo window.
            command(cli, "send", "--rpc", url(0), "--wallet", faucet,
                "--to", accounts[0].hex(), "--amount", (3000 * UNIT).toString(), "--wait")
            val funded = balances[0] + 3000 * UNIT
            val sender = load(0)
            sender.send(accounts[1].hex(), UNIT)
            fun settled(): WalletView {
                val reopened = load(0)
                await(30) { !reopened.sync() && reopened.view().pending == null }
                return reopened.view()
            }
            val instant = settled()
            assertNotNull(instant.online.first().height)
            assertEquals(funded - UNIT - tip.fee, instant.funds!!.available)
            assertEquals(balances[1] + UNIT, clients[0].funds(load(1).identity.policy)!!.available)
            val large = 1500 * UNIT
            sender.send(accounts[2].hex(), large)
            val pending = settled()
            val hold = pending.held.single()
            assertEquals(pending.online.first().pendingId, hold.id)
            assertEquals(large, pending.funds!!.locked)
            assertThrows(IllegalArgumentException::class.java) { load(1).cancel(hold) }
            load(0).cancel(hold)
            val cancelled = settled()
            assertTrue(cancelled.held.isEmpty())
            assertEquals(hold.id, cancelled.online.first().cancelId)
            assertNotNull(cancelled.online.first().height)
            assertEquals(0L, cancelled.funds!!.locked)
            assertEquals(funded - UNIT - 3 * tip.fee, cancelled.funds.available)
            assertEquals(balances[2], clients[0].funds(load(2).identity.policy)!!.available)
            assertThrows(IllegalArgumentException::class.java) { sender.cancel(hold) }
            println("ONLINE_TRANSFER instant=${instant.online.first().height} held=${pending.online.first().height} cancelled=${cancelled.online.first().height}")
            // This path originates on the Kotlin side. The fee payer is a Rust wallet outside the plan.
            val buyer = load(1)
            val shop = load(2)
            val request = QrPayload.PaymentRequest(17L, accounts[2].hex(), UNIT, orderId = "SALE-1")
            val parsed = QrCodec.decode(QrCodec.encode(request), 17L) as QrPayload.PaymentRequest
            val sale = buyer.open(listOf(Vertex(accounts[1], 0, 2),
                Vertex(parsed.account.unhex(32), parsed.amount, 0)), 120)
            buyer.bind(sale)
            shop.importPlan(sale)
            shop.bind(sale)
            val ready = buyer.importPlan(sale)
            assertTrue(ready.ready && shop.importPlan(sale).ready)
            val orderId = requireNotNull(parsed.orderId)
            shop.createOrder(orderId, sale, parsed.amount, ready.height)
            val packet = buyer.slots.prepare(sale, 1, shop.slots.request(sale))
            buyer.slots.acknowledge(sale, shop.slots.accept(sale, packet).ack)
            val routeFile = File(root, "sale.cfr")
            val exported = load(2).prepareRouteCfr(sale)
            routeFile.writeBytes(exported)
            val proofFile = File(root, "sale.cfw")
            val args = arrayOf("--path", routeFile.path, "--pin", pin,
                "--min-height", ready.height.toString(), "--rpc", url(0))
            command("centrium-node", "relay", *args)
            fun report() = org.json.JSONObject(File(root, "cli.log").readText())
            val preview = report()
            assertEquals("preview", preview.getString("status"))
            assertEquals(exported.sha256().hex(), preview.getString("path_sha256"))
            assertEquals(parsed.account, preview.getString("recipient"))
            assertEquals(parsed.amount, preview.getLong("amount"))
            command("centrium-node", "relay", *args, "--submit", preview.getString("path_sha256"),
                "--wallet", faucet, "--max-fee", tip.fee.toString(), "--out", proofFile.path)
            val result = report()
            assertEquals("paid", result.getString("status"))
            val credit = shop.acceptOrderProof(orderId, proofFile.readBytes()) as OrderImportResult.Accepted
            assertEquals(result.getString("credit_id"), credit.order.creditId)
            shop.markOrderFulfilled(orderId)
            val reopened = load(2)
            val repeat = reopened.acceptOrderProof(orderId, proofFile.readBytes()) as OrderImportResult.Duplicate
            assertTrue(repeat.order.fulfilled)
            assertThrows(IllegalArgumentException::class.java) { reopened.markOrderFulfilled(orderId) }
            assertEquals(balances[2] - tip.fee + UNIT, clients[0].funds(shop.identity.policy)!!.available)
            println("COURIER_CHECKOUT paid=${result.getLong("height")} credit=${credit.order.creditId} duplicate=true")
            // Verify a portable file after every network process exits.
            nodes.forEach { it.destroy() }
            nodes.forEach { if (!it.waitFor(3, TimeUnit.SECONDS)) it.destroyForcibly().waitFor() }
            assertTrue(nodes.none { it.isAlive })
            val file = File(root, "receipt.cfw").apply { writeBytes(raw) }
            val portable = file.inputStream().use(Witness::read)
            val micros = List(21) {
                val t = System.nanoTime()
                val independent = Witness.verify(portable, pin)
                assertEquals(11 * UNIT, independent.snapshot.plan.weight(independent.snapshot.paid))
                (System.nanoTime() - t) / 1000
            }.sorted()
            val votes = 13 + 4 * 1984 + 144 + 16
            val data = votes + 1 + 3374 * final.signers + 2
            val rejected = mutableListOf<ByteArray>()
            for (offset in listOf(0, 11, 12, 13, 45, votes-160, votes-112, votes-1, votes+2, votes+66,
                data+11, data+29, data+100, raw.lastIndex)) {
                rejected += raw.clone().apply { this[offset] = (this[offset].toInt() xor 1).toByte() }
            }
            rejected += raw.clone().apply { this[votes] = 2 }
            rejected += raw.clone().apply { this[votes + 1 + 3374] = this[votes + 1] }
            rejected += raw.copyOf(raw.size-1)
            rejected += raw + u8(0)
            for (bad in rejected) assertThrows(RuntimeException::class.java) { Witness.verify(bad, pin) }
            assertThrows(IllegalArgumentException::class.java) { Witness.verify(raw, randomBytes(32).hex()) }
            assertThrows(IllegalArgumentException::class.java) { Witness.verify(raw, pin, randomBytes(32).hex()) }
            assertThrows(IllegalArgumentException::class.java) {
                Witness.read(ByteArray(Witness.MAX_BYTES+1).inputStream())
            }
            System.getenv("CENTRIUM_PROOF_SAMPLE")?.let { path ->
                val dir = File(path).apply { mkdirs() }
                File(root, "genesis.json").copyTo(File(dir, "genesis.json"), overwrite = true)
                File(dir, "receipt.cfw").writeBytes(raw)
                File(dir, "ready.cfw").writeBytes(activeBytes)
                File(dir, "committee.txt").writeText(pin + "\n")
            }
            println("CFW1 active=${activeBytes.size} closed=${raw.size} height=${final.snapshot.height} votes=${final.signers}/4 rejected=${rejected.size + 3} us=$micros block=${final.block} pin=$pin")
            println("MOBILE_CLUSTER height=$height block=${roots.single().first} state=${roots.single().second} balances=$balances")
        } finally {
            nodes.forEach { it.destroy() }
            nodes.forEach { if (!it.waitFor(3, TimeUnit.SECONDS)) it.destroyForcibly().waitFor() }
        }
    }
}
