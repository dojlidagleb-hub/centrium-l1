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
        command("centrium-node", "init-testnet", "--out", root.path, "--base-port", base.toString(),
            "--chain-id", "17", "--block-interval-ms", "500")
        try {
            for (i in clients.indices) {
                nodes += process("centrium-node", "run", "--config", File(root, "node$i.json").path)
                    .redirectOutput(File(root, "node$i.log")).start()
            }
            await(45) {
                check(nodes.all { it.isAlive })
                clients.all { try { it.tip().height >= 2 } catch (_: java.io.IOException) { false } }
            }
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
            val id = wallets[0].open(vertices, 52)
            for (w in wallets) {
                w.importPlan(id)
                w.bind(id)
            }
            val snapshots = wallets.map { it.importPlan(id) }
            assertTrue(snapshots.all { it.ready && it.locked == 16 * UNIT })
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
            await(60) { clients.all { it.tip().height >= height } }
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
            val balances = wallets.map {
                assertFalse(it.sync())
                val view = it.view()
                assertTrue(view.snapshot!!.closed)
                val funds = view.funds!!
                assertEquals(0, funds.locked)
                funds.available
            }
            assertEquals(listOf(89 * UNIT - 6000, 100 * UNIT - 1000, 107 * UNIT - 2000, 104 * UNIT - 2000), balances)
            println("MOBILE_CLUSTER height=$height block=${roots.single().first} state=${roots.single().second} balances=$balances")
        } finally {
            nodes.forEach { it.destroy() }
            nodes.forEach { if (!it.waitFor(3, TimeUnit.SECONDS)) it.destroyForcibly().waitFor() }
        }
    }
}
