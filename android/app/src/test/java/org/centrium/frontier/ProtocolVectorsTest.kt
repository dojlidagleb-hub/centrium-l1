package org.centrium.frontier

import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Real JVM JCA keys for interop and crash tests. No hardware claims. */
internal class JcaDevice : Device {
    private val pair = KeyPairGenerator.getInstance("EC").apply {
        initialize(ECGenParameterSpec("secp256r1"))
    }.generateKeyPair()
    private val mac = KeyGenerator.getInstance("HmacSHA256").apply { init(256) }.generateKey()
    override val point = P256.point(pair.public.encoded)
    override fun sign(body: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(pair.private)
        update(body)
        P256.compact(sign())
    }
    override fun hmac(body: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(mac)
        doFinal(body)
    }
}

internal fun JSONObject.raw(key: String) = getString(key).let { hex ->
    hex.unhex().also { assertEquals(hex, it.hex()) }
}

internal fun kat(): JSONObject = JSONObject(
    requireNotNull(JcaDevice::class.java.getResourceAsStream("/centrium_protocol_vectors.json"))
        .bufferedReader().use { it.readText() }
)

internal fun rejected(action: () -> Unit) {
    try {
        action()
        fail("Malformed packet accepted")
    } catch (_: Exception) {
        // AssertionError, VM errors and linkage errors must fail this test.
    }
}

class ProtocolVectorsTest {
    @Test fun publicHybridAccountAndL1Operation() {
        val v = kat()
        val policy = Policy.decode(v.raw("policy"))
        val plan = Plan.decode(v.raw("plan"))
        assertArrayEquals(v.raw("account"), policy.account)
        assertArrayEquals(plan.nodes[0].account, policy.account)
        assertArrayEquals(v.raw("pk_hash"), policy.hash)
        assertArrayEquals(v.raw("pop_prehash"), policy.popHash(plan.chain))
        val registration = v.raw("registration")
        val pop = registration.copyOfRange(2038, registration.size)
        assertArrayEquals(registration, u8(1) + policy.encode() + pop)
        policy.verify(policy.popHash(plan.chain), pop)
        val tx = policy.unsigned(plan.chain, plan.nonce, 5000, plan.encode())
        assertArrayEquals(v.raw("open_unsigned"), tx)
        val digest = policy.prehash(plan.chain, tx)
        assertArrayEquals(v.raw("open_prehash"), digest)
        val signed = v.raw("open_signed")
        val sig = signed.copyOfRange(tx.size + 1, signed.size)
        assertArrayEquals(signed, tx + u8(1) + sig)
        policy.verify(digest, sig)
        for (i in listOf(0, 63, 64, sig.lastIndex)) {
            rejected { policy.verify(digest, sig.clone().also { it[i] = (it[i].toInt() xor 1).toByte() }) }
        }
        rejected { policy.verify(policy.popHash(plan.chain + 1), pop) }
    }

    @Test fun collateralPreviewShowsJointDemandAndBreaksTiesDeterministically() {
        fun v(index: Int, amount: Long, mask: Int) = Vertex(ByteArray(32) { index.toByte() }, amount * UNIT, mask)
        val tied = Plan(1, 0, 100, listOf(v(0, 0, 2), v(1, 5, 4), v(2, 5, 0)))
        assertEquals(Liability(1, 2, 5 * UNIT), tied.initial)
        val growing = Plan(1, 0, 100, listOf(v(0, 0, 2), v(1, 9, 12), v(2, 7, 0), v(3, 4, 0)))
        assertEquals(Liability(3, 12, 11 * UNIT), growing.initial)
    }

    @Test fun regenerateRowsMessageBodiesAndFramesByteForByte() {
        val v = kat()
        assertEquals("Centrium Frontier v1", v.getString("version"))
        val plan = Plan.decode(v.raw("plan"))
        assertArrayEquals(v.raw("plan"), plan.encode())
        assertArrayEquals(v.raw("id"), plan.id)
        assertEquals(v.getLong("reserve"), plan.reserve)
        assertEquals(11 * UNIT, plan.envelope(3))
        val witnesses = v.getJSONArray("liability")
        assertEquals(4, witnesses.length())
        for (i in 0 until witnesses.length()) {
            val item = witnesses.getJSONObject(i)
            val q = plan.liability(item.getInt("sources"))
            assertEquals(item.getInt("inside"), q.inside)
            assertEquals(item.getInt("recipients"), q.recipients)
            assertEquals(item.getLong("total"), q.total)
        }
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(plan.id, "HmacSHA256"))
        assertArrayEquals(v.raw("public_hmac_0_1"), mac.doFinal(openingInput(plan, 0, 1)))
        val rows = List(plan.n) { v.getJSONArray("rows").getString(it).unhex() }
        val book = Book(plan, rows)
        rows.forEachIndexed { i, row -> assertArrayEquals(row, book.row(i).encode(plan, i)) }
        val hops = v.getJSONArray("hops")
        assertEquals(2, hops.length())
        for (k in 0 until hops.length()) {
            val h = hops.getJSONObject(k)
            val to = h.getInt("target")
            assertEquals(h.getString("service"), Packets.service(plan.id, to).toString().replace("-", ""))
            val request = h.raw("invoice")
            val packet = h.raw("payment")
            val ack = h.raw("ack")
            val challenge = Packets.verifyInvoice(book, to, request)
            assertArrayEquals(h.raw("challenge"), challenge)
            assertArrayEquals(request.copyOf(request.size - 64), Packets.invoiceBody(book, to, challenge))
            val path = Packets.verifyPayment(book, to, request, packet)
            assertArrayEquals(h.raw("path"), path.encode())
            assertArrayEquals(packet.copyOf(packet.size - 64), Packets.paymentBody(challenge, path))
            Packets.verifyAck(book, to, packet, ack)
            assertArrayEquals(ack.copyOf(ack.size - 64), Packets.ackBody(packet))
            val cases = h.getJSONArray("fragmentation")
            assertEquals(4, cases.length())
            for (j in 0 until cases.length()) {
                val case = cases.getJSONObject(j)
                val mtu = case.getInt("mtu")
                val frames = Packets.frames(packet, mtu)
                val expected = case.getJSONArray("frames")
                assertEquals(expected.length(), frames.size)
                val reader = Reassembler()
                for ((i, frame) in frames.withIndex()) {
                    assertEquals(expected.getString(i), frame.hex())
                    val out = reader.push(mtu, frame)
                    if (i == frames.lastIndex) assertArrayEquals(packet, out) else assertNull(out)
                }
                for (value in listOf(ack, request)) {
                    var all = byteArrayOf()
                    do {
                        val chunk = Packets.slice(value, mtu, all.size)
                        all += chunk
                    } while (chunk.size == mtu - 1)
                    assertArrayEquals(value, all)
                    assertTrue(Packets.slice(value, mtu, value.size).isEmpty())
                    rejected { Packets.slice(value, mtu, value.size + 1) }
                }
            }
        }
    }

    @Test fun localSigningUsesRealEdMlAndSlhKeys() {
        var seeds = byteArrayOf()
        val policy = Policy.generate({ seeds = it.clone() }, { assertEquals(96, it.size) })
        try {
            val hot = Hybrid(policy) { seeds.clone() }
            val reg = hot.registration(99)
            assertEquals(5411, reg.size)
            policy.verify(policy.popHash(99), reg.copyOfRange(2038, reg.size))
            val op = Plan(99, 0, 200, listOf(Vertex(policy.account, 0, 2), Vertex(randomBytes(32), UNIT, 0))).encode()
            val tx = hot.transaction(99, 0, 3000, op)
            val unsigned = policy.unsigned(99, 0, 3000, op)
            assertEquals(3433 + op.size, tx.size)
            policy.verify(policy.prehash(99, unsigned), tx.copyOfRange(unsigned.size + 1, tx.size))
            rejected { Hybrid(policy) { randomBytes(64) }.registration(99) }
        } finally {
            seeds.fill(0)
        }
    }
}
