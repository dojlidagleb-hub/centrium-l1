package org.centrium.frontier

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class WitnessVectorsTest {
    private fun sample(name: String) =
        requireNotNull(javaClass.getResourceAsStream("/cfw1/$name")).use(Witness::read)

    @Test fun offlineDemoChecksBothSnapshotsAndRejectsAnAlteredCopy() {
        val before = ProofDemo.verify(sample("ready.cfw")).snapshot
        val raw = sample("receipt.cfw")
        val final = ProofDemo.verify(raw).snapshot
        final.follows(before)
        assertEquals(16 * UNIT, before.locked)
        assertEquals(0, before.paid)
        assertEquals(11 * UNIT, final.plan.weight(final.paid))
        assertEquals(5 * UNIT, final.refunded)
        ProofDemo.detectTamper(raw)
        assertArrayEquals(sample("receipt.cfw"), raw)
        assertThrows(IllegalArgumentException::class.java) { ProofDemo.verify(sample("block103.cfw")) }
    }

    @Test fun baseUnitsUseADecimalPointInEnglish() {
        assertEquals("0.000000001", 1L.crx())
        assertEquals("10.125", (10 * UNIT + 125_000_000).crx())
        assertEquals(1L, "0.000000001".amount())
        assertEquals(125_000_000L, "0,125".amount())
    }

    @Test fun finalizedProofsShareRustOutcomesWithoutAnyNetwork() {
        val entries = JSONObject(sample("vectors.json").decodeToString())
        for (name in listOf("ready", "receipt", "block101", "block103")) {
            val entry = entries.getJSONObject(name)
            val expected = entry.getJSONObject("expected")
            val raw = sample("$name.cfw")
            val pin = entry.getString("pin")
            val witness = Witness.verify(raw, pin, expected.getString("plan"), expected.getLong("chain"))
            val s = witness.snapshot
            assertEquals(expected.getString("block"), witness.block)
            assertEquals(expected.getLong("height"), s.height)
            assertEquals(expected.getInt("signers"), witness.signers)
            assertEquals(expected.getInt("committee"), witness.size)
            assertEquals(expected.getLong("locked"), s.locked)
            assertEquals(expected.getLong("refunded"), s.refunded)
            assertEquals(expected.getBoolean("closed"), s.closed)
            val credits = expected.getJSONArray("credits")
            assertEquals(credits.length(), Integer.bitCount(s.paid))
            bits(s.paid).forEachIndexed { j, index ->
                val node = s.plan.nodes[index]
                assertEquals(credits.getJSONObject(j).getLong("amount"), node.weight)
                assertEquals(credits.getJSONObject(j).getString("account"), node.account.hex())
            }
            for (offset in listOf(0, 4, 13, raw.lastIndex)) {
                val bad = raw.clone().apply { this[offset] = (this[offset].toInt() xor 1).toByte() }
                assertThrows(RuntimeException::class.java) { Witness.verify(bad, pin) }
            }
        }
    }
}
