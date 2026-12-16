package org.centrium.frontier

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class WitnessVectorsTest {
    private fun sample(name: String) =
        requireNotNull(javaClass.getResourceAsStream("/cfw1/$name")).use(Witness::read)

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
