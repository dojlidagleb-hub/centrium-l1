package org.centrium.frontier

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class QrCodecTest {
    private val chain = 17L
    private val alice = "11".repeat(32)
    private val bob = "22".repeat(32)
    private val carol = "33".repeat(32)

    private fun samplePlan(
        planChain: Long = chain,
        deadline: Long = 120L,
        accounts: List<String> = listOf(alice, bob, carol)
    ): Plan {
        val vertices = when (accounts.size) {
            2 -> listOf(
                Vertex(accounts[0].unhex(32), 0L, 2),
                Vertex(accounts[1].unhex(32), 4 * UNIT, 0)
            )
            3 -> listOf(
                Vertex(accounts[0].unhex(32), 0L, 2),
                Vertex(accounts[1].unhex(32), 5 * UNIT, 4),
                Vertex(accounts[2].unhex(32), 4 * UNIT, 0)
            )
            else -> error("Unsupported test vertex count")
        }
        return Plan(planChain, 7L, deadline, vertices)
    }

    @Test fun roundtripAccountPaymentRequestAndPlanInvitePlusMatrixDecode() {
        val accountPayload = QrPayload.Account(chain, alice.uppercase(), "Merchant Desk")
        val accountJson = QrCodec.encode(accountPayload)
        val decodedAccount = QrCodec.decode(accountJson, chain) as QrPayload.Account
        assertEquals(chain, decodedAccount.chain)
        assertEquals(alice, decodedAccount.account)
        assertEquals("Merchant Desk", decodedAccount.label)

        val plan = samplePlan()
        val reqPayload = QrPayload.PaymentRequest(
            chain = chain,
            account = bob.uppercase(),
            amount = 4 * UNIT,
            orderId = "ORDER_2026-01",
            planId = plan.id.hex().uppercase(),
            minHeight = 42L,
            label = "Espresso"
        )
        val reqJson = QrCodec.encode(reqPayload)
        val decodedReq = QrCodec.decode(reqJson, chain) as QrPayload.PaymentRequest
        assertEquals(bob, decodedReq.account)
        assertEquals(4 * UNIT, decodedReq.amount)
        assertEquals("ORDER_2026-01", decodedReq.orderId)
        assertEquals(plan.id.hex(), decodedReq.planId)
        assertEquals(42L, decodedReq.minHeight)
        assertEquals("Espresso", decodedReq.label)

        val invitePayload = QrPayload.PlanInvite(
            chain = chain,
            planId = plan.id.hex().uppercase(),
            planHex = plan.encode().hex().uppercase(),
            sponsor = alice.uppercase()
        )
        val inviteJson = QrCodec.encode(invitePayload)
        val decodedInvite = QrCodec.decode(inviteJson, chain) as QrPayload.PlanInvite
        assertEquals(plan.id.hex(), decodedInvite.planId)
        assertEquals(plan.encode().hex(), decodedInvite.planHex)
        assertEquals(alice, decodedInvite.sponsor)
        assertArrayEquals(plan.id, decodedInvite.plan.id)

        // ZXing matrix & padded YUV luminance roundtrip
        for (raw in listOf(accountJson, reqJson, inviteJson)) {
            val matrix = QrCodec.renderMatrix(raw, 288)
            assertEquals(raw, QrCodec.decodeMatrix(matrix))
            val stride = matrix.width + 16
            val yuv = ByteArray(stride * matrix.height) { 0xff.toByte() }
            for (y in 0 until matrix.height) {
                for (x in 0 until matrix.width) {
                    yuv[y * stride + x] = if (matrix[x, y]) 0x00 else 0xff.toByte()
                }
            }
            assertEquals(raw, QrCodec.decodeYuv(yuv, matrix.width, matrix.height, stride))
        }
    }

    @Test fun rejectsMalformedVersionsNetworksSizesAmountsAndSmuggledKeys() {
        val plan = samplePlan()
        val validInvite = JSONObject()
            .put("v", 1)
            .put("type", "plan_invite")
            .put("chain", chain)
            .put("plan_id", plan.id.hex())
            .put("plan_hex", plan.encode().hex())
            .put("sponsor", alice)

        // Wrong version
        for (badV in listOf(0, 2, "1", 1.5)) {
            val obj = JSONObject().put("v", badV).put("type", "account").put("chain", chain).put("account", alice)
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(obj.toString(), chain) }
        }

        // Wrong network
        val wrongNet = JSONObject().put("v", 1).put("type", "account").put("chain", chain + 1).put("account", alice)
        val wrongNetErr = assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(wrongNet.toString(), chain) }
        assertEquals("Wrong network", wrongNetErr.message)

        val negNet = JSONObject().put("v", 1).put("type", "account").put("chain", -1L).put("account", alice)
        assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(negNet.toString(), chain) }

        // Oversized (> 4096 bytes), empty, non-JSON, unknown type
        val oversized = JSONObject().put("v", 1).put("type", "account").put("chain", chain)
            .put("account", alice).put("extra", "x".repeat(4100)).toString()
        assertTrue(oversized.toByteArray(Charsets.UTF_8).size > QrCodec.MAX_BYTES)
        assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(oversized, chain) }
        assertThrows(IllegalArgumentException::class.java) { QrCodec.decode("", chain) }
        assertThrows(IllegalArgumentException::class.java) { QrCodec.decode("{not-json", chain) }
        assertThrows(IllegalArgumentException::class.java) {
            QrCodec.decode(JSONObject().put("v", 1).put("type", "unknown").put("chain", chain).put("account", alice).toString(), chain)
        }

        // Invalid / float / zero / negative / overflow amounts
        for (badAmt in listOf<Any>(0L, -5L, MAX_RESERVE + 1L, 1.5, "1000000000", Double.MAX_VALUE)) {
            val badReq = JSONObject().put("v", 1).put("type", "payment_request").put("chain", chain)
                .put("account", bob).put("amount", badAmt)
            val err = assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(badReq.toString(), chain) }
            assertEquals("Check amount", err.message)
        }

        // Invalid order_id / min_height / label
        assertThrows(IllegalArgumentException::class.java) {
            QrCodec.decode(
                JSONObject().put("v", 1).put("type", "payment_request").put("chain", chain)
                    .put("account", bob).put("amount", UNIT).put("order_id", "bad space!").toString(),
                chain
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrCodec.decode(
                JSONObject().put("v", 1).put("type", "payment_request").put("chain", chain)
                    .put("account", bob).put("amount", UNIT).put("min_height", 0L).toString(),
                chain
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            QrCodec.decode(
                JSONObject().put("v", 1).put("type", "account").put("chain", chain)
                    .put("account", alice).put("label", "a".repeat(41)).toString(),
                chain
            )
        }

        // Pin smuggling rejected on plan_invite with explicit message
        for (pinKey in listOf("pin", "committeePin", "committee_pin")) {
            val smuggled = JSONObject(validInvite.toString()).put(pinKey, "aa".repeat(32))
            val err = assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(smuggled.toString(), chain) }
            assertEquals("Trusted pin must be exchanged separately", err.message)
        }

        // RPC / endpoint / seed / privateKey smuggling rejected across payload types
        for (forbidden in listOf("pin", "committeePin", "rpc", "endpoint", "seed", "privateKey", "private_key")) {
            val smuggledAcc = JSONObject().put("v", 1).put("type", "account").put("chain", chain)
                .put("account", alice).put(forbidden, "https://evil.example")
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(smuggledAcc.toString(), chain) }
        }
    }

    @Test fun rejectsDuplicateParticipantsSelfRecipientOutsideAccountAndTamperedPlan() {
        // Duplicate participant and self-recipient in participant validator
        val dupErr = assertThrows(IllegalArgumentException::class.java) {
            QrCodec.validateParticipants(listOf(bob, bob.uppercase()), alice)
        }
        assertEquals("Duplicate participant address", dupErr.message)

        val selfErr = assertThrows(IllegalArgumentException::class.java) {
            QrCodec.validateParticipants(listOf(alice.uppercase()), alice)
        }
        assertEquals("Duplicate participant address", selfErr.message)

        // Plan with duplicate address rejected on decode
        val plan = samplePlan()
        val tamperedId = JSONObject()
            .put("v", 1).put("type", "plan_invite").put("chain", chain)
            .put("plan_id", "ff".repeat(32))
            .put("plan_hex", plan.encode().hex())
        assertEquals(
            "Tampered plan payload",
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(tamperedId.toString(), chain) }.message
        )

        // Tampered plan bytes (flipped byte) -> plan_id mismatch
        val mutatedBytes = plan.encode().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        val tamperedHex = JSONObject()
            .put("v", 1).put("type", "plan_invite").put("chain", chain)
            .put("plan_id", plan.id.hex())
            .put("plan_hex", mutatedBytes.hex())
        assertEquals(
            "Tampered plan payload",
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(tamperedHex.toString(), chain) }.message
        )

        // Wrong sponsor field
        val wrongSponsor = JSONObject()
            .put("v", 1).put("type", "plan_invite").put("chain", chain)
            .put("plan_id", plan.id.hex())
            .put("plan_hex", plan.encode().hex())
            .put("sponsor", bob)
        assertEquals(
            "Tampered plan payload",
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(wrongSponsor.toString(), chain) }.message
        )

        // Plan encoding chain != envelope chain
        val otherChainPlan = samplePlan(planChain = chain + 5)
        val crossChainInvite = JSONObject()
            .put("v", 1).put("type", "plan_invite").put("chain", chain)
            .put("plan_id", otherChainPlan.id.hex())
            .put("plan_hex", otherChainPlan.encode().hex())
        assertEquals(
            "Tampered plan payload",
            assertThrows(IllegalArgumentException::class.java) { QrCodec.decode(crossChainInvite.toString(), chain) }.message
        )

        // Local wallet outside plan
        val invite = QrCodec.decode(
            JSONObject().put("v", 1).put("type", "plan_invite").put("chain", chain)
                .put("plan_id", plan.id.hex()).put("plan_hex", plan.encode().hex()).toString(),
            chain
        ) as QrPayload.PlanInvite
        assertEquals(1, QrCodec.validateInviteForWallet(invite, bob))
        val outsiderErr = assertThrows(IllegalArgumentException::class.java) {
            QrCodec.validateInviteForWallet(invite, "44".repeat(32))
        }
        assertEquals("This account is outside the plan", outsiderErr.message)
    }

    @Test fun snapshotPlanMismatchAndReadyBlockedUntilAllBindingsConfirmed() {
        val devices = List(3) { JcaDevice() }
        val plan = samplePlan()
        val id = plan.id.hex()
        val rows = devices.mapIndexed { i, d -> Binding.create(plan, i, d) }

        // k = 2 of 3 bindings -> ready MUST be false; claiming ready = true throws
        val partialRows = JSONArray(listOf(rows[0].hex(), rows[1].hex(), JSONObject.NULL))
        val partialJson = JSONObject()
            .put("id", id)
            .put("plan_hex", plan.encode().hex())
            .put("height", 10L)
            .put("rows", partialRows)
            .put("edges", JSONArray(listOf(0, 0, 0)))
            .put("ready", false)
            .put("closed", false)
            .put("locked", plan.reserve)
            .put("refunded", 0L)
            .put("paid_mask", 0)
            .put("terminal_mask", 0)
            .put("fork_mask", 0)
        val partialSnap = Snapshot(partialJson, id, chain)
        assertFalse(partialSnap.ready)
        assertFalse(partialSnap.book.ready)

        val forgedReady = JSONObject(partialJson.toString()).put("ready", true)
        assertThrows(IllegalArgumentException::class.java) { Snapshot(forgedReady, id, chain) }

        // All n=3 bindings present -> ready == true
        val fullJson = JSONObject(partialJson.toString())
            .put("rows", JSONArray(rows.map { it.hex() }))
            .put("ready", true)
        val fullSnap = Snapshot(fullJson, id, chain)
        assertTrue(fullSnap.ready)
        assertTrue(fullSnap.book.ready)

        // Snapshot plan mismatch vs different plan ID
        val otherPlan = Plan(chain, 99L, 120L, listOf(
            Vertex(alice.unhex(32), 0L, 2),
            Vertex(bob.unhex(32), 4 * UNIT, 0)
        ))
        val mismatched = JSONObject(fullJson.toString()).put("plan_hex", otherPlan.encode().hex())
        assertThrows(IllegalArgumentException::class.java) { Snapshot(mismatched, id, chain) }
    }
}
