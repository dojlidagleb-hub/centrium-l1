package org.centrium.frontier

import java.io.File
import javax.crypto.KeyGenerator
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class RelayAndOrderRegisterTest {
    @get:Rule val folder = TemporaryFolder()

    private fun relayVector(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream("/relay/$name")).use(Witness::read)

    private fun vectorCfw(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream("/cfw1/$name")).use(Witness::read)

    private fun vectorsJson(): JSONObject = JSONObject(vectorCfw("vectors.json").decodeToString())

    private fun newKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test fun relayDemoArtifactsVerifyRouteReceiptsAndExactCreditId() {
        val demo = JSONObject(relayVector("demo.json").decodeToString())
        val pin = demo.getString("pin")
        val preview = demo.getJSONObject("preview")
        val expectedReceipt = demo.getJSONObject("verified_receipt")
        val planId = preview.getString("plan")
        val chain = preview.getLong("chain")
        val recipient = preview.getString("recipient")
        val amount = preview.getLong("amount")

        // 1. Verify sale.cfr is a 2-hop 102-byte CFR1 route matching preview.path_sha256
        val saleBytes = relayVector("sale.cfr")
        assertEquals(102, saleBytes.size)
        assertEquals("CFR1", String(saleBytes, 0, 4, Charsets.US_ASCII))
        assertEquals(preview.getString("path_sha256"), saleBytes.sha256().hex())
        val route = Route.decode(saleBytes)
        assertEquals(2, route.hops)
        assertArrayEquals(planId.unhex(32), route.id)
        assertArrayEquals(saleBytes, route.encode())

        // 2. Verify ready.cfw is unpaid and rejected by OrderRegister
        val readyBytes = relayVector("ready.cfw")
        val readyWitness = Witness.verify(readyBytes, pin, planId, chain)
        assertFalse(readyWitness.snapshot.closed)
        assertEquals(0, readyWitness.snapshot.paid)
        assertEquals(preview.getLong("height"), readyWitness.snapshot.height)

        val key = newKey()
        val storeDir = File(folder.root, "merchant-relay")
        val reg1 = OrderRegister(Journal(storeDir, key, ::syncTestDirectory))
        val order = reg1.createOrder(
            orderId = "RELAY-DEMO-01",
            chain = chain,
            planId = planId,
            recipient = recipient,
            expectedAmount = amount,
            minHeight = preview.getLong("height"),
            pin = pin
        )
        assertNull(order.creditId)

        val unpaidErr = assertThrows(IllegalArgumentException::class.java) {
            reg1.acceptProof(order.orderId, readyBytes)
        }
        assertTrue(unpaidErr.message!!.startsWith("Order mismatch"))
        assertNull(reg1.get(order.orderId)!!.creditId)

        // 3. Verify paid.cfw matches verified_receipt and exact credit_id
        val paidBytes = relayVector("paid.cfw")
        val paidWitness = Witness.verify(paidBytes, pin, planId, chain)
        val snap = paidWitness.snapshot
        assertEquals(expectedReceipt.getLong("height"), snap.height)
        assertEquals(expectedReceipt.getString("block"), paidWitness.block)
        assertEquals(expectedReceipt.getBoolean("closed"), snap.closed)
        assertEquals(expectedReceipt.getLong("locked"), snap.locked)
        assertEquals(expectedReceipt.getLong("refunded"), snap.refunded)
        assertEquals(expectedReceipt.getInt("signers"), paidWitness.signers)
        assertEquals(expectedReceipt.getInt("committee"), paidWitness.size)

        val paidSlots = bits(snap.paid)
        assertEquals(1, paidSlots.size)
        val paidNode = snap.plan.nodes[paidSlots.single()]
        assertEquals(recipient, paidNode.account.hex())
        assertEquals(amount, paidNode.weight)

        val expectedCreditId = "5144e8db6b36cb7f9f00878e59b4b6372c3bdcb9997fdf750836029bd7d244af"
        assertEquals(expectedCreditId, creditId(pin, planId, recipient))
        assertEquals(expectedCreditId, expectedReceipt.getString("matched_credit_id"))

        // Accept paid.cfw without any <planId>.cfj present in Journal
        val firstResult = reg1.acceptProof(order.orderId, paidBytes) as OrderImportResult.Accepted
        assertTrue(firstResult.firstCredit)
        assertEquals(expectedCreditId, firstResult.order.creditId)
        assertEquals(expectedReceipt.getLong("height"), firstResult.order.verifiedHeight)

        // Simulate process restart and re-import paid.cfw -> Duplicate with single credit_id
        val reg2 = OrderRegister(Journal(storeDir, key, ::syncTestDirectory))
        val replayResult = reg2.acceptProof(order.orderId, paidBytes) as OrderImportResult.Duplicate
        assertEquals(expectedCreditId, replayResult.order.creditId)
    }

    @Test fun orderRegisterIdempotentAcrossHeightIncreaseRestartAndFulfillment() {
        val vectors = vectorsJson()
        val v101 = vectors.getJSONObject("block101")
        val exp101 = v101.getJSONObject("expected")
        val pin = v101.getString("pin")
        val planId = exp101.getString("plan")
        val chain = exp101.getLong("chain")
        val credit0 = exp101.getJSONArray("credits").getJSONObject(0)
        val recipient = credit0.getString("account")
        val amount = credit0.getLong("amount")
        val expectedCreditId = credit0.getString("credit_id")

        val key = newKey()
        val storeDir = File(folder.root, "merchant-vectors")
        val reg1 = OrderRegister(Journal(storeDir, key, ::syncTestDirectory))
        val created = reg1.createOrder("ORDER-101", chain, planId, recipient, amount, 101L, pin)

        // Cannot fulfill before proof is verified
        assertEquals(
            "Verify a payout proof first",
            assertThrows(IllegalArgumentException::class.java) { reg1.markFulfilled(created.orderId) }.message
        )

        val b101 = vectorCfw("block101.cfw")
        val b103 = vectorCfw("block103.cfw")

        val accepted = reg1.acceptProof(created.orderId, b101) as OrderImportResult.Accepted
        assertTrue(accepted.firstCredit)
        assertEquals(expectedCreditId, accepted.order.creditId)
        assertEquals(101L, accepted.order.verifiedHeight)
        assertFalse(accepted.order.fulfilled)

        // Simulate restart -> higher-height proof block103.cfw returns Duplicate with single credit_id
        val reg2 = OrderRegister(Journal(storeDir, key, ::syncTestDirectory))
        val dup = reg2.acceptProof(created.orderId, b103) as OrderImportResult.Duplicate
        assertEquals(expectedCreditId, dup.order.creditId)
        assertEquals(101L, dup.order.verifiedHeight)
        assertFalse(dup.order.fulfilled)

        // Single fulfillment transition; repeat and post-restart attempts throw "Already fulfilled"
        val fulfilled = reg2.markFulfilled(created.orderId)
        assertTrue(fulfilled.fulfilled)
        assertNotNull(fulfilled.fulfilledAt)
        assertEquals(
            "Already fulfilled",
            assertThrows(IllegalArgumentException::class.java) { reg2.markFulfilled(created.orderId) }.message
        )

        val reg3 = OrderRegister(Journal(storeDir, key, ::syncTestDirectory))
        assertTrue(reg3.get(created.orderId)!!.fulfilled)
        assertEquals(
            "Already fulfilled",
            assertThrows(IllegalArgumentException::class.java) { reg3.markFulfilled(created.orderId) }.message
        )
        val afterFulfillReplay = reg3.acceptProof(created.orderId, b103) as OrderImportResult.Duplicate
        assertTrue(afterFulfillReplay.order.fulfilled)
        assertEquals(expectedCreditId, afterFulfillReplay.order.creditId)
    }

    @Test fun archiveSurvivesRestartAndBlocksReuseOfFulfilledPlanAndOrderId() {
        val demo = JSONObject(relayVector("demo.json").decodeToString())
        val preview = demo.getJSONObject("preview")
        val plan = preview.getString("plan")
        val key = newKey()
        val dir = folder.newFolder()
        fun open() = OrderRegister(Journal(dir, key, ::syncTestDirectory))
        fun add(reg: OrderRegister, id: String, pid: String) = reg.createOrder(
            id, preview.getLong("chain"), pid, preview.getString("recipient"),
            preview.getLong("amount"), 1, demo.getString("pin")
        )
        val reg = open()
        add(reg, "SOLD", plan)
        reg.acceptProof("SOLD", relayVector("paid.cfw"))
        reg.markFulfilled("SOLD")
        repeat(OrderRegister.MAX_ORDERS) { add(reg, "Q$it", it.toString(16).padStart(64, '0')) }
        val after = open()
        assertNull(after.get("SOLD"))
        assertEquals("Plan already fulfilled", assertThrows(IllegalArgumentException::class.java) {
            add(after, "OTHER", plan)
        }.message)
        assertEquals("Order ID already fulfilled", assertThrows(IllegalArgumentException::class.java) {
            add(after, "SOLD", "ff".repeat(32))
        }.message)
    }

    @Test fun rejectsOrderMismatchesAndCorruptedProofsLeavingOrderUnpaid() {
        val vectors = vectorsJson()
        val v101 = vectors.getJSONObject("block101")
        val exp101 = v101.getJSONObject("expected")
        val pin = v101.getString("pin")
        val planId = exp101.getString("plan")
        val chain = exp101.getLong("chain")
        val credit0 = exp101.getJSONArray("credits").getJSONObject(0)
        val recipient = credit0.getString("account")
        val amount = credit0.getLong("amount")
        val b101 = vectorCfw("block101.cfw")

        val reg = OrderRegister(Journal(File(folder.root, "negatives"), newKey(), ::syncTestDirectory))

        // Wrong recipient
        reg.createOrder("BAD-RECIP", chain, planId, "aa".repeat(32), amount, 101L, pin)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            reg.acceptProof("BAD-RECIP", b101)
        }.message!!.startsWith("Order mismatch"))
        assertNull(reg.get("BAD-RECIP")!!.creditId)

        // Wrong expected amount
        val regAmt = OrderRegister(Journal(File(folder.root, "neg-amt"), newKey(), ::syncTestDirectory))
        regAmt.createOrder("BAD-AMT", chain, planId, recipient, amount + 1L, 101L, pin)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            regAmt.acceptProof("BAD-AMT", b101)
        }.message!!.startsWith("Order mismatch"))
        assertNull(regAmt.get("BAD-AMT")!!.creditId)

        // Wrong plan ID
        val regPlan = OrderRegister(Journal(File(folder.root, "neg-plan"), newKey(), ::syncTestDirectory))
        regPlan.createOrder("BAD-PLAN", chain, "bb".repeat(32), recipient, amount, 101L, pin)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            regPlan.acceptProof("BAD-PLAN", b101)
        }.message!!.startsWith("Order mismatch"))
        assertNull(regPlan.get("BAD-PLAN")!!.creditId)

        // minHeight above proof height
        val regMin = OrderRegister(Journal(File(folder.root, "neg-min"), newKey(), ::syncTestDirectory))
        regMin.createOrder("BAD-MIN", chain, planId, recipient, amount, 102L, pin)
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            regMin.acceptProof("BAD-MIN", b101)
        }.message!!.startsWith("Order mismatch"))
        assertNull(regMin.get("BAD-MIN")!!.creditId)

        // Corrupted proof byte -> Invalid proof
        val regCorrupt = OrderRegister(Journal(File(folder.root, "neg-corrupt"), newKey(), ::syncTestDirectory))
        regCorrupt.createOrder("BAD-PROOF", chain, planId, recipient, amount, 101L, pin)
        val corrupted = b101.clone().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            regCorrupt.acceptProof("BAD-PROOF", corrupted)
        }.message!!.startsWith("Invalid proof"))
        assertNull(regCorrupt.get("BAD-PROOF")!!.creditId)

        // Wrong pin -> Invalid proof
        val regPin = OrderRegister(Journal(File(folder.root, "neg-pin"), newKey(), ::syncTestDirectory))
        regPin.createOrder("BAD-PIN", chain, planId, recipient, amount, 101L, "cc".repeat(32))
        assertTrue(assertThrows(IllegalArgumentException::class.java) {
            regPin.acceptProof("BAD-PIN", b101)
        }.message!!.startsWith("Invalid proof"))
        assertNull(regPin.get("BAD-PIN")!!.creditId)
    }
}
