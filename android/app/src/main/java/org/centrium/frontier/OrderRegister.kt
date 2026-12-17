package org.centrium.frontier

import org.json.JSONArray
import org.json.JSONObject

internal data class OrderRecord(
    val orderId: String,
    val chain: Long,
    val planId: String,
    val recipient: String,
    val expectedAmount: Long,
    val minHeight: Long,
    val pin: String,
    val creditId: String? = null,
    val verifiedHeight: Long? = null,
    val verifiedBlock: String? = null,
    val fulfilled: Boolean = false,
    val fulfilledAt: Long? = null,
    val createdAt: Long
)

internal sealed interface OrderImportResult {
    val order: OrderRecord

    data class Accepted(override val order: OrderRecord, val firstCredit: Boolean) : OrderImportResult
    data class Duplicate(override val order: OrderRecord) : OrderImportResult
}

/**
 * Encrypted local merchant checkout register (`orders.cfj`).
 * Enforces single `credit_id` per plan/recipient across block replays and process restarts.
 */
internal class OrderRegister(private val disk: Journal) {
    companion object {
        const val MAX_ORDERS = 150
        private val orderIdPattern = Regex("[A-Za-z0-9_-]{1,80}")
    }

    fun list(): List<OrderRecord> = decodeAll(disk.read("orders")).sortedWith(
        compareByDescending<OrderRecord> { it.createdAt }.thenBy { it.orderId }
    )

    fun get(orderId: String): OrderRecord? = list().firstOrNull { it.orderId == orderId }

    fun createOrder(
        orderId: String,
        chain: Long,
        planId: String,
        recipient: String,
        expectedAmount: Long,
        minHeight: Long,
        pin: String
    ): OrderRecord {
        val cleanId = orderId.trim()
        require(orderIdPattern.matches(cleanId)) { "Order ID must be 1–80 letters, digits, _ or -" }
        require(chain >= 0L) { "Wrong network" }
        val normPlan = planId.unhex(32).hex()
        val normRecipient = recipient.unhex(32).hex()
        require(expectedAmount in 1L..MAX_RESERVE) { "Check amount" }
        require(minHeight >= 1L) { "Minimum height must be at least 1" }
        val normPin = pin.unhex(32).hex()

        return disk.update("orders") { root ->
            val current = decodeAll(root).toMutableList()
            require(current.none { it.orderId == cleanId }) { "Order ID already exists" }
            require(current.none { it.planId == normPlan }) { "An order already exists for this plan" }
            require(disk.read(orderKey(cleanId)) == null) { "Order ID already fulfilled" }
            require(disk.read("retired-plan-$normPlan") == null) { "Plan already fulfilled" }
            archiveIfFull(current)
            val created = OrderRecord(
                orderId = cleanId,
                chain = chain,
                planId = normPlan,
                recipient = normRecipient,
                expectedAmount = expectedAmount,
                minHeight = minHeight,
                pin = normPin,
                createdAt = System.currentTimeMillis()
            )
            current.add(created)
            encodeAll(root, current)
            created
        }
    }

    fun acceptProof(orderId: String, rawCfw: ByteArray): OrderImportResult {
        val existing = get(orderId) ?: throw IllegalArgumentException("Order not found")
        val witness = try {
            Witness.verify(rawCfw, existing.pin, existing.planId, existing.chain)
        } catch (e: IllegalArgumentException) {
            val msg = e.message.orEmpty()
            if (msg == "Receipt for another plan" || msg == "Wrong network") {
                throw IllegalArgumentException("Order mismatch · $msg", e)
            }
            throw IllegalArgumentException("Invalid proof · ${msg.ifEmpty { "CFW1 check failed" }}", e)
        } catch (e: RuntimeException) {
            throw IllegalArgumentException("Invalid proof · ${e.javaClass.simpleName}", e)
        }

        val snap = witness.snapshot
        require(snap.height >= existing.minHeight) {
            "Order mismatch · block ${snap.height} is below minimum ${existing.minHeight}"
        }
        val slot = snap.plan.nodes.indexOfFirst { it.account.hex() == existing.recipient }
        require(slot >= 0) { "Order mismatch · recipient is not in this plan" }
        require(snap.plan.nodes[slot].weight == existing.expectedAmount) {
            "Order mismatch · expected ${existing.expectedAmount.crx()} CRX"
        }
        require(snap.paid and bit(slot) != 0) {
            "Order mismatch · payout is not finalized in this proof"
        }

        val cid = creditId(existing.pin, existing.planId, existing.recipient)
        return disk.update("orders") { root ->
            val current = decodeAll(root).toMutableList()
            val index = current.indexOfFirst { it.orderId == orderId }
            require(index >= 0) { "Order not found" }
            val order = current[index]
            val conflicting = current.firstOrNull { it.orderId != orderId && it.creditId == cid }
            require(conflicting == null) { "Duplicate credit ID across orders" }
            if (order.creditId != null) {
                require(order.creditId == cid) { "Order credit ID mismatch" }
                return@update OrderImportResult.Duplicate(order)
            }
            val updated = order.copy(
                creditId = cid,
                verifiedHeight = snap.height,
                verifiedBlock = witness.block
            )
            current[index] = updated
            encodeAll(root, current)
            OrderImportResult.Accepted(updated, firstCredit = true)
        }
    }

    fun markFulfilled(orderId: String): OrderRecord = disk.update("orders") { root ->
        val current = decodeAll(root).toMutableList()
        val index = current.indexOfFirst { it.orderId == orderId }
        require(index >= 0) { "Order not found" }
        val order = current[index]
        require(order.creditId != null) { "Verify a payout proof first" }
        require(!order.fulfilled) { "Already fulfilled" }
        val updated = order.copy(fulfilled = true, fulfilledAt = System.currentTimeMillis())
        current[index] = updated
        encodeAll(root, current)
        updated
    }

    private fun orderKey(id: String) = "retired-order-${id.ascii().sha256().hex()}"

    // Journal updates share a reentrant lock. Persist both markers before removing
    // the active entry. After a crash the same archive writes are safe to repeat.
    private fun archiveIfFull(records: MutableList<OrderRecord>) {
        while (records.size >= MAX_ORDERS) {
            val victim = records.filter { it.fulfilled }.minByOrNull { it.createdAt }
                ?: throw IllegalStateException("Order register full")
            val credit = requireNotNull(victim.creditId)
            for (name in listOf("retired-plan-${victim.planId}", orderKey(victim.orderId))) {
                disk.update(name) { archive ->
                    require(archive.length() == 0 || archive.getString("creditId") == credit)
                    encodeAll(archive, listOf(victim))
                    archive.put("creditId", credit)
                }
            }
            records.remove(victim)
        }
    }

    private fun decodeAll(root: JSONObject?): List<OrderRecord> {
        if (root == null || !root.has("items")) return emptyList()
        val arr = root.getJSONArray("items")
        return List(arr.length()) { idx ->
            val o = arr.getJSONObject(idx)
            OrderRecord(
                orderId = o.getString("orderId"),
                chain = o.getLong("chain"),
                planId = o.getString("planId"),
                recipient = o.getString("recipient"),
                expectedAmount = o.getLong("expectedAmount"),
                minHeight = o.getLong("minHeight"),
                pin = o.getString("pin"),
                creditId = if (o.isNull("creditId")) null else o.getString("creditId"),
                verifiedHeight = if (o.isNull("verifiedHeight")) null else o.getLong("verifiedHeight"),
                verifiedBlock = if (o.isNull("verifiedBlock")) null else o.getString("verifiedBlock"),
                fulfilled = o.optBoolean("fulfilled", false),
                fulfilledAt = if (!o.has("fulfilledAt") || o.isNull("fulfilledAt")) null else o.getLong("fulfilledAt"),
                createdAt = o.getLong("createdAt")
            )
        }
    }

    private fun encodeAll(root: JSONObject, records: List<OrderRecord>) {
        val arr = JSONArray()
        for (r in records) {
            arr.put(
                JSONObject()
                    .put("orderId", r.orderId)
                    .put("chain", r.chain)
                    .put("planId", r.planId)
                    .put("recipient", r.recipient)
                    .put("expectedAmount", r.expectedAmount)
                    .put("minHeight", r.minHeight)
                    .put("pin", r.pin)
                    .put("creditId", r.creditId ?: JSONObject.NULL)
                    .put("verifiedHeight", r.verifiedHeight ?: JSONObject.NULL)
                    .put("verifiedBlock", r.verifiedBlock ?: JSONObject.NULL)
                    .put("fulfilled", r.fulfilled)
                    .put("fulfilledAt", r.fulfilledAt ?: JSONObject.NULL)
                    .put("createdAt", r.createdAt)
            )
        }
        root.put("items", arr)
    }
}
