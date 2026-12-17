package org.centrium.frontier

import org.json.JSONArray
import org.json.JSONObject

internal enum class DeliveryState(val label: String, val category: String) {
    DELIVERY_UNCERTAIN("Delivery uncertain", "offline"),
    SAVED_ON_DEVICE("Saved on device", "offline"),
    TRANSFERRED("Transferred", "offline"),
    SUBMITTED("Submitted", "pending"),
    INCLUDED_AWAITING_PAYOUT("Included · Awaiting payout", "pending"),
    REPORTED_BY_NODE("Reported by node", "pending"),
    PAYOUT_VERIFIED("Payout verified", "settled"),
    CLOSED_WITHOUT_PAYOUT("Closed without payout", "settled")
}

internal enum class ActivityDirection { SENT, RECEIVED, SPONSOR }

internal data class ActivityItem(
    val id: String,
    val planId: String,
    val chain: Long,
    val direction: ActivityDirection,
    val amount: Long,
    val fee: Long?,
    val counterparty: String?,
    val orderId: String?,
    val txHashPrefix: String?,
    val height: Long?,
    val deadline: Long?,
    val timestamp: Long?,
    val state: DeliveryState,
    val verifiedByCfw1: Boolean,
    val creditId: String?,
    val refundAmount: Long?,
    val detail: String
) {
    fun toSafeJson(): JSONObject = JSONObject()
        .put("id", id)
        .put("planId", planId)
        .put("chain", chain)
        .put("direction", direction.name)
        .put("amount", amount)
        .put("fee", fee ?: JSONObject.NULL)
        .put("counterparty", counterparty ?: JSONObject.NULL)
        .put("orderId", orderId ?: JSONObject.NULL)
        .put("txHashPrefix", txHashPrefix?.take(12) ?: JSONObject.NULL)
        .put("height", height ?: JSONObject.NULL)
        .put("deadline", deadline ?: JSONObject.NULL)
        .put("timestamp", timestamp ?: JSONObject.NULL)
        .put("state", state.name)
        .put("verifiedByCfw1", verifiedByCfw1)
        .put("creditId", creditId ?: JSONObject.NULL)
        .put("refundAmount", refundAmount ?: JSONObject.NULL)
        .put("detail", detail)
}

internal data class ActivityMeta(
    val planId: String,
    val txHashPrefix: String? = null,
    val txKind: String? = null,
    val submittedAt: Long? = null,
    val txFee: Long? = null,
    val verifiedHeight: Long? = null,
    val verifiedAt: Long? = null,
    val verifiedPaidMask: Long = 0L
)

/**
 * Durable event projection (`activity.cfj`).
 * Never stores secrets, private keys, edge openings (`x`), `CFR1`, `CFM1`, `CFB1`, or raw RPC bodies.
 */
internal class ActivityStore(private val disk: Journal) {
    companion object {
        const val MAX_EVENTS = 256
    }

    fun recordSubmission(planId: String, kind: String, txHash: String, fee: Long, timestamp: Long = System.currentTimeMillis()) {
        val normPlan = planId.unhex(32).hex()
        val prefix = txHash.trim().take(12)
        disk.update("activity") { root ->
            val list = decodeMeta(root).toMutableList()
            val idx = list.indexOfFirst { it.planId == normPlan }
            val old = if (idx >= 0) list[idx] else ActivityMeta(normPlan)
            val updated = old.copy(
                txHashPrefix = prefix,
                txKind = kind.take(4),
                submittedAt = timestamp,
                txFee = fee
            )
            if (idx >= 0) list[idx] = updated else list.add(updated)
            pruneMeta(list)
            encodeMeta(root, list)
        }
    }

    fun recordVerifiedProof(
        planId: String,
        height: Long,
        paidMask: Int = 0,
        timestamp: Long = System.currentTimeMillis()
    ) {
        val normPlan = planId.unhex(32).hex()
        val mask = paidMask.toLong() and 0xFFFF_FFFFL
        disk.update("activity") { root ->
            val list = decodeMeta(root).toMutableList()
            val idx = list.indexOfFirst { it.planId == normPlan }
            val old = if (idx >= 0) list[idx] else ActivityMeta(normPlan)
            val updated = if (height >= (old.verifiedHeight ?: -1L)) {
                old.copy(
                    verifiedHeight = height,
                    verifiedAt = if (mask != 0L) (old.verifiedAt ?: timestamp) else old.verifiedAt,
                    verifiedPaidMask = old.verifiedPaidMask or mask
                )
            } else {
                old
            }
            if (idx >= 0) list[idx] = updated else list.add(updated)
            pruneMeta(list)
            encodeMeta(root, list)
        }
    }

    fun readMetaMap(): Map<String, ActivityMeta> = decodeMeta(disk.read("activity")).associateBy { it.planId }

    fun project(
        plans: List<Pair<String, JSONObject>>,
        pendingPlanId: String?,
        orders: List<OrderRecord>,
        account: ByteArray,
        chain: Long,
        pin: String?,
        fee: Long,
        metaMap: Map<String, ActivityMeta> = readMetaMap()
    ): List<ActivityItem> {
        val items = mutableListOf<ActivityItem>()
        val seenOrderIds = HashSet<String>()
        val ordersByPlan = orders.associateBy { it.planId }

        val myAccountHex = account.hex()
        for ((id, rec) in plans) {
            val snap = rec.snapshot(id, chain)
            val plan = snap.plan
            val me = plan.index(account)
            val hasIn = rec.has("in")
            val hasOut = rec.has("out")
            val hasAck = rec.has("receipt")
            val to = if (hasOut) rec.optInt("to", -1) else -1
            val isPending = pendingPlanId == id
            val order = ordersByPlan[id]
            if (order != null) seenOrderIds.add(order.orderId)
            val meta = metaMap[id]
            val orderVerifiedForMe = order?.creditId != null && order.recipient == myAccountHex
            val metaPaidForMe = ((meta?.verifiedPaidMask ?: 0L) and (1L shl me)) != 0L &&
                snap.height <= (meta?.verifiedHeight ?: -1L)
            val selfVerifiedByCfw1 = (pin != null) || orderVerifiedForMe || metaPaidForMe

            val targetOrderVerified = to in 0 until plan.n &&
                order?.creditId != null && order.recipient == plan.nodes[to].account.hex()
            val targetMetaPaid = to in 0 until plan.n &&
                ((meta?.verifiedPaidMask ?: 0L) and (1L shl to)) != 0L &&
                snap.height <= (meta?.verifiedHeight ?: -1L)
            val targetVerifiedByCfw1 = (pin != null) || targetOrderVerified || targetMetaPaid

            val hasActivity = hasIn || hasOut || isPending || snap.closed ||
                (snap.paid and bit(me) != 0) || (snap.terminal and bit(me) != 0) ||
                (me == 0) || (order != null)
            if (!hasActivity) continue

            val direction = when {
                hasOut -> ActivityDirection.SENT
                me == 0 -> ActivityDirection.SPONSOR
                else -> ActivityDirection.RECEIVED
            }
            val amount = when {
                hasOut && to in 0 until plan.n -> plan.nodes[to].weight
                me == 0 -> plan.reserve
                else -> plan.nodes[me].weight
            }
            val counterparty = when {
                hasOut && to in 0 until plan.n -> plan.nodes[to].account.hex()
                me > 0 -> plan.nodes[0].account.hex()
                else -> plan.nodes.getOrNull(1)?.account?.hex()
            }

            val (state, verifiedByCfw1) = when {
                orderVerifiedForMe -> DeliveryState.PAYOUT_VERIFIED to true
                (snap.paid and bit(me) != 0) ->
                    (if (selfVerifiedByCfw1) DeliveryState.PAYOUT_VERIFIED else DeliveryState.REPORTED_BY_NODE) to selfVerifiedByCfw1
                hasOut && to in 0 until plan.n && (snap.paid and bit(to) != 0) ->
                    (if (targetVerifiedByCfw1) DeliveryState.PAYOUT_VERIFIED else DeliveryState.REPORTED_BY_NODE) to targetVerifiedByCfw1
                snap.closed -> DeliveryState.CLOSED_WITHOUT_PAYOUT to (pin != null)
                isPending -> DeliveryState.SUBMITTED to false
                (snap.terminal and bit(me) != 0) || (snap.edges[me] != 0) ->
                    DeliveryState.INCLUDED_AWAITING_PAYOUT to false
                hasOut && !hasAck -> DeliveryState.DELIVERY_UNCERTAIN to false
                hasOut && hasAck -> DeliveryState.TRANSFERRED to false
                hasIn -> DeliveryState.SAVED_ON_DEVICE to false
                else -> DeliveryState.INCLUDED_AWAITING_PAYOUT to false
            }

            // Never substitute last sync time when an event's real timestamp is missing.
            val eventTimestamp = when {
                order?.fulfilledAt != null -> order.fulfilledAt
                meta?.verifiedAt != null && state == DeliveryState.PAYOUT_VERIFIED -> meta.verifiedAt
                hasAck && rec.has("ackAt") -> rec.getLong("ackAt")
                hasOut && rec.has("outAt") -> rec.getLong("outAt")
                hasIn && rec.has("inAt") -> rec.getLong("inAt")
                meta?.submittedAt != null -> meta.submittedAt
                else -> null
            }

            val detail = when (state) {
                DeliveryState.DELIVERY_UNCERTAIN -> "Outbound BLE packet saved · retry same recipient"
                DeliveryState.SAVED_ON_DEVICE -> "Path saved on device · awaiting L1 network settlement"
                DeliveryState.TRANSFERRED -> "BLE ACK verified · awaiting L1 network settlement"
                DeliveryState.SUBMITTED -> "Submitted to L1 · awaiting block confirmation"
                DeliveryState.INCLUDED_AWAITING_PAYOUT ->
                    if (me == 0 && !hasOut) "Escrow active · awaiting BLE transfer"
                    else "Included on L1 · awaiting final payout"
                DeliveryState.REPORTED_BY_NODE -> "Reported by RPC node · verify a CFW1 receipt"
                DeliveryState.PAYOUT_VERIFIED -> "Verified by CFW1 proof at block ${order?.verifiedHeight ?: snap.height}"
                DeliveryState.CLOSED_WITHOUT_PAYOUT ->
                    if (me == 0) "Plan closed · ${snap.refunded.crx()} CRX refunded"
                    else "Plan closed at block ${plan.deadline} without payout"
            }

            val computedCreditId = order?.takeIf { it.recipient == myAccountHex }?.creditId ?: if (
                pin != null && (snap.paid and bit(me) != 0)
            ) creditId(pin, id, myAccountHex) else null

            items += ActivityItem(
                id = "plan:$id",
                planId = id,
                chain = chain,
                direction = direction,
                amount = amount,
                fee = meta?.txFee ?: if (isPending || hasOut || me == 0) fee else null,
                counterparty = counterparty,
                orderId = order?.orderId,
                txHashPrefix = meta?.txHashPrefix,
                height = if (orderVerifiedForMe) (order?.verifiedHeight ?: snap.height) else snap.height,
                deadline = plan.deadline,
                timestamp = eventTimestamp,
                state = state,
                verifiedByCfw1 = verifiedByCfw1,
                creditId = computedCreditId,
                refundAmount = if (snap.closed) snap.refunded else null,
                detail = detail
            )
        }

        for (order in orders) {
            if (order.orderId in seenOrderIds) continue
            val verified = order.creditId != null
            items += ActivityItem(
                id = "order:${order.orderId}",
                planId = order.planId,
                chain = order.chain,
                direction = ActivityDirection.RECEIVED,
                amount = order.expectedAmount,
                fee = null,
                counterparty = order.recipient,
                orderId = order.orderId,
                txHashPrefix = null,
                height = order.verifiedHeight,
                deadline = null,
                timestamp = order.fulfilledAt ?: order.createdAt,
                state = if (verified) DeliveryState.PAYOUT_VERIFIED else DeliveryState.SAVED_ON_DEVICE,
                verifiedByCfw1 = verified,
                creditId = order.creditId,
                refundAmount = null,
                detail = when {
                    order.fulfilled -> "Order ${order.orderId} fulfilled"
                    verified -> "Order ${order.orderId} verified at block ${order.verifiedHeight}"
                    else -> "Order ${order.orderId} awaiting CFW1 receipt"
                }
            )
        }

        return items.sortedWith(
            compareByDescending<ActivityItem> { it.timestamp ?: 0L }
                .thenByDescending { it.height ?: 0L }
                .thenBy { it.id }
        )
    }

    private fun pruneMeta(list: MutableList<ActivityMeta>) {
        while (list.size > MAX_EVENTS) {
            val idx = list.indices.minByOrNull { list[it].submittedAt ?: list[it].verifiedAt ?: 0L } ?: 0
            list.removeAt(idx)
        }
    }

    private fun decodeMeta(root: JSONObject?): List<ActivityMeta> {
        if (root == null || !root.has("items")) return emptyList()
        val arr = root.getJSONArray("items")
        return List(arr.length()) { idx ->
            val o = arr.getJSONObject(idx)
            ActivityMeta(
                planId = o.getString("planId"),
                txHashPrefix = if (!o.has("txHashPrefix") || o.isNull("txHashPrefix")) null else o.getString("txHashPrefix").take(12),
                txKind = if (!o.has("txKind") || o.isNull("txKind")) null else o.getString("txKind"),
                submittedAt = if (!o.has("submittedAt") || o.isNull("submittedAt")) null else o.getLong("submittedAt"),
                txFee = if (!o.has("txFee") || o.isNull("txFee")) null else o.getLong("txFee"),
                verifiedHeight = if (!o.has("verifiedHeight") || o.isNull("verifiedHeight")) null else o.getLong("verifiedHeight"),
                verifiedAt = if (!o.has("verifiedAt") || o.isNull("verifiedAt")) null else o.getLong("verifiedAt"),
                verifiedPaidMask = o.optLong("verifiedPaidMask", 0L)
            )
        }
    }

    private fun encodeMeta(root: JSONObject, list: List<ActivityMeta>) {
        val arr = JSONArray()
        for (m in list) {
            arr.put(
                JSONObject()
                    .put("planId", m.planId)
                    .put("txHashPrefix", m.txHashPrefix?.take(12) ?: JSONObject.NULL)
                    .put("txKind", m.txKind ?: JSONObject.NULL)
                    .put("submittedAt", m.submittedAt ?: JSONObject.NULL)
                    .put("txFee", m.txFee ?: JSONObject.NULL)
                    .put("verifiedHeight", m.verifiedHeight ?: JSONObject.NULL)
                    .put("verifiedAt", m.verifiedAt ?: JSONObject.NULL)
                    .put("verifiedPaidMask", m.verifiedPaidMask)
            )
        }
        root.put("items", arr)
    }
}
