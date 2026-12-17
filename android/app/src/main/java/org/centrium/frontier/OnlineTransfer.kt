package org.centrium.frontier

import org.json.JSONArray
import org.json.JSONObject

internal fun ByteArray.transactionHash() = ("CRX-TX".ascii() + this).sha256().hex()

internal fun String.onlineAmount(): Long {
    val raw = trim().replace(',', '.')
    require(raw.matches(Regex("[0-9]{1,10}([.][0-9]{1,9})?"))) { "Use up to nine decimal places" }
    val amount = try { raw.toBigDecimal().movePointRight(9).longValueExact() }
    catch (_: ArithmeticException) { throw IllegalArgumentException("Amount too large") }
    require(amount > 0) { "Enter a positive amount" }
    return amount
}

internal data class HeldTransfer(val id: String, val to: String, val amount: Long, val release: Long) {
    init { require(amount > 0 && release > 0) }

    fun json(): JSONObject = JSONObject().put("id", id).put("to", to)
        .put("amount", amount).put("release_h", release)

    companion object {
        fun fromJson(obj: JSONObject) = HeldTransfer(
            obj.getString("id").unhex(32).hex(), obj.getString("to").unhex(32).hex(),
            obj.getLong("amount"), obj.getLong("release_h")
        )
    }
}

internal data class OnlineRecord(
    val hash: String, val to: String, val amount: Long, val fee: Long, val created: Long,
    val cancelId: String?, val height: Long? = null, val status: String = "Awaiting inclusion"
) {
    val kind get() = if (cancelId == null) "Transfer" else "CancelPending"
    val pendingId get() = cancelId ?: ("CRX-PEND".ascii() + hash.unhex(32)).sha256().hex()

    fun json(): JSONObject = JSONObject().put("hash", hash).put("to", to).put("amount", amount)
        .put("fee", fee).put("created", created).put("cancelId", cancelId).put("height", height)
        .put("status", status)

    companion object {
        fun read(obj: JSONObject) = OnlineRecord(
            obj.getString("hash"), obj.getString("to"), obj.getLong("amount"), obj.getLong("fee"),
            obj.getLong("created"), obj.optString("cancelId").ifEmpty { null },
            obj.optLong("height").takeIf { it > 0 }, obj.getString("status")
        )
    }
}

internal fun heldTransfers(settings: JSONObject): List<HeldTransfer> {
    val rows = settings.optJSONArray("held") ?: return emptyList()
    return List(rows.length()) { HeldTransfer.fromJson(rows.getJSONObject(it)) }
}

internal fun onlineRecords(settings: JSONObject): List<OnlineRecord> {
    val current = settings.optJSONObject("pending")?.optJSONObject("online")
    val rows = settings.optJSONArray("online") ?: JSONArray()
    return listOfNotNull(current?.let(OnlineRecord::read)) +
        List(rows.length()) { OnlineRecord.read(rows.getJSONObject(it)) }
}

// Keep the local activity preview bounded. Pending funds are tracked independently.
internal fun recordOnline(settings: JSONObject, result: OnlineRecord) {
    val previous = onlineRecords(settings).filterNot { it.hash == result.hash }.take(99)
    settings.put("online", JSONArray((listOf(result) + previous).map { it.json() }))
}
