package org.centrium.frontier

import android.graphics.Bitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.json.JSONException
import org.json.JSONObject

internal sealed interface QrPayload {
    val chain: Long

    data class Account(
        override val chain: Long,
        val account: String,
        val label: String? = null
    ) : QrPayload

    data class PaymentRequest(
        override val chain: Long,
        val account: String,
        val amount: Long,
        val orderId: String? = null,
        val planId: String? = null,
        val minHeight: Long? = null,
        val label: String? = null
    ) : QrPayload

    data class PlanInvite(
        override val chain: Long,
        val planId: String,
        val planHex: String,
        val sponsor: String? = null
    ) : QrPayload {
        val plan: Plan = decodePlanChecked(chain, planId, planHex, sponsor)
    }
}

internal data class QrMatrix(val width: Int, val height: Int, val pixels: BooleanArray) {
    operator fun get(x: Int, y: Int): Boolean = pixels[y * width + x]

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is QrMatrix) return false
        return width == other.width && height == other.height && pixels.contentEquals(other.pixels)
    }

    override fun hashCode(): Int = 31 * (31 * width + height) + pixels.contentHashCode()
}

private fun decodePlanChecked(chain: Long, planId: String, planHex: String, sponsor: String?): Plan {
    require(chain >= 0L) { "Wrong network" }
    val normalizedId = normalizeHex32(planId, "Tampered plan payload")
    val bytes = try {
        planHex.unhex()
    } catch (e: Exception) {
        throw IllegalArgumentException("Tampered plan payload", e)
    }
    require(bytes.size in 121..541 && bytes.copyOf(4).contentEquals("CFP1".ascii())) { "Tampered plan payload" }
    val plan = try {
        Plan.decode(bytes)
    } catch (e: IllegalArgumentException) {
        if (e.message == "Each account must be unique") {
            throw IllegalArgumentException("Duplicate participant address", e)
        }
        throw IllegalArgumentException("Tampered plan payload", e)
    }
    require(plan.chain == chain && plan.id.hex() == normalizedId) { "Tampered plan payload" }
    if (sponsor != null) {
        val normSponsor = normalizeHex32(sponsor, "Tampered plan payload")
        require(normSponsor == plan.nodes[0].account.hex()) { "Tampered plan payload" }
    }
    return plan
}

private fun normalizeHex32(value: String, errorMsg: String = "Unsupported code"): String {
    val trimmed = value.trim()
    val hex = try {
        trimmed.unhex(32).hex()
    } catch (e: Exception) {
        throw IllegalArgumentException(errorMsg, e)
    }
    require(hex.length == 64) { errorMsg }
    return hex
}

internal object QrCodec {
    const val MAX_BYTES = 4096
    private val orderIdPattern = Regex("[A-Za-z0-9_-]{1,80}")
    private val forbiddenKeys = setOf(
        "pin", "committeepin", "committee_pin", "rpc", "endpoint", "seed", "privatekey", "private_key"
    )
    private val pinKeys = setOf("pin", "committeepin", "committee_pin")

    fun encode(payload: QrPayload): String {
        val obj = JSONObject()
            .put("v", 1)
            .put("chain", payload.chain)
        when (payload) {
            is QrPayload.Account -> {
                val acc = normalizeHex32(payload.account)
                obj.put("type", "account").put("account", acc)
                payload.label?.let {
                    require(it.length <= 40 && it.none(Char::isISOControl)) { "Invalid label" }
                    obj.put("label", it)
                }
            }
            is QrPayload.PaymentRequest -> {
                val acc = normalizeHex32(payload.account)
                require(payload.amount in 1L..MAX_RESERVE) { "Check amount" }
                obj.put("type", "payment_request")
                    .put("account", acc)
                    .put("amount", payload.amount)
                payload.orderId?.let {
                    require(orderIdPattern.matches(it)) { "Invalid order ID" }
                    obj.put("order_id", it)
                }
                payload.planId?.let { obj.put("plan", normalizeHex32(it)) }
                payload.minHeight?.let {
                    require(it >= 1L) { "Invalid min height" }
                    obj.put("min_height", it)
                }
                payload.label?.let {
                    require(it.length <= 40 && it.none(Char::isISOControl)) { "Invalid label" }
                    obj.put("label", it)
                }
            }
            is QrPayload.PlanInvite -> {
                val plan = payload.plan
                val id = normalizeHex32(payload.planId, "Tampered plan payload")
                require(plan.id.hex() == id && plan.chain == payload.chain) { "Tampered plan payload" }
                obj.put("type", "plan_invite")
                    .put("plan_id", id)
                    .put("plan_hex", payload.planHex.trim().lowercase())
                payload.sponsor?.let { obj.put("sponsor", normalizeHex32(it, "Tampered plan payload")) }
            }
        }
        val text = obj.toString()
        require(text.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) { "QR payload too large" }
        return text
    }

    fun decode(raw: String, expectedChain: Long): QrPayload {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty() && trimmed.toByteArray(Charsets.UTF_8).size <= MAX_BYTES) { "Unsupported code" }
        val obj = try {
            JSONObject(trimmed)
        } catch (e: JSONException) {
            throw IllegalArgumentException("Unsupported code", e)
        }
        val typeRaw = obj.opt("type") as? String ?: throw IllegalArgumentException("Unsupported code")
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next().lowercase()
            if (k in forbiddenKeys) {
                if (typeRaw == "plan_invite" && k in pinKeys) {
                    throw IllegalArgumentException("Trusted pin must be exchanged separately")
                }
                throw IllegalArgumentException("Unsupported code")
            }
        }
        val vRaw = obj.opt("v")
        require((vRaw is Int || vRaw is Long) && (vRaw as Number).toLong() == 1L) { "Unsupported code" }
        val chainRaw = obj.opt("chain")
        require(chainRaw is Int || chainRaw is Long) { "Unsupported code" }
        val chain = (chainRaw as Number).toLong()
        require(chain >= 0L && chain == expectedChain) { "Wrong network" }

        return when (typeRaw) {
            "account" -> {
                val account = requireHex32Field(obj, "account")
                val label = optionalLabel(obj, "label")
                QrPayload.Account(chain, account, label)
            }
            "payment_request" -> {
                val account = requireHex32Field(obj, "account")
                val amountRaw = obj.opt("amount")
                require(amountRaw is Int || amountRaw is Long) { "Check amount" }
                val amount = (amountRaw as Number).toLong()
                require(amount in 1L..MAX_RESERVE) { "Check amount" }
                val orderId = if (!obj.has("order_id") || obj.isNull("order_id")) null else {
                    val v = obj.opt("order_id") as? String ?: throw IllegalArgumentException("Unsupported code")
                    require(orderIdPattern.matches(v)) { "Unsupported code" }
                    v
                }
                val planId = optionalHex32Field(obj, "plan")
                val minHeight = if (!obj.has("min_height") || obj.isNull("min_height")) null else {
                    val hRaw = obj.opt("min_height")
                    require(hRaw is Int || hRaw is Long) { "Unsupported code" }
                    (hRaw as Number).toLong().also { require(it >= 1L) { "Unsupported code" } }
                }
                val label = optionalLabel(obj, "label")
                QrPayload.PaymentRequest(chain, account, amount, orderId, planId, minHeight, label)
            }
            "plan_invite" -> {
                val planId = requireHex32Field(obj, "plan_id", "Tampered plan payload")
                val planHex = (obj.opt("plan_hex") as? String)?.trim()?.lowercase()
                    ?: throw IllegalArgumentException("Tampered plan payload")
                val sponsor = optionalHex32Field(obj, "sponsor", "Tampered plan payload")
                QrPayload.PlanInvite(chain, planId, planHex, sponsor)
            }
            else -> throw IllegalArgumentException("Unsupported code")
        }
    }

    fun validateParticipants(accounts: List<String>, sponsorAccount: String? = null): List<String> {
        val seen = HashSet<String>(accounts.size + 1)
        val sponsorNorm = sponsorAccount?.let { normalizeHex32(it, "Invalid sponsor account") }
        if (sponsorNorm != null) seen.add(sponsorNorm)
        return accounts.map { raw ->
            val hex = normalizeHex32(raw, "Invalid participant account")
            require(seen.add(hex)) { "Duplicate participant address" }
            hex
        }
    }

    fun validateInviteForWallet(invite: QrPayload.PlanInvite, localAccountHex: String): Int {
        val accountBytes = localAccountHex.unhex(32)
        return invite.plan.index(accountBytes)
    }

    fun renderMatrix(text: String, sizePx: Int = 256): QrMatrix {
        require(text.isNotEmpty() && sizePx in 32..2048)
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 1,
            EncodeHintType.CHARACTER_SET to "UTF-8"
        )
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val w = matrix.width
        val h = matrix.height
        val pixels = BooleanArray(w * h)
        for (y in 0 until h) {
            for (x in 0 until w) {
                pixels[y * w + x] = matrix.get(x, y)
            }
        }
        return QrMatrix(w, h, pixels)
    }

    fun decodeMatrix(matrix: QrMatrix): String? {
        val argb = IntArray(matrix.width * matrix.height) { idx ->
            if (matrix.pixels[idx]) 0xFF000000.toInt() else 0xFFFFFFFF.toInt()
        }
        return decodeRgba(argb, matrix.width, matrix.height)
    }

    fun decodeRgba(pixels: IntArray, width: Int, height: Int): String? {
        if (width <= 0 || height <= 0 || pixels.size < width * height) return null
        val source = RGBLuminanceSource(width, height, pixels)
        return decodeSource(source)
    }

    fun decodeYuv(luma: ByteArray, width: Int, height: Int, rowStride: Int = width): String? {
        if (width <= 0 || height <= 0 || rowStride < width || luma.size < rowStride * (height - 1) + width) {
            return null
        }
        val compact = if (rowStride == width) luma else ByteArray(width * height).also { out ->
            for (y in 0 until height) {
                System.arraycopy(luma, y * rowStride, out, y * width, width)
            }
        }
        val source = PlanarYUVLuminanceSource(compact, width, height, 0, 0, width, height, false)
        return decodeSource(source)
    }

    fun decodeBitmap(bitmap: Bitmap): String? {
        val w = bitmap.width
        val h = bitmap.height
        if (w <= 0 || h <= 0) return null
        val pixels = IntArray(w * h)
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        return decodeRgba(pixels, w, h)
    }

    private fun decodeSource(source: com.google.zxing.LuminanceSource): String? {
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8"
        )
        return try {
            QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)), hints).text
        } catch (_: Exception) {
            null
        }
    }

    private fun requireHex32Field(obj: JSONObject, key: String, errorMsg: String = "Unsupported code"): String {
        val value = obj.opt(key) as? String ?: throw IllegalArgumentException(errorMsg)
        return normalizeHex32(value, errorMsg)
    }

    private fun optionalHex32Field(obj: JSONObject, key: String, errorMsg: String = "Unsupported code"): String? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val value = obj.opt(key) as? String ?: throw IllegalArgumentException(errorMsg)
        return normalizeHex32(value, errorMsg)
    }

    private fun optionalLabel(obj: JSONObject, key: String): String? {
        if (!obj.has(key) || obj.isNull(key)) return null
        val value = obj.opt(key) as? String ?: throw IllegalArgumentException("Unsupported code")
        require(value.length <= 40 && value.none(Char::isISOControl)) { "Unsupported code" }
        return value
    }
}
