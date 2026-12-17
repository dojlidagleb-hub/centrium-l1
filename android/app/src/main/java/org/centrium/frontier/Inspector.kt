package org.centrium.frontier

import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.time.Instant
import java.util.Locale
import javax.crypto.AEADBadTagException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal data class Event(val seq: Long, val at: String, val millis: Long, val stage: String, val detail: String)

/** Process-lifetime diagnostic ring. No raw proofs, addresses, RPC bodies or exception messages. */
internal object Inspector {
    private val start = System.nanoTime()
    private val history = MutableStateFlow<List<Event>>(emptyList())
    val events = history.asStateFlow()
    private var sequence = 0L

    private val longHex = Regex("[0-9a-fA-F]{32,}")

    internal fun sanitize(text: String, maxLen: Int = 200): String {
        val cleaned = buildString(text.length.coerceAtMost(maxLen)) {
            for (ch in text) {
                append(if (ch.isISOControl()) ' ' else ch)
            }
        }.replace(longHex, "<redacted>").trim()
        return if (cleaned.length <= maxLen) cleaned else cleaned.take(maxLen)
    }

    @Synchronized fun log(stage: String, detail: String) {
        val elapsed = (System.nanoTime() - start) / 1_000_000L
        val e = Event(++sequence, Instant.now().toString(), elapsed, sanitize(stage, 24), sanitize(detail, 240))
        history.value = (history.value + e).takeLast(512)
    }

    @Synchronized fun clear() { history.value = emptyList() }

    fun export(): String = buildString {
        appendLine("Centrium Frontier v1 | UTC | elapsed ms | event | detail")
        for (e in history.value) appendLine("${e.seq}\t${e.at}\t${e.millis}\t${e.stage}\t${e.detail}")
    }

    fun error(stage: String, e: Exception) {
        val code = if (e is RpcFailure) " ${e.method} ${e.code}" else ""
        log("ERROR", "$stage · ${e.javaClass.simpleName}$code")
    }
}

internal fun Throwable.display(): String = when (this) {
    is RpcFailure -> when (code) {
        -32000 -> "The node rejected this transaction. Check the nonce, funds, deadline and any existing plan."
        -32012 -> "The server could not verify hardware attestation."
        else -> "$method · RPC $code"
    }
    is AEADBadTagException -> "Encrypted journal authentication failed"
    is ConnectException, is UnknownHostException, is SocketTimeoutException -> "Check the RPC address and network connection"
    is SecurityException -> "Check Bluetooth and file permissions"
    is NumberFormatException -> "Check the number and decimal point"
    is IllegalArgumentException, is IllegalStateException -> message?.takeIf {
        stackTrace.firstOrNull()?.className?.startsWith("org.centrium.frontier.") == true && it.none(Char::isISOControl)
    }?.let { Inspector.sanitize(it, 160) } ?: "Check the supplied details"
    else -> "Could not finish · ${javaClass.simpleName}"
}

internal fun Long.crx(): String {
    require(this >= 0)
    val part = String.format(Locale.ROOT, "%09d", this % UNIT).trimEnd('0')
    return (this / UNIT).toString() + if (part.isEmpty()) "" else ".$part"
}

internal fun String.amount(): Long {
    val v = trim().replace(',', '.')
    require(v.matches(Regex("[0-9]{1,4}([.][0-9]{1,9})?"))) { "Use up to nine decimal places" }
    return v.toBigDecimal().movePointRight(9).longValueExact()
}
