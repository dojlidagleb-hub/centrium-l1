package org.centrium.frontier

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

internal fun String.ascii() = toByteArray(Charsets.US_ASCII)
private const val HEX = "0123456789abcdef"

internal fun ByteArray.hex(): String = buildString(size * 2) {
    for (b in this@hex) {
        append(HEX[(b.toInt() ushr 4) and 15])
        append(HEX[b.toInt() and 15])
    }
}

internal fun String.unhex(size: Int? = null): ByteArray {
    val v = trim().removePrefix("0x")
    require(v.length % 2 == 0 && (size == null || v.length == 2 * size)) { "Invalid hex length" }
    require(v.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) { "Invalid hex character" }
    return ByteArray(v.length / 2) { i ->
        (v[i * 2].digitToInt(16) * 16 + v[i * 2 + 1].digitToInt(16)).toByte()
    }
}

internal fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)
internal fun ByteArray.sha512(): ByteArray = MessageDigest.getInstance("SHA-512").digest(this)
internal fun randomBytes(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }
internal fun u8(n: Int): ByteArray {
    require(n in 0..255)
    return byteArrayOf(n.toByte())
}

internal fun be16(n: Int): ByteArray {
    require(n in 0..65535)
    return byteArrayOf((n ushr 8).toByte(), n.toByte())
}

internal fun be64(n: Long): ByteArray = ByteBuffer.allocate(8).putLong(n).array()
internal fun le64(n: Long): ByteArray = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(n).array()
internal fun le32(n: Int): ByteArray = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array()
internal fun ByteBuffer.bytes(n: Int): ByteArray {
    require(n in 0..remaining()) { "Truncated packet" }
    return ByteArray(n).also { get(it) }
}

internal fun ByteBuffer.u8() = get().toInt() and 255
internal fun ByteBuffer.u16() = short.toInt() and 65535
internal fun ByteArray.reader(tag: String): ByteBuffer = ByteBuffer.wrap(this).also {
    require(it.bytes(4).contentEquals(tag.ascii())) { "Expected $tag" }
}

/** Android Keystore signs DER, the wire always carries two 32-byte low-S scalars. */
internal object P256 {
    private val order = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val half = order.shiftRight(1)
    private val field = BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16)
    private val b = BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16)
    private val prefix = "3059301306072a8648ce3d020106082a8648ce3d030107034200".unhex()

    fun point(spki: ByteArray): ByteArray {
        require(spki.size == prefix.size + 65 && spki.copyOf(prefix.size).contentEquals(prefix))
        val pk = spki.copyOfRange(prefix.size, spki.size)
        checkPoint(pk)
        return pk
    }

    private fun checkPoint(pk: ByteArray) {
        require(pk.size == 65 && pk[0].toInt() == 4) { "Invalid P-256 encoding" }
        val x = BigInteger(1, pk.copyOfRange(1, 33))
        val y = BigInteger(1, pk.copyOfRange(33, 65))
        require(x < field && y < field && (x.pow(3) - x * BigInteger.valueOf(3) + b - y.pow(2)).mod(field).signum() == 0) {
            "Point is outside P-256"
        }
    }

    private fun fixed(n: BigInteger): ByteArray {
        require(n.signum() > 0 && n < order)
        val v = n.toByteArray()
        return if (v.size > 32) v.copyOfRange(1, 33) else ByteArray(32 - v.size) + v
    }

    fun compact(der: ByteArray): ByteArray {
        require(der.size in 8..72)
        val input = ByteBuffer.wrap(der)
        require(input.u8() == 0x30 && input.u8() == input.remaining())
        fun number(): BigInteger {
            require(input.u8() == 2)
            val len = input.u8()
            require(len in 1..33)
            val v = input.bytes(len)
            val n = BigInteger(v)
            require(n.signum() > 0 && n < order && n.toByteArray().contentEquals(v))
            return n
        }
        val r = number()
        val s = number()
        require(!input.hasRemaining())
        return fixed(r) + fixed(if (s > half) order - s else s)
    }

    fun verify(pk: ByteArray, body: ByteArray, sig: ByteArray) {
        checkPoint(pk)
        require(sig.size == 64) { "Invalid signature length" }
        val r = BigInteger(1, sig.copyOfRange(0, 32))
        val s = BigInteger(1, sig.copyOfRange(32, 64))
        require(r.signum() > 0 && r < order && s.signum() > 0 && s <= half) { "Signature must use low-S" }
        fun int(n: BigInteger) = n.toByteArray().let { byteArrayOf(2, it.size.toByte()) + it }
        val seq = int(r) + int(s)
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(prefix + pk))
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pub)
        verifier.update(body)
        require(verifier.verify(byteArrayOf(0x30, seq.size.toByte()) + seq)) { "Invalid P-256 signature" }
    }

    fun body(pk: ByteArray, signed: ByteArray): ByteArray {
        require(signed.size >= 64)
        val body = signed.copyOf(signed.size - 64)
        verify(pk, body, signed.copyOfRange(body.size, signed.size))
        return body
    }
}

internal interface Device {
    val point: ByteArray
    fun sign(body: ByteArray): ByteArray
    fun hmac(body: ByteArray): ByteArray
}

internal fun Device.packet(body: ByteArray): ByteArray {
    val sig = sign(body)
    P256.verify(point, body, sig)
    return body + sig
}
