package org.centrium.frontier

import java.nio.ByteBuffer
import java.util.zip.CRC32

internal object Packets {
    const val INVOICE = 117
    const val ACK = 100
    const val HEADER = 8
    val PAYMENT = 154..474

    /** UUIDv8 discovery filter in network byte order. Anyone knowing the plan can derive it. */
    fun service(id: ByteArray, target: Int): java.util.UUID {
        require(id.size == 32 && target in 1..11)
        val digest = ("CFU1".ascii() + id + u8(target)).sha256()
        digest[6] = ((digest[6].toInt() and 15) or 128).toByte()
        digest[8] = ((digest[8].toInt() and 63) or 128).toByte()
        val r = ByteBuffer.wrap(digest)
        return java.util.UUID(r.long, r.long)
    }

    fun invoiceBody(book: Book, target: Int, challenge: ByteArray): ByteArray {
        require(book.ready && target in 1 until book.plan.n && challenge.size == 16)
        return "CFI1".ascii() + book.plan.id + u8(target) + challenge
    }

    fun invoice(book: Book, target: Int, device: Device): ByteArray {
        require(book.row(target).point.contentEquals(device.point))
        return device.packet(invoiceBody(book, target, randomBytes(16)))
    }

    fun verifyInvoice(book: Book, target: Int, request: ByteArray): ByteArray {
        require(request.size == INVOICE)
        val challenge = request.copyOfRange(37, 53)
        val body = invoiceBody(book, target, challenge)
        require(P256.body(book.row(target).point, request).contentEquals(body)) { "Request mismatch" }
        return challenge
    }

    fun paymentBody(challenge: ByteArray, route: Route) = "CFM1".ascii() + challenge + route.encode()

    fun payment(book: Book, request: ByteArray, route: Route, device: Device): ByteArray {
        route.verify(book)
        val challenge = verifyInvoice(book, route.target, request)
        require(book.row(route.sender).point.contentEquals(device.point))
        return device.packet(paymentBody(challenge, route))
    }

    fun verifyPayment(book: Book, target: Int, request: ByteArray, packet: ByteArray): Route {
        require(packet.size in PAYMENT) { "Invalid CFM1 length" }
        val expected = verifyInvoice(book, target, request)
        val r = packet.reader("CFM1")
        require(r.bytes(16).contentEquals(expected)) { "Challenge mismatch" }
        val route = Route.decode(r.bytes(r.remaining() - 64))
        require(route.target == target) { "Wrong recipient" }
        route.verify(book)
        P256.body(book.row(route.sender).point, packet)
        return route
    }

    fun ackBody(packet: ByteArray) = "CFA1".ascii() + packet.sha256()

    fun verifyAck(book: Book, target: Int, packet: ByteArray, ack: ByteArray) {
        require(book.ready && target in 1 until book.plan.n && ack.size == ACK)
        require(P256.body(book.row(target).point, ack).contentEquals(ackBody(packet))) { "ACK mismatch" }
    }

    fun capacity(mtu: Int): Int {
        require(mtu in 23..517) { "ATT MTU out of range" }
        return minOf(mtu - 3, 512) - HEADER
    }

    fun frames(packet: ByteArray, mtu: Int): List<ByteArray> {
        require(packet.size in PAYMENT)
        val cap = capacity(mtu)
        val crc = crc(packet)
        return (packet.indices step cap).map { start ->
            val count = minOf(cap, packet.size - start)
            ByteBuffer.allocate(HEADER + count)
                .putShort(start.toShort()).putShort(packet.size.toShort()).putInt(crc)
                .put(packet, start, count).array()
        }
    }

    fun crc(packet: ByteArray) = CRC32().apply { update(packet) }.value.toInt()

    /** The ATT server must also return an empty response for a read at exactly EOF. */
    fun slice(value: ByteArray, mtu: Int, offset: Int): ByteArray {
        require(mtu in 23..517 && offset in 0..value.size)
        return value.copyOfRange(offset, minOf(value.size, offset + mtu - 1))
    }
}

/** At most one bounded transfer per connection, restarted from offset zero on reconnect. */
internal class Reassembler {
    private var bytes: ByteArray? = null
    private var expected = 0
    private var position = 0

    fun reset() {
        bytes?.fill(0)
        bytes = null
        position = 0
        expected = 0
    }

    fun push(mtu: Int, frame: ByteArray): ByteArray? {
        try {
            require(frame.size in (Packets.HEADER + 1)..(Packets.HEADER + Packets.capacity(mtu)))
            val r = ByteBuffer.wrap(frame)
            val offset = r.u16()
            val total = r.u16()
            val crc = r.int
            require(total in Packets.PAYMENT && offset + r.remaining() <= total) { "Invalid ATT length" }
            if (offset == 0) {
                reset()
                bytes = ByteArray(total)
                expected = crc
            }
            val packet = requireNotNull(bytes) { "Missing first ATT frame" }
            require(total == packet.size && offset == position && crc == expected) { "ATT frames out of order" }
            val n = r.remaining()
            r.get(packet, position, n)
            position += n
            if (position < total) return null
            require(Packets.crc(packet) == expected) { "CRC32" }
            bytes = null
            reset()
            return packet
        } catch (e: Exception) {
            reset()
            throw e
        }
    }
}
