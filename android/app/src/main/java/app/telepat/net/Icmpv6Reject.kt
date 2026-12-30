package app.telepat.net

import java.net.InetAddress

/**
 * RFC 4443 ICMPv6 Destination Unreachable (Type 1, Code 1 — Administratively Prohibited).
 * Prevents IPv6 leaks on IPv4-only exits while letting
 * Happy Eyeballs (RFC 8305) fall back to IPv4 in < 1 ms instead of stalling on timeouts.
 */
object Icmpv6Reject {
    private const val IPV6_HEADER_LEN = 40
    private const val ICMPV6_HEADER_LEN = 8
    private const val MIN_IPV6_MTU = 1280
    private const val MAX_QUOTED_LEN = MIN_IPV6_MTU - IPV6_HEADER_LEN - ICMPV6_HEADER_LEN

    const val NEXT_HEADER_ICMPV6: Byte = 58
    const val TYPE_DEST_UNREACHABLE: Byte = 1
    const val CODE_ADMIN_PROHIBITED: Byte = 1

    /** Virtual IPv6 gateway address per RFC-0001 §8.1. */
    val ROUTER_ADDR: ByteArray = InetAddress.getByName("fd77::2").address

    fun buildUnreachable(buf: ByteArray, offset: Int, length: Int): ByteArray? {
        if (length < IPV6_HEADER_LEN) return null
        if (((buf[offset].toInt() ushr 4) and 0x0F) != 6) return null

        val nextHeader = buf[offset + 6]
        if (nextHeader == NEXT_HEADER_ICMPV6) return null
        if (buf[offset + 24] == 0xFF.toByte()) return null
        if (buf[offset + 8] == 0xFF.toByte()) return null
        if (isAllZero(buf, offset + 8, 16)) return null

        val quotedLen = minOf(length, MAX_QUOTED_LEN)
        val icmpLen = ICMPV6_HEADER_LEN + quotedLen
        val reply = ByteArray(IPV6_HEADER_LEN + icmpLen)

        reply[0] = 0x60
        reply[4] = (icmpLen ushr 8).toByte()
        reply[5] = icmpLen.toByte()
        reply[6] = NEXT_HEADER_ICMPV6
        reply[7] = 64
        ROUTER_ADDR.copyInto(reply, destinationOffset = 8)
        buf.copyInto(reply, destinationOffset = 24, startIndex = offset + 8, endIndex = offset + 24)

        reply[40] = TYPE_DEST_UNREACHABLE
        reply[41] = CODE_ADMIN_PROHIBITED
        buf.copyInto(reply, destinationOffset = 48, startIndex = offset, endIndex = offset + quotedLen)

        val checksum = icmpv6Checksum(reply, icmpLen)
        reply[42] = (checksum ushr 8).toByte()
        reply[43] = checksum.toByte()
        return reply
    }

    internal fun icmpv6Checksum(packet: ByteArray, icmpLen: Int): Int {
        var sum = 0L
        sum += sum16(packet, 8, 32)
        sum += (icmpLen ushr 16) and 0xFFFF
        sum += icmpLen and 0xFFFF
        sum += NEXT_HEADER_ICMPV6.toInt() and 0xFF
        sum += sum16(packet, IPV6_HEADER_LEN, icmpLen)
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.toInt().inv() and 0xFFFF
    }

    private fun sum16(data: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < end) sum += (data[i].toInt() and 0xFF) shl 8
        return sum
    }

    private fun isAllZero(data: ByteArray, offset: Int, length: Int): Boolean {
        for (i in offset until offset + length) if (data[i].toInt() != 0) return false
        return true
    }
}
