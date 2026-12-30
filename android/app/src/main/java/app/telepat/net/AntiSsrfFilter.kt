package app.telepat.net

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

/**
 * RFC-0001 §3.4 Anti-SSRF / LAN protection reference filter (mirrors Go Core pkg/egress).
 * Rejects private, loopback, CGNAT, link-local, multicast, unspecified, NAT64, transitional,
 * and IPv4-mapped private IPv6 destinations plus abuse/LAN ports.
 */
object AntiSsrfFilter {
    private val blockedPorts = setOf(
        0, 19, 25, 67, 68, 111, 135, 137, 138, 139, 161, 162, 389, 445, 1900, 5353, 5355, 11211,
    )

    fun isAllowedEgress(addr: InetAddress, port: Int): Boolean {
        if (port !in 1..65535 || port in blockedPorts) return false
        return when (addr) {
            is Inet4Address -> isAllowedIPv4(addr.address)
            is Inet6Address -> isAllowedIPv6(addr.address)
            else -> false
        }
    }

    fun isAllowedIPv4(b: ByteArray): Boolean {
        if (b.size != 4) return false
        val b0 = b[0].toInt() and 0xFF
        val b1 = b[1].toInt() and 0xFF
        val b2 = b[2].toInt() and 0xFF

        if (b0 == 0) return false                                    // 0.0.0.0/8
        if (b0 == 10) return false                                   // 10.0.0.0/8 (RFC 1918)
        if (b0 == 100 && (b1 and 0xC0) == 64) return false           // 100.64.0.0/10 (RFC 6598 CGNAT)
        if (b0 == 127) return false                                  // 127.0.0.0/8 (Loopback)
        if (b0 == 169 && b1 == 254) return false                     // 169.254.0.0/16 (Link-Local)
        if (b0 == 172 && b1 in 16..31) return false                  // 172.16.0.0/12 (RFC 1918)
        if (b0 == 192 && b1 == 0 && b2 == 0) return false            // 192.0.0.0/24 (IETF Protocol)
        if (b0 == 192 && b1 == 0 && b2 == 2) return false            // 192.0.2.0/24 (TEST-NET-1)
        if (b0 == 192 && b1 == 88 && b2 == 99) return false          // 192.88.99.0/24 (6to4 relay)
        if (b0 == 192 && b1 == 168) return false                     // 192.168.0.0/16 (RFC 1918)
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return false        // 198.18.0.0/15 (Benchmarking / Fake-IP)
        if (b0 == 198 && b1 == 51 && b2 == 100) return false         // 198.51.100.0/24 (TEST-NET-2)
        if (b0 == 203 && b1 == 0 && b2 == 113) return false          // 203.0.113.0/24 (TEST-NET-3)
        if (b0 >= 224) return false                                  // 224.0.0.0/4 Multicast + 240.0.0.0/4 Reserved + Broadcast
        return true
    }

    fun isAllowedIPv6(b: ByteArray): Boolean {
        if (b.size != 16) return false
        // Check IPv4-mapped IPv6 ::ffff:0:0/96 -> delegate to IPv4 rules!
        if (isIPv4Mapped(b)) {
            return isAllowedIPv4(b.copyOfRange(12, 16))
        }
        // Deprecated IPv4-compatible ::/96 (also covers ::/128 and ::1/128)
        if (allZero(b, 0, 12)) return false
        // SIIT IPv4-translated ::ffff:0:0:0/96
        if (allZero(b, 0, 8) && (b[8].toInt() and 0xFF) == 0xFF && (b[9].toInt() and 0xFF) == 0xFF &&
            b[10].toInt() == 0 && b[11].toInt() == 0
        ) return false

        val b0 = b[0].toInt() and 0xFF
        val b1 = b[1].toInt() and 0xFF
        val b2 = b[2].toInt() and 0xFF
        val b3 = b[3].toInt() and 0xFF

        if ((b0 and 0xFE) == 0xFC) return false                      // fc00::/7 (Unique Local)
        if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return false        // fe80::/10 (Link-Local)
        if (b0 == 0xFE && (b1 and 0xC0) == 0xC0) return false        // fec0::/10 (Deprecated Site-Local)
        if (b0 == 0xFF) return false                                 // ff00::/8 (Multicast)
        // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
            if (allZero(b, 4, 12)) return false
            if (b[4].toInt() == 0 && (b[5].toInt() and 0xFF) == 1) return false
        }
        // Discard-only 100::/64
        if (b0 == 0x01 && b1 == 0x00 && allZero(b, 2, 8)) return false
        // Teredo 2001::/32, Benchmarking 2001:2::/48, ORCHID 2001:10::/28 & 2001:20::/28, Docs 2001:db8::/32
        if (b0 == 0x20 && b1 == 0x01) {
            if (b2 == 0x00 && b3 == 0x00) return false
            if (b2 == 0x00 && b3 == 0x02 && b[4].toInt() == 0 && b[5].toInt() == 0) return false
            if (b2 == 0x00 && ((b3 and 0xF0) == 0x10 || (b3 and 0xF0) == 0x20)) return false
            if (b2 == 0x0D && b3 == 0xB8) return false
        }
        // 6to4 2002::/16
        if (b0 == 0x20 && b1 == 0x02) return false
        return true
    }

    private fun isIPv4Mapped(b: ByteArray): Boolean =
        allZero(b, 0, 10) && (b[10].toInt() and 0xFF) == 0xFF && (b[11].toInt() and 0xFF) == 0xFF

    private fun allZero(b: ByteArray, start: Int, endExclusive: Int): Boolean {
        for (i in start until endExclusive) {
            if (b[i].toInt() != 0) return false
        }
        return true
    }
}
