package app.telepat.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class AntiSsrfFilterTest {

    @Test
    fun blocksPrivateLoopbackCgnatLinkLocalNat64TransitionalAndAbusePorts() {
        val blocked = listOf(
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::192.168.1.1",
            "::ffff:0:192.168.1.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::10.0.0.1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:c0a8:0101::1",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
        )
        for (ip in blocked) {
            assertFalse("expected $ip to be blocked", AntiSsrfFilter.isAllowedEgress(InetAddress.getByName(ip), 443))
        }

        // IPv4-mapped IPv6 ::ffff:192.168.1.1 must be blocked even if passed as raw 16 bytes
        val mappedPrivate = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -64, -88, 1, 1)
        assertFalse(AntiSsrfFilter.isAllowedIPv6(mappedPrivate))

        // Abuse, SMB, and LAN-discovery ports must be blocked even on public IPs
        for (port in listOf(0, 19, 25, 67, 68, 111, 135, 137, 138, 139, 161, 162, 389, 445, 1900, 5353, 5355, 11211)) {
            assertFalse("expected port $port to be blocked", AntiSsrfFilter.isAllowedEgress(InetAddress.getByName("1.1.1.1"), port))
        }

        // Legitimate public IPs and ports must pass
        assertTrue(AntiSsrfFilter.isAllowedEgress(InetAddress.getByName("1.1.1.1"), 443))
        assertTrue(AntiSsrfFilter.isAllowedEgress(InetAddress.getByName("8.8.8.8"), 53))
        assertTrue(AntiSsrfFilter.isAllowedEgress(InetAddress.getByName("2606:4700:4700::1111"), 443))
    }
}
