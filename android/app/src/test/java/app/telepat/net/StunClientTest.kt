package app.telepat.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class StunClientTest {

    @Test
    fun parsesIpv4BindRespAndClassifiesNat() {
        val tx = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val req = StunClient.buildBindReq(tx)
        assertEquals(11, req.size)
        assertEquals(0x1B.toByte(), req[0])
        assertEquals(0x54.toByte(), req[1])
        assertEquals(0x01.toByte(), req[2])

        // Construct valid 18-byte IPv4 BIND_RESP for 203.0.113.9:41205 (0xA0F5).
        val resp = byteArrayOf(
            0x1B, 0x54, 0x02,
            1, 2, 3, 4, 5, 6, 7, 8,
            0x04,
            203.toByte(), 0, 113, 9,
            0xA0.toByte(), 0xF5.toByte(),
        )
        val ep = StunClient.parseBindResp(resp, resp.size, tx)
        assertNotNull(ep)
        assertEquals("203.0.113.9", ep!!.ip)
        assertEquals(41205, ep.port)

        // Mismatched txId rejected.
        val badTx = byteArrayOf(9, 2, 3, 4, 5, 6, 7, 8)
        assertNull(StunClient.parseBindResp(resp, resp.size, badTx))

        // NAT classifications.
        val cone = StunClient.classifyNat(ep, ep, localPort = 51820)
        assertEquals("eim_cone", cone.natType)

        val seq = StunClient.classifyNat(ep, ep.copy(port = ep.port + 2), localPort = 51820)
        assertEquals("edm_seq", seq.natType)
        assertEquals(2, seq.portStride)

        val rand = StunClient.classifyNat(ep, ep.copy(port = ep.port + 500), localPort = 51820)
        assertEquals("edm_rand", rand.natType)
    }
}
