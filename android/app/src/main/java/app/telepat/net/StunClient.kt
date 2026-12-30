package app.telepat.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.security.SecureRandom
import kotlin.math.abs

data class ObservedEndpoint(
    val ip: String,
    val port: Int,
    val isIpv6: Boolean,
)

data class NatProbeResult(
    val natType: String,
    val endpoint: ObservedEndpoint?,
    val portStride: Int = 0,
)

/**
 * RFC-0001 §4.2 & §5.1 Dual-Port STUN client using collision-free 0x1B 0x54 UDP frames.
 */
object StunClient {
    const val MAGIC0: Byte = 0x1B
    const val MAGIC1: Byte = 0x54
    const val TYPE_BIND_REQ: Byte = 0x01
    const val TYPE_BIND_RESP: Byte = 0x02
    const val AF_IPV4: Byte = 0x04
    const val AF_IPV6: Byte = 0x06
    const val BIND_REQ_LEN = 11
    const val BIND_RESP_V4_LEN = 18
    const val BIND_RESP_V6_LEN = 30

    private val rng = SecureRandom()

    fun buildBindReq(txId: ByteArray = ByteArray(8).also(rng::nextBytes)): ByteArray {
        require(txId.size == 8) { "txId must be 8 bytes" }
        val pkt = ByteArray(BIND_REQ_LEN)
        pkt[0] = MAGIC0
        pkt[1] = MAGIC1
        pkt[2] = TYPE_BIND_REQ
        txId.copyInto(pkt, destinationOffset = 3)
        return pkt
    }

    fun parseBindResp(pkt: ByteArray, length: Int, expectedTxId: ByteArray): ObservedEndpoint? {
        if (length < BIND_RESP_V4_LEN) return null
        if (pkt[0] != MAGIC0 || pkt[1] != MAGIC1 || pkt[2] != TYPE_BIND_RESP) return null
        for (i in 0 until 8) {
            if (pkt[3 + i] != expectedTxId[i]) return null
        }
        return when (pkt[11]) {
            AF_IPV4 -> {
                if (length != BIND_RESP_V4_LEN) return null
                val ip = InetAddress.getByAddress(pkt.copyOfRange(12, 16)).hostAddress ?: return null
                val port = ((pkt[16].toInt() and 0xFF) shl 8) or (pkt[17].toInt() and 0xFF)
                ObservedEndpoint(ip = ip, port = port, isIpv6 = false)
            }
            AF_IPV6 -> {
                if (length != BIND_RESP_V6_LEN) return null
                val ip = InetAddress.getByAddress(pkt.copyOfRange(12, 28)).hostAddress ?: return null
                val port = ((pkt[28].toInt() and 0xFF) shl 8) or (pkt[29].toInt() and 0xFF)
                ObservedEndpoint(ip = ip, port = port, isIpv6 = true)
            }
            else -> null
        }
    }

    fun classifyNat(ep1: ObservedEndpoint?, ep2: ObservedEndpoint?, localPort: Int): NatProbeResult {
        if (ep1 == null) return NatProbeResult("unknown", null)
        if (ep1.isIpv6) return NatProbeResult("ipv6_direct", ep1)
        if (ep2 == null) return NatProbeResult("eim_cone", ep1)
        if (ep1.ip == ep2.ip && ep1.port == ep2.port) {
            val type = if (ep1.port == localPort) "open" else "eim_cone"
            return NatProbeResult(type, ep1)
        }
        val delta = abs(ep2.port - ep1.port)
        return if (delta in 1..16) {
            NatProbeResult("edm_seq", ep1, portStride = ep2.port - ep1.port)
        } else {
            NatProbeResult("edm_rand", ep1)
        }
    }

    fun probeDualPort(
        socket: DatagramSocket,
        host: String,
        port1: Int,
        port2: Int,
        timeoutMs: Int = 1_500,
    ): NatProbeResult {
        val addr = InetAddress.getByName(host)
        val prevTimeout = socket.soTimeout
        return try {
            socket.soTimeout = timeoutMs
            val ep1 = queryOnce(socket, addr, port1)
            val ep2 = if (port2 > 0 && port2 != port1) queryOnce(socket, addr, port2) else null
            classifyNat(ep1, ep2, socket.localPort)
        } catch (_: Exception) {
            NatProbeResult("unknown", null)
        } finally {
            runCatching { socket.soTimeout = prevTimeout }
        }
    }

    private fun queryOnce(socket: DatagramSocket, addr: InetAddress, port: Int): ObservedEndpoint? {
        val txId = ByteArray(8).also(rng::nextBytes)
        val req = buildBindReq(txId)
        socket.send(DatagramPacket(req, req.size, addr, port))
        val respBuf = ByteArray(64)
        val respPkt = DatagramPacket(respBuf, respBuf.size)
        socket.receive(respPkt)
        return parseBindResp(respBuf, respPkt.length, txId)
    }
}
