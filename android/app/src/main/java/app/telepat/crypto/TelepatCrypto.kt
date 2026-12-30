package app.telepat.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

data class PeerIdentity(
    val ikPriv: ByteArray,
    val ikPub: ByteArray,
    val ekPriv: ByteArray,
    val ekPub: ByteArray,
    val ekValidUntil: Long,
    val ekSig: ByteArray,
) {
    val peerId: String = TelepatCrypto.peerIdFromIk(ikPub)
    val ikPubB64: String = TelepatCrypto.encodeB64(ikPub)
    val ekPubB64: String = TelepatCrypto.encodeB64(ekPub)
    val ekSigB64: String = TelepatCrypto.encodeB64(ekSig)
}

data class ParsedPeerInvite(
    val peerId: String,
    val ikPubB64: String,
    val ekPubB64: String,
    val ekValidUntil: Long,
    val ekSigB64: String,
    val name: String,
    val inviteToken: String = "",
)

/**
 * RFC-0001 Zero-Trust cryptographic primitives:
 * Ed25519 identity & domain-separated signatures, X25519 key agreement,
 * HKDF-SHA256 / HMAC-SHA256 for UDP hole-punching, and canonical unpadded base64url.
 */
object TelepatCrypto {
    const val DOMAIN_EK = "telepat-ek-v1"
    const val DOMAIN_AUTH = "telepat-auth-v1"
    const val DOMAIN_PRESENCE = "telepat-presence-v1"
    const val DOMAIN_SIGNAL = "telepat-signal-v1"
    const val DOMAIN_TELEMETRY = "telepat-telemetry-v1"
    const val DOMAIN_THANKS = "telepat-thanks-v1"

    private val rng = SecureRandom()
    private val b64Enc = Base64.getUrlEncoder().withoutPadding()
    private val b64Dec = Base64.getUrlDecoder()

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also(rng::nextBytes)

    fun encodeB64(bytes: ByteArray): String = b64Enc.encodeToString(bytes)

    fun decodeB64(str: String): ByteArray = b64Dec.decode(str)

    fun toHex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            append("0123456789abcdef"[v ushr 4])
            append("0123456789abcdef"[v and 0x0F])
        }
    }

    fun fromHex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "odd hex length" }
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToInt(16)
            val lo = hex[i * 2 + 1].digitToInt(16)
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    fun peerIdFromIk(ikPub: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(ikPub)
        return toHex(digest)
    }

    fun generateIdentity(nowSec: Long = System.currentTimeMillis() / 1000L): PeerIdentity {
        val ikPrivParams = Ed25519PrivateKeyParameters(rng)
        val ikPub = ikPrivParams.generatePublicKey().encoded
        val ikPriv = ikPrivParams.encoded

        val ekPrivParams = X25519PrivateKeyParameters(rng)
        val ekPub = ekPrivParams.generatePublicKey().encoded
        val ekPriv = ekPrivParams.encoded

        val validUntil = nowSec + 365L * 86_400L
        val ekSig = sign(ikPriv, ekSigningPayload(ekPub, validUntil))
        return PeerIdentity(ikPriv, ikPub, ekPriv, ekPub, validUntil, ekSig)
    }

    fun sign(ikPriv: ByteArray, message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(ikPriv, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun verify(ikPub: ByteArray, message: ByteArray, sig: ByteArray): Boolean {
        if (ikPub.size != 32 || sig.size != 64) return false
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(ikPub, 0))
        verifier.update(message, 0, message.size)
        return verifier.verifySignature(sig)
    }

    fun x25519SharedSecret(ekPriv: ByteArray, remoteEkPub: ByteArray): ByteArray {
        val priv = X25519PrivateKeyParameters(ekPriv, 0)
        val pub = X25519PublicKeyParameters(remoteEkPub, 0)
        val secret = ByteArray(32)
        priv.generateSecret(pub, secret, 0)
        return secret
    }

    fun ekSigningPayload(ekPub: ByteArray, validUntil: Long): ByteArray =
        concat(DOMAIN_EK.toByteArray(), ekPub, be64(validUntil))

    fun authSigningPayload(challenge: ByteArray, serverTs: Long, coordDomain: String): ByteArray =
        concat(DOMAIN_AUTH.toByteArray(), challenge, be64(serverTs), coordDomain.toByteArray())

    fun presenceSigningPayload(canonicalJcs: String): ByteArray =
        concat(DOMAIN_PRESENCE.toByteArray(), canonicalJcs.toByteArray())

    fun signalSigningPayload(
        toPeerIdBytes: ByteArray,
        fromPeerIdBytes: ByteArray,
        msgIdBytes: ByteArray,
        nonceBytes: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray = concat(
        DOMAIN_SIGNAL.toByteArray(),
        toPeerIdBytes,
        fromPeerIdBytes,
        msgIdBytes,
        nonceBytes,
        ciphertext,
    )

    fun telemetrySigningPayload(canonicalJcs: String): ByteArray =
        concat(DOMAIN_TELEMETRY.toByteArray(), canonicalJcs.toByteArray())

    fun thanksSigningPayload(canonicalJcs: String): ByteArray =
        concat(DOMAIN_THANKS.toByteArray(), canonicalJcs.toByteArray())

    /**
     * Derives the 32-byte punch key per RFC-0001 §5.2:
     * HKDF-SHA256(X25519(EK_priv, peer_EK_pub), salt=session_id||nonce_a||nonce_b, info="telepat-punch-v1").
     */
    fun derivePunchKey(
        ekPriv: ByteArray,
        remoteEkPub: ByteArray,
        sessionId: ByteArray,
        nonceA: ByteArray,
        nonceB: ByteArray,
    ): ByteArray {
        val ikm = x25519SharedSecret(ekPriv, remoteEkPub)
        val salt = concat(sessionId, nonceA, nonceB)
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, "telepat-punch-v1".toByteArray()))
        val out = ByteArray(32)
        hkdf.generateBytes(out, 0, out.size)
        return out
    }

    fun punchHmac128(key: ByteArray, headerBytes: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        mac.update(headerBytes, 0, headerBytes.size)
        val full = ByteArray(32)
        mac.doFinal(full, 0)
        return full.copyOf(16)
    }

    fun generateFriendInviteToken(): String = encodeB64(randomBytes(16))

    fun buildPeerInviteUri(
        identity: PeerIdentity,
        displayName: String,
        inviteToken: String = "",
    ): String {
        val safeName = URLEncoder.encode(displayName.trim().ifEmpty { "Telepat" }, StandardCharsets.UTF_8.name())
        val base = "telepat://peer/v1?ik=${identity.ikPubB64}&ek=${identity.ekPubB64}" +
            "&exp=${identity.ekValidUntil}&sig=${identity.ekSigB64}&name=$safeName"
        val cleanTok = inviteToken.trim()
        return if (cleanTok.isNotEmpty()) "$base&tok=${URLEncoder.encode(cleanTok, StandardCharsets.UTF_8.name())}" else base
    }

    /**
     * Extracts and cryptographically verifies a Telepat peer invite URI from raw input
     * (even if pasted inside a chat message containing surrounding text).
     */
    fun parsePeerInviteUri(uriString: String): ParsedPeerInvite? {
        val raw = uriString.trim()
        val startIdx = raw.indexOf("telepat://peer/v1")
        if (startIdx < 0) return null
        val endIdx = raw.indexOfAny(charArrayOf(' ', '\n', '\r', '\t'), startIndex = startIdx)
            .let { if (it < 0) raw.length else it }
        val trimmed = raw.substring(startIdx, endIdx).trimEnd('.', ',', ';', ')', ']', '"', '\'')
        val qIdx = trimmed.indexOf('?')
        if (qIdx < 0) return null
        val params = trimmed.substring(qIdx + 1)
            .split('&')
            .mapNotNull { part ->
                val eq = part.indexOf('=')
                if (eq <= 0) null else runCatching {
                    part.substring(0, eq) to URLDecoder.decode(part.substring(eq + 1), StandardCharsets.UTF_8.name())
                }.getOrNull()
            }.toMap()

        val ikB64 = params["ik"] ?: return null
        val ekB64 = params["ek"] ?: return null
        val sigB64 = params["sig"] ?: return null
        val exp = params["exp"]?.toLongOrNull() ?: return null
        val name = params["name"]?.trim().orEmpty().ifEmpty { "Friend" }
        val inviteToken = params["tok"]?.trim().orEmpty()

        val ik = runCatching { decodeB64(ikB64) }.getOrNull() ?: return null
        val ek = runCatching { decodeB64(ekB64) }.getOrNull() ?: return null
        val sig = runCatching { decodeB64(sigB64) }.getOrNull() ?: return null
        if (ik.size != 32 || ek.size != 32 || sig.size != 64) return null
        if (!verify(ik, ekSigningPayload(ek, exp), sig)) return null

        return ParsedPeerInvite(
            peerId = peerIdFromIk(ik),
            ikPubB64 = ikB64,
            ekPubB64 = ekB64,
            ekValidUntil = exp,
            ekSigB64 = sigB64,
            name = name,
            inviteToken = inviteToken,
        )
    }

    /** Exact RFC 8785 JCS canonical JSON for PresenceDescriptor (alphabetical keys). */
    fun canonicalPresenceJson(
        activeClients: Int,
        charging: Boolean,
        exitReady: Boolean,
        expiresAt: Long,
        hasIpv6: Boolean,
        loadPct: Int,
        maxClients: Int,
        natType: String,
        netKind: String,
        peerId: String,
        seq: Long,
    ): String =
        """{"active_clients":$activeClients,"charging":$charging,"exit_ready":$exitReady,""" +
            """"expires_at":$expiresAt,"has_ipv6":$hasIpv6,"load_pct":$loadPct,""" +
            """"max_clients":$maxClients,"nat_type":"$natType","net_kind":"$netKind",""" +
            """"peer_id":"$peerId","seq":$seq}"""

    /** Exact RFC 8785 JCS canonical JSON for TelemetryPayload (alphabetical keys). */
    fun canonicalTelemetryJson(
        bytesRx: Long,
        bytesTx: Long,
        disconnectKind: String,
        lossPct: Int,
        periodSec: Int,
        punchOk: Boolean,
        reporterPeerId: String,
        rttP50Ms: Int,
        seq: Long,
        targetPeerId: String,
        windowEnd: Long,
    ): String =
        """{"bytes_rx":$bytesRx,"bytes_tx":$bytesTx,"disconnect_kind":"$disconnectKind",""" +
            """"loss_pct":$lossPct,"period_sec":$periodSec,"punch_ok":$punchOk,""" +
            """"reporter_peer_id":"$reporterPeerId","rtt_p50_ms":$rttP50Ms,"seq":$seq,""" +
            """"target_peer_id":"$targetPeerId","window_end":$windowEnd}"""

    /** Exact RFC 8785 JCS canonical JSON for ThanksPayload (alphabetical keys). */
    fun canonicalThanksJson(
        fromPeerId: String,
        seq: Long,
        targetPeerId: String,
        ts: Long,
    ): String =
        """{"from_peer_id":"$fromPeerId","seq":$seq,"target_peer_id":"$targetPeerId","ts":$ts}"""

    private fun be64(v: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

    private fun concat(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            p.copyInto(out, destinationOffset = pos)
            pos += p.size
        }
        return out
    }
}
