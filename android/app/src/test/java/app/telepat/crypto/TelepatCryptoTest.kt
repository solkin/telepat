package app.telepat.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TelepatCryptoTest {

    @Test
    fun identityGenerationAndDomainSeparatedSignatures() {
        val now = 1_766_960_000L
        val id = TelepatCrypto.generateIdentity(now)
        assertEquals(64, id.peerId.length)
        assertTrue(id.peerId.all { it in '0'..'9' || it in 'a'..'f' })

        // Verify EK binding signature.
        assertTrue(
            TelepatCrypto.verify(
                id.ikPub,
                TelepatCrypto.ekSigningPayload(id.ekPub, id.ekValidUntil),
                id.ekSig,
            )
        )
        assertFalse(
            TelepatCrypto.verify(
                id.ikPub,
                TelepatCrypto.ekSigningPayload(id.ekPub, id.ekValidUntil + 1),
                id.ekSig,
            )
        )

        // Verify auth_sig bound to domain and ts.
        val chal = TelepatCrypto.randomBytes(32)
        val authSig = TelepatCrypto.sign(id.ikPriv, TelepatCrypto.authSigningPayload(chal, now, "telepat.app"))
        assertTrue(TelepatCrypto.verify(id.ikPub, TelepatCrypto.authSigningPayload(chal, now, "telepat.app"), authSig))
        assertFalse(TelepatCrypto.verify(id.ikPub, TelepatCrypto.authSigningPayload(chal, now, "evil.host"), authSig))

        // Verify X25519 symmetry between two peers for punch key derivation.
        val peerB = TelepatCrypto.generateIdentity(now)
        val sid = TelepatCrypto.randomBytes(8)
        val nA = TelepatCrypto.randomBytes(16)
        val nB = TelepatCrypto.randomBytes(16)
        val keyA = TelepatCrypto.derivePunchKey(id.ekPriv, peerB.ekPub, sid, nA, nB)
        val keyB = TelepatCrypto.derivePunchKey(peerB.ekPriv, id.ekPub, sid, nA, nB)
        assertTrue(keyA.contentEquals(keyB))
    }

    @Test
    fun canonicalJcsKeyOrderingMatchesGoCoordinator() {
        val jcs = TelepatCrypto.canonicalPresenceJson(
            activeClients = 1,
            charging = true,
            exitReady = true,
            expiresAt = 1_766_960_120L,
            hasIpv6 = true,
            loadPct = 20,
            maxClients = 3,
            natType = "eim_cone",
            netKind = "wifi",
            peerId = "a".repeat(64),
            seq = 5L,
        )
        assertEquals(
            """{"active_clients":1,"charging":true,"exit_ready":true,"expires_at":1766960120,"has_ipv6":true,"load_pct":20,"max_clients":3,"nat_type":"eim_cone","net_kind":"wifi","peer_id":"${"a".repeat(64)}","seq":5}""",
            jcs,
        )

        val thanksJcs = TelepatCrypto.canonicalThanksJson(
            fromPeerId = "a".repeat(64),
            seq = 1L,
            targetPeerId = "b".repeat(64),
            ts = 1_766_960_100L,
        )
        assertEquals(
            """{"from_peer_id":"${"a".repeat(64)}","seq":1,"target_peer_id":"${"b".repeat(64)}","ts":1766960100}""",
            thanksJcs,
        )
    }

    @Test
    fun peerInviteUriRoundtripAndTamperRejection() {
        val id = TelepatCrypto.generateIdentity(1_766_960_000L)
        val uri = "telepat://peer/v1?ik=${id.ikPubB64}&ek=${id.ekPubB64}&exp=${id.ekValidUntil}&sig=${id.ekSigB64}&name=Max"
        val parsed = TelepatCrypto.parsePeerInviteUri(uri)
        assertNotNull(parsed)
        assertEquals(id.peerId, parsed!!.peerId)
        assertEquals("Max", parsed.name)

        // Tampering expiration invalidates Ed25519 signature.
        val tampered = uri.replace("exp=${id.ekValidUntil}", "exp=${id.ekValidUntil + 1}")
        assertNull(TelepatCrypto.parsePeerInviteUri(tampered))
    }

    @Test
    fun mutualFriendInviteTokenAndChatMessageExtraction() {
        val id = TelepatCrypto.generateIdentity(1_766_960_000L)
        val tok = TelepatCrypto.generateFriendInviteToken()
        assertTrue(tok.length >= 20)

        val uri = TelepatCrypto.buildPeerInviteUri(id, "Alex Phone", tok)
        val wrappedMessage = "Привет! Добавь меня в Telepat: $uri — и мы сразу в круге!"
        val parsed = TelepatCrypto.parsePeerInviteUri(wrappedMessage)
        assertNotNull(parsed)
        assertEquals(id.peerId, parsed!!.peerId)
        assertEquals("Alex Phone", parsed.name)
        assertEquals(tok, parsed.inviteToken)
    }
}
