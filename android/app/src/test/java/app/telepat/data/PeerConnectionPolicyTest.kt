package app.telepat.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerConnectionPolicyTest {

    private fun peer(
        id: String,
        online: Boolean,
        exitReady: Boolean,
        isPublic: Boolean = false,
    ) = PeerNode(
        peerId = id,
        name = "Peer-$id",
        countryCode = "DE",
        natType = "eim_cone",
        netKind = "wifi",
        hasIpv6 = true,
        charging = true,
        exitReady = exitReady,
        loadPct = 10,
        activeClients = 0,
        maxClients = 3,
        online = online,
        stats = PeerStats(peerId = id, qualityPct = 90),
        isPublic = isPublic,
    )

    @Test
    fun isConnectableRequiresBothOnlineAndExitReady() {
        assertTrue(peer("a", online = true, exitReady = true).isConnectable)
        assertFalse(peer("b", online = true, exitReady = false).isConnectable)
        assertFalse(peer("c", online = false, exitReady = true).isConnectable)
        assertFalse(peer("d", online = false, exitReady = false).isConnectable)
    }

    @Test
    fun resolveActionDisablesOfflineAndNotSharingFriends() {
        val disconnected = ClientConnectionState(status = VpnStatus.DISCONNECTED)

        val offlineAction = PeerConnectionPolicy.resolveAction(
            peer("friend-off", online = false, exitReady = false),
            disconnected,
        )
        assertEquals(PeerActionKind.UNAVAILABLE, offlineAction.kind)
        assertFalse(offlineAction.isEnabled)
        assertNull(offlineAction.targetPeerId)

        val notSharingAction = PeerConnectionPolicy.resolveAction(
            peer("friend-idle", online = true, exitReady = false),
            disconnected,
        )
        assertEquals(PeerActionKind.UNAVAILABLE, notSharingAction.kind)
        assertFalse(notSharingAction.isEnabled)
    }

    @Test
    fun resolveActionBlocksSwitchToOfflineFriendWhenConnectedToAnotherPeer() {
        val active = peer("pub-1", online = true, exitReady = true, isPublic = true)
        val connected = ClientConnectionState(status = VpnStatus.CONNECTED, activePeer = active)
        val offlineFriend = peer("friend-off", online = false, exitReady = false)

        val action = PeerConnectionPolicy.resolveAction(offlineFriend, connected)
        assertEquals(PeerActionKind.UNAVAILABLE, action.kind)
        assertFalse(action.isEnabled)
        assertNull(action.targetPeerId)
    }

    @Test
    fun resolveActionAllowsDisconnectOfActivePeerEvenIfCoordinatorMarksItOffline() {
        val activeOfflineSnapshot = peer("friend-a", online = false, exitReady = false)
        val connected = ClientConnectionState(status = VpnStatus.CONNECTED, activePeer = activeOfflineSnapshot)

        val action = PeerConnectionPolicy.resolveAction(activeOfflineSnapshot, connected)
        assertEquals(PeerActionKind.DISCONNECT, action.kind)
        assertTrue(action.isEnabled)
        assertEquals("friend-a", action.targetPeerId)
    }

    @Test
    fun resolveActionSwitchesBetweenConnectablePeers() {
        val active = peer("p1", online = true, exitReady = true)
        val other = peer("p2", online = true, exitReady = true)
        val connected = ClientConnectionState(status = VpnStatus.CONNECTED, activePeer = active)

        val action = PeerConnectionPolicy.resolveAction(other, connected)
        assertEquals(PeerActionKind.SWITCH, action.kind)
        assertTrue(action.isEnabled)
        assertEquals("p2", action.targetPeerId)
    }

    @Test
    fun resolveConnectableTargetNeverReturnsOfflinePeer() {
        val offlineFriend = peer("f-off", online = false, exitReady = false)
        val notSharingFriend = peer("f-idle", online = true, exitReady = false)
        val onlinePub = peer("pub-1", online = true, exitReady = true, isPublic = true)

        assertNull(
            PeerConnectionPolicy.resolveConnectableTarget(
                peers = listOf(offlineFriend, notSharingFriend),
                explicitPeerId = null,
                selectedPeerId = "f-off",
            )
        )
        assertNull(
            PeerConnectionPolicy.resolveConnectableTarget(
                peers = listOf(offlineFriend, onlinePub),
                explicitPeerId = "f-off",
                selectedPeerId = "pub-1",
            )
        )
        assertEquals(
            "pub-1",
            PeerConnectionPolicy.resolveConnectableTarget(
                peers = listOf(offlineFriend, notSharingFriend, onlinePub),
                explicitPeerId = null,
                selectedPeerId = "f-off",
            )?.peerId,
        )
    }
}
