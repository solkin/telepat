package app.telepat.data

enum class PeerActionKind {
    CONNECT,
    SWITCH,
    DISCONNECT,
    CONNECTING,
    FAILOVER,
    UNAVAILABLE,
}

data class PeerActionState(
    val kind: PeerActionKind,
    val targetPeerId: String?,
) {
    val isEnabled: Boolean get() = kind != PeerActionKind.UNAVAILABLE
}

object PeerConnectionPolicy {

    /**
     * Resolves the primary Connect/Switch/Disconnect action for [peer].
     *  - An active VPN session on [peer] can always be disconnected regardless of coordinator presence.
     *  - Starting a new connection or switching peers requires [PeerNode.isConnectable].
     */
    fun resolveAction(peer: PeerNode?, client: ClientConnectionState): PeerActionState {
        val isSessionActive = client.status != VpnStatus.DISCONNECTED
        val isActivePeer = isSessionActive && peer != null && peer.peerId == client.activePeer?.peerId

        if (isActivePeer) {
            val kind = when (client.status) {
                VpnStatus.CONNECTING -> PeerActionKind.CONNECTING
                VpnStatus.FAILOVER -> PeerActionKind.FAILOVER
                VpnStatus.CONNECTED -> PeerActionKind.DISCONNECT
                VpnStatus.DISCONNECTED -> PeerActionKind.CONNECT
            }
            return PeerActionState(kind = kind, targetPeerId = peer.peerId)
        }

        if (peer == null || !peer.isConnectable) {
            return PeerActionState(kind = PeerActionKind.UNAVAILABLE, targetPeerId = null)
        }

        return if (isSessionActive) {
            PeerActionState(kind = PeerActionKind.SWITCH, targetPeerId = peer.peerId)
        } else {
            PeerActionState(kind = PeerActionKind.CONNECT, targetPeerId = peer.peerId)
        }
    }

    /**
     * Resolves a peer eligible for starting a VPN connection.
     * Never returns an offline or non-exit-ready peer.
     */
    fun resolveConnectableTarget(
        peers: List<PeerNode>,
        explicitPeerId: String?,
        selectedPeerId: String?,
    ): PeerNode? {
        if (!explicitPeerId.isNullOrBlank()) {
            return peers.firstOrNull { it.peerId == explicitPeerId && it.isConnectable }
        }
        if (!selectedPeerId.isNullOrBlank()) {
            peers.firstOrNull { it.peerId == selectedPeerId && it.isConnectable }?.let { return it }
        }
        return peers.firstOrNull { it.isConnectable }
    }
}
