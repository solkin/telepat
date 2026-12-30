package app.telepat.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerListFilterTest {

    private fun makePeer(
        id: String,
        name: String,
        country: String,
        totalBytesAll: Long = 0L,
        thanksCount: Long = 0L,
        isPublic: Boolean = true,
    ) = PeerNode(
        peerId = id,
        name = name,
        countryCode = country,
        natType = "eim_cone",
        netKind = "wifi",
        hasIpv6 = true,
        charging = false,
        exitReady = true,
        loadPct = 10,
        activeClients = 0,
        maxClients = 3,
        online = true,
        stats = PeerStats(
            peerId = id,
            qualityPct = 92,
            totalBytesAll = totalBytesAll,
            thanksCount = thanksCount,
        ),
        isPublic = isPublic,
    )

    @Test
    fun buildCountryOptionsCountsAndSortsWithZzLast() {
        val peers = listOf(
            makePeer("1", "Berlin", "de"),
            makePeer("2", "Munich", "DE"),
            makePeer("3", "Amsterdam", "NL"),
            makePeer("4", "Local", "ZZ"),
            makePeer("5", "Unknown", ""),
        )
        val options = PeerListFilter.buildCountryOptions(peers)
        assertEquals(3, options.size)
        assertEquals("DE", options[0].countryCode)
        assertEquals(2, options[0].count)
        assertEquals("🇩🇪", options[0].flagEmoji)
        assertEquals("NL", options[1].countryCode)
        assertEquals(1, options[1].count)
        assertEquals("ZZ", options[2].countryCode)
        assertEquals(2, options[2].count)
    }

    @Test
    fun filterByCountryAndSearchQueryInRuEnIsoAndRank() {
        val peers = listOf(
            makePeer("1", "Berlin Home", "DE", totalBytesAll = 3_000L * 1_048_576L, thanksCount = 5), // BEACON
            makePeer("2", "Amsterdam Fast", "NL", totalBytesAll = 0L, thanksCount = 0), // SPARK
            makePeer("3", "Tokyo Relay", "JP", totalBytesAll = 40_000L * 1_048_576L, thanksCount = 40), // GUARDIAN
        )

        val rankLabels = mapOf(
            SeederRank.SPARK to "Искра",
            SeederRank.BRIDGE to "Мост",
            SeederRank.BEACON to "Маяк",
            SeederRank.PORTAL to "Портал",
            SeederRank.GUARDIAN to "Хранитель сети",
        )

        // Country only
        assertEquals(listOf("1"), PeerListFilter.filter(peers, "DE", "").map { it.peerId })

        // Russian country name search
        assertEquals(listOf("1"), PeerListFilter.filter(peers, null, "герман").map { it.peerId })

        // English country name search
        assertEquals(listOf("2"), PeerListFilter.filter(peers, null, "nether").map { it.peerId })

        // Exact ISO code search
        assertEquals(listOf("3"), PeerListFilter.filter(peers, null, "jp").map { it.peerId })

        // Peer name search
        assertEquals(listOf("2"), PeerListFilter.filter(peers, null, "fast").map { it.peerId })

        // Rank search
        assertEquals(
            listOf("1"),
            PeerListFilter.filter(peers, null, "маяк") { rankLabels.getValue(it) }.map { it.peerId },
        )

        // Combined country + mismatching query returns empty
        assertTrue(PeerListFilter.filter(peers, "DE", "tokyo").isEmpty())

        // PeerNode computed rank & thanks
        assertEquals(SeederRank.BEACON, peers[0].seederRank)
        assertEquals(5L, peers[0].thanksCount)
        assertEquals(SeederRank.GUARDIAN, peers[2].seederRank)
        assertEquals(40L, peers[2].thanksCount)
    }
}
