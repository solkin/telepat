package app.telepat.data

import java.util.Locale

data class CountryFilterOption(
    val countryCode: String, // Empty string represents "All countries"
    val flagEmoji: String,
    val displayName: String,
    val count: Int,
)

object PeerListFilter {

    fun normalizeCountryCode(raw: String): String {
        val code = raw.trim().uppercase(Locale.ROOT)
        return if (code.length == 2 && code.all { it in 'A'..'Z' }) code else "ZZ"
    }

    /**
     * Builds country filter options from currently available peers (excluding the synthetic "All" chip).
     * Sorted by peer count descending, then localized country name ascending, with "ZZ" last.
     */
    fun buildCountryOptions(peers: List<PeerNode>): List<CountryFilterOption> {
        if (peers.isEmpty()) return emptyList()
        val counts = LinkedHashMap<String, Int>()
        for (peer in peers) {
            val code = normalizeCountryCode(peer.countryCode)
            counts[code] = (counts[code] ?: 0) + 1
        }
        return counts.entries
            .map { (code, count) ->
                CountryFilterOption(
                    countryCode = code,
                    flagEmoji = CountryDirectory.flagFor(code),
                    displayName = CountryDirectory.nameFor(code),
                    count = count,
                )
            }
            .sortedWith(
                compareBy<CountryFilterOption> { it.countryCode == "ZZ" }
                    .thenByDescending { it.count }
                    .thenBy { it.displayName.lowercase(Locale.getDefault()) }
            )
    }

    /**
     * Filters peers by optional ISO country code and free-text query (matching peer name,
     * localized & English/Russian country names, ISO country code, and seeder rank title).
     */
    fun filter(
        peers: List<PeerNode>,
        selectedCountryCode: String?,
        query: String,
        rankTitleProvider: (SeederRank) -> String = { it.name },
    ): List<PeerNode> {
        val countryFilter = selectedCountryCode?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val q = query.trim().lowercase(Locale.getDefault())
        if (countryFilter == null && q.isEmpty()) return peers

        return peers.filter { peer ->
            val code = normalizeCountryCode(peer.countryCode)
            if (countryFilter != null && code != countryFilter) {
                return@filter false
            }
            if (q.isEmpty()) return@filter true

            val geo = CountryDirectory.geoFor(code)
            val rankTitle = rankTitleProvider(peer.seederRank)
            peer.name.lowercase(Locale.getDefault()).contains(q) ||
                geo.nameRu.lowercase(Locale.ROOT).contains(q) ||
                geo.nameEn.lowercase(Locale.ROOT).contains(q) ||
                code.lowercase(Locale.ROOT) == q ||
                rankTitle.lowercase(Locale.getDefault()).contains(q)
        }
    }
}
