package app.telepat.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import app.telepat.crypto.KeystoreSecretBox
import app.telepat.crypto.PeerIdentity
import app.telepat.crypto.TelepatCrypto
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

private val Context.telepatDataStore: DataStore<Preferences> by preferencesDataStore(name = "telepat_prefs")

data class AppSettingsSnapshot(
    val onboardingDone: Boolean = false,
    val legalAcceptedAtMs: Long = 0L,
    val deviceName: String = "Pixel",
    val coordinatorUrl: String = DEFAULT_COORDINATOR_URL,
    val coordinatorInvite: String = "",
    val selectedPeerId: String = "",
    val seedEnabled: Boolean = false,
    val sharingAudienceChosen: Boolean = false,
    val limits: SeederLimits = SeederLimits(),
    val lifetimeSeededBytes: Long = 0L,
    val lifetimeThanks: Long = 0L,
    val trustedPeers: List<TrustedPeer> = emptyList(),
    val revokedPeerIds: Set<String> = emptySet(),
    val activeFriendInvites: List<FriendInviteToken> = emptyList(),
    val pendingPairTokens: Map<String, String> = emptyMap(),
    val dailyShareHistory: Map<String, DailyShareStat> = emptyMap(),
    val thanksHistory: List<ThanksRecord> = emptyList(),
) {
    companion object {
        const val DEFAULT_COORDINATOR_URL = "wss://telepat.app/v1/ws"
    }
}

class TelepatPrefs(private val context: Context) {
    private val ds = context.telepatDataStore
    private val identityMutex = Mutex()

    private object Keys {
        val ONBOARDING_DONE = booleanPreferencesKey("onboarding_done")
        val LEGAL_ACCEPTED_AT_MS = longPreferencesKey("legal_accepted_at_ms")
        val DEVICE_NAME = stringPreferencesKey("device_name")
        val COORD_URL = stringPreferencesKey("coord_url")
        val COORD_INVITE = stringPreferencesKey("coord_invite")
        val SELECTED_PEER_ID = stringPreferencesKey("selected_peer_id")
        val SEED_ENABLED = booleanPreferencesKey("seed_enabled")

        // Seeder limits
        val DAILY_VOLUME_LIMIT_MB = longPreferencesKey("daily_volume_limit_mb")
        val SPEED_LIMIT_MBPS = intPreferencesKey("speed_limit_mbps")
        val WIFI_ONLY = booleanPreferencesKey("wifi_only")
        val CHARGING_ONLY = booleanPreferencesKey("charging_only")
        val PAUSE_ON_FOREIGN_VPN = booleanPreferencesKey("pause_on_foreign_vpn")
        val MIN_BATTERY_PCT = intPreferencesKey("min_battery_pct")
        val MAX_CLIENTS = intPreferencesKey("max_clients")
        val PUBLIC_EXIT = booleanPreferencesKey("public_exit")
        val SHARING_AUDIENCE_CHOSEN = booleanPreferencesKey("sharing_audience_chosen")

        // Identity keys (Ed25519 + X25519)
        val IK_PRIV = stringPreferencesKey("ik_priv")
        val IK_PUB = stringPreferencesKey("ik_pub")
        val EK_PRIV = stringPreferencesKey("ek_priv")
        val EK_PUB = stringPreferencesKey("ek_pub")
        val EK_VALID_UNTIL = longPreferencesKey("ek_valid_until")
        val EK_SIG = stringPreferencesKey("ek_sig")

        // Trust circle & gamification counters
        val TRUSTED_PEERS_JSON = stringPreferencesKey("trusted_peers_json")
        val REVOKED_PEERS_JSON = stringPreferencesKey("revoked_peers_json")
        val FRIEND_INVITES_JSON = stringPreferencesKey("friend_invites_json")
        val PENDING_PAIRS_JSON = stringPreferencesKey("pending_pairs_json")
        val DAILY_SHARE_HISTORY_JSON = stringPreferencesKey("daily_share_history_json")
        val TODAY_PEOPLE_DATE = stringPreferencesKey("today_people_date")
        val TODAY_PEOPLE_IDS_JSON = stringPreferencesKey("today_people_ids_json")
        val THANKS_HISTORY_JSON = stringPreferencesKey("thanks_history_json")
        val LIFETIME_SEEDED_BYTES = longPreferencesKey("lifetime_seeded_bytes")
        val LIFETIME_THANKS = longPreferencesKey("lifetime_thanks")
    }

    val settings: Flow<AppSettingsSnapshot> = ds.data.map { p ->
        AppSettingsSnapshot(
            onboardingDone = p[Keys.ONBOARDING_DONE] ?: false,
            legalAcceptedAtMs = p[Keys.LEGAL_ACCEPTED_AT_MS] ?: 0L,
            deviceName = p[Keys.DEVICE_NAME] ?: defaultDeviceName(),
            coordinatorUrl = p[Keys.COORD_URL] ?: AppSettingsSnapshot.DEFAULT_COORDINATOR_URL,
            coordinatorInvite = p[Keys.COORD_INVITE] ?: "",
            selectedPeerId = p[Keys.SELECTED_PEER_ID] ?: "",
            seedEnabled = p[Keys.SEED_ENABLED] ?: false,
            sharingAudienceChosen = p[Keys.SHARING_AUDIENCE_CHOSEN] ?: false,
            limits = SeederLimits(
                dailyVolumeLimitMb = p[Keys.DAILY_VOLUME_LIMIT_MB] ?: 0L,
                speedLimitMbps = p[Keys.SPEED_LIMIT_MBPS] ?: SeederLimits.DEFAULT_OPTIMAL_SPEED_MBPS,
                wifiOnly = p[Keys.WIFI_ONLY] ?: false,
                chargingOnly = p[Keys.CHARGING_ONLY] ?: false,
                pauseOnForeignVpn = p[Keys.PAUSE_ON_FOREIGN_VPN] ?: false,
                minBatteryPct = p[Keys.MIN_BATTERY_PCT] ?: 25,
                maxClients = p[Keys.MAX_CLIENTS] ?: 3,
                publicExit = p[Keys.PUBLIC_EXIT] ?: false,
            ),
            lifetimeSeededBytes = p[Keys.LIFETIME_SEEDED_BYTES] ?: 0L,
            lifetimeThanks = p[Keys.LIFETIME_THANKS] ?: 0L,
            trustedPeers = parseTrustedPeers(p[Keys.TRUSTED_PEERS_JSON]),
            revokedPeerIds = parseStringSet(p[Keys.REVOKED_PEERS_JSON]),
            activeFriendInvites = parseFriendInvites(p[Keys.FRIEND_INVITES_JSON]),
            pendingPairTokens = parsePendingPairs(p[Keys.PENDING_PAIRS_JSON]),
            dailyShareHistory = parseDailyHistory(p[Keys.DAILY_SHARE_HISTORY_JSON]),
            thanksHistory = parseThanksHistory(p[Keys.THANKS_HISTORY_JSON]),
        )
    }

    suspend fun getOrCreateIdentity(): PeerIdentity = identityMutex.withLock {
        val existing = ds.data.first()
        val ikPriv = existing[Keys.IK_PRIV]
        val ikPub = existing[Keys.IK_PUB]
        val ekPriv = existing[Keys.EK_PRIV]
        val ekPub = existing[Keys.EK_PUB]
        val ekValid = existing[Keys.EK_VALID_UNTIL]
        val ekSig = existing[Keys.EK_SIG]
        if (ikPriv != null && ikPub != null && ekPriv != null && ekPub != null && ekValid != null && ekSig != null) {
            val (ikPrivPlain, ikNeedsMigration) = KeystoreSecretBox.decrypt(ikPriv)
            val (ekPrivPlain, ekNeedsMigration) = KeystoreSecretBox.decrypt(ekPriv)
            if (ikNeedsMigration || ekNeedsMigration) {
                ds.edit { p ->
                    p[Keys.IK_PRIV] = KeystoreSecretBox.encrypt(ikPrivPlain)
                    p[Keys.EK_PRIV] = KeystoreSecretBox.encrypt(ekPrivPlain)
                }
            }
            return@withLock PeerIdentity(
                ikPriv = TelepatCrypto.decodeB64(ikPrivPlain),
                ikPub = TelepatCrypto.decodeB64(ikPub),
                ekPriv = TelepatCrypto.decodeB64(ekPrivPlain),
                ekPub = TelepatCrypto.decodeB64(ekPub),
                ekValidUntil = ekValid,
                ekSig = TelepatCrypto.decodeB64(ekSig),
            )
        }
        val created = TelepatCrypto.generateIdentity()
        val encIkPriv = KeystoreSecretBox.encrypt(TelepatCrypto.encodeB64(created.ikPriv))
        val encEkPriv = KeystoreSecretBox.encrypt(TelepatCrypto.encodeB64(created.ekPriv))
        ds.edit { p ->
            p[Keys.IK_PRIV] = encIkPriv
            p[Keys.IK_PUB] = created.ikPubB64
            p[Keys.EK_PRIV] = encEkPriv
            p[Keys.EK_PUB] = created.ekPubB64
            p[Keys.EK_VALID_UNTIL] = created.ekValidUntil
            p[Keys.EK_SIG] = created.ekSigB64
        }
        created
    }

    suspend fun completeOnboarding(
        deviceName: String,
        coordUrl: String = "",
        invite: String = "",
        publicExit: Boolean? = null,
    ) {
        ds.edit { p ->
            p[Keys.ONBOARDING_DONE] = true
            p[Keys.LEGAL_ACCEPTED_AT_MS] = System.currentTimeMillis()
            if (deviceName.isNotBlank()) p[Keys.DEVICE_NAME] = deviceName.trim().take(32)
            if (coordUrl.isNotBlank()) p[Keys.COORD_URL] = coordUrl.trim()
            if (invite.isNotBlank()) p[Keys.COORD_INVITE] = invite.trim()
            if (publicExit != null) {
                p[Keys.PUBLIC_EXIT] = publicExit
                p[Keys.SHARING_AUDIENCE_CHOSEN] = true
            }
        }
    }

    suspend fun resetOnboarding() {
        ds.edit { p -> p[Keys.ONBOARDING_DONE] = false }
    }

    suspend fun setCoordinator(url: String, invite: String) {
        ds.edit { p ->
            p[Keys.COORD_URL] = url.trim()
            p[Keys.COORD_INVITE] = invite.trim()
        }
    }

    suspend fun clearConsumedInvite() {
        ds.edit { p -> p[Keys.COORD_INVITE] = "" }
    }

    suspend fun setSelectedPeer(peerId: String) {
        ds.edit { p -> p[Keys.SELECTED_PEER_ID] = peerId }
    }

    suspend fun setSeedEnabled(enabled: Boolean) {
        ds.edit { p -> p[Keys.SEED_ENABLED] = enabled }
    }

    suspend fun setDeviceName(name: String) {
        val clean = name.trim()
            .filter { ch -> ch.code >= 0x20 && ch.code != 0x7F && ch != '<' && ch != '>' && ch != '&' }
            .trim()
            .take(32)
        if (clean.isBlank()) return
        ds.edit { p -> p[Keys.DEVICE_NAME] = clean }
    }

    suspend fun setSharingAudience(publicExit: Boolean) {
        ds.edit { p ->
            p[Keys.PUBLIC_EXIT] = publicExit
            p[Keys.SHARING_AUDIENCE_CHOSEN] = true
        }
    }

    suspend fun updateLimits(transform: (SeederLimits) -> SeederLimits) {
        ds.edit { p ->
            val current = SeederLimits(
                dailyVolumeLimitMb = p[Keys.DAILY_VOLUME_LIMIT_MB] ?: 0L,
                speedLimitMbps = p[Keys.SPEED_LIMIT_MBPS] ?: SeederLimits.DEFAULT_OPTIMAL_SPEED_MBPS,
                wifiOnly = p[Keys.WIFI_ONLY] ?: false,
                chargingOnly = p[Keys.CHARGING_ONLY] ?: false,
                pauseOnForeignVpn = p[Keys.PAUSE_ON_FOREIGN_VPN] ?: false,
                minBatteryPct = p[Keys.MIN_BATTERY_PCT] ?: 25,
                maxClients = p[Keys.MAX_CLIENTS] ?: 3,
                publicExit = p[Keys.PUBLIC_EXIT] ?: false,
            )
            val next = transform(current)
            p[Keys.DAILY_VOLUME_LIMIT_MB] = next.dailyVolumeLimitMb.coerceAtLeast(0L)
            p[Keys.SPEED_LIMIT_MBPS] = next.speedLimitMbps.coerceIn(0, 100)
            p[Keys.WIFI_ONLY] = next.wifiOnly
            p[Keys.CHARGING_ONLY] = next.chargingOnly
            p[Keys.PAUSE_ON_FOREIGN_VPN] = next.pauseOnForeignVpn
            p[Keys.MIN_BATTERY_PCT] = next.minBatteryPct.coerceIn(10, 80)
            p[Keys.MAX_CLIENTS] = next.maxClients.coerceIn(1, 10)
            p[Keys.PUBLIC_EXIT] = next.publicExit
            if (next.publicExit != current.publicExit) {
                p[Keys.SHARING_AUDIENCE_CHOSEN] = true
            }
        }
    }

    suspend fun addTrustedPeer(peer: TrustedPeer) {
        ds.edit { p ->
            val list = parseTrustedPeers(p[Keys.TRUSTED_PEERS_JSON]).toMutableList()
            list.removeAll { it.peerId == peer.peerId }
            list.add(peer)
            p[Keys.TRUSTED_PEERS_JSON] = encodeTrustedPeers(list)
            val revoked = parseStringSet(p[Keys.REVOKED_PEERS_JSON]).toMutableSet()
            if (revoked.remove(peer.peerId)) {
                p[Keys.REVOKED_PEERS_JSON] = encodeStringSet(revoked)
            }
        }
    }

    suspend fun removeTrustedPeer(peerId: String) {
        ds.edit { p ->
            val list = parseTrustedPeers(p[Keys.TRUSTED_PEERS_JSON]).filterNot { it.peerId == peerId }
            p[Keys.TRUSTED_PEERS_JSON] = encodeTrustedPeers(list)
            val pairs = parsePendingPairs(p[Keys.PENDING_PAIRS_JSON]).toMutableMap()
            if (pairs.remove(peerId) != null) {
                p[Keys.PENDING_PAIRS_JSON] = encodePendingPairs(pairs)
            }
            if (peerId.isNotBlank()) {
                val revoked = parseStringSet(p[Keys.REVOKED_PEERS_JSON]).toMutableList()
                revoked.remove(peerId)
                revoked.add(peerId)
                val bounded = if (revoked.size > 500) revoked.takeLast(500) else revoked
                p[Keys.REVOKED_PEERS_JSON] = encodeStringSet(bounded.toSet())
            }
        }
    }

    suspend fun renameTrustedPeer(peerId: String, newName: String) {
        val clean = newName.trim()
            .filter { ch -> ch.code >= 0x20 && ch.code != 0x7F && ch != '<' && ch != '>' && ch != '&' }
            .trim()
            .take(32)
        if (clean.isBlank()) return
        ds.edit { p ->
            val list = parseTrustedPeers(p[Keys.TRUSTED_PEERS_JSON]).map { peer ->
                if (peer.peerId == peerId) peer.copy(name = clean) else peer
            }
            p[Keys.TRUSTED_PEERS_JSON] = encodeTrustedPeers(list)
        }
    }

    suspend fun addFriendInviteToken(token: String, expiresAtSec: Long) {
        if (token.length < 16) return
        val now = System.currentTimeMillis() / 1000L
        ds.edit { p ->
            val kept = parseFriendInvites(p[Keys.FRIEND_INVITES_JSON])
                .filter { it.expiresAtSec > now && it.token != token }
                .takeLast(63) + FriendInviteToken(token, expiresAtSec)
            p[Keys.FRIEND_INVITES_JSON] = encodeFriendInvites(kept)
        }
    }

    suspend fun consumeFriendInviteToken(token: String) {
        if (token.isBlank()) return
        ds.edit { p ->
            val kept = parseFriendInvites(p[Keys.FRIEND_INVITES_JSON]).filterNot { it.token == token }
            p[Keys.FRIEND_INVITES_JSON] = encodeFriendInvites(kept)
        }
    }

    suspend fun setPendingPair(peerId: String, token: String) {
        if (peerId.isBlank() || token.length < 16) return
        ds.edit { p ->
            val pairs = parsePendingPairs(p[Keys.PENDING_PAIRS_JSON]).toMutableMap()
            pairs[peerId] = token
            p[Keys.PENDING_PAIRS_JSON] = encodePendingPairs(pairs)
        }
    }

    suspend fun clearPendingPair(peerId: String) {
        ds.edit { p ->
            val pairs = parsePendingPairs(p[Keys.PENDING_PAIRS_JSON]).toMutableMap()
            if (pairs.remove(peerId) != null) {
                p[Keys.PENDING_PAIRS_JSON] = encodePendingPairs(pairs)
            }
        }
    }

    suspend fun addSeededBytes(delta: Long) {
        if (delta <= 0L) return
        ds.edit { p ->
            p[Keys.LIFETIME_SEEDED_BYTES] = (p[Keys.LIFETIME_SEEDED_BYTES] ?: 0L) + delta
        }
    }

    suspend fun updateThanksCount(total: Long) {
        ds.edit { p ->
            val prev = p[Keys.LIFETIME_THANKS] ?: 0L
            p[Keys.LIFETIME_THANKS] = maxOf(prev, total)
        }
    }

    suspend fun recordDailySeedBytes(dateIso: String, deltaBytes: Long) {
        if (dateIso.isBlank() || deltaBytes <= 0L) return
        ds.edit { p ->
            val map = parseDailyHistory(p[Keys.DAILY_SHARE_HISTORY_JSON]).toMutableMap()
            val cur = map[dateIso] ?: DailyShareStat(dateIso)
            map[dateIso] = cur.copy(bytes = cur.bytes + deltaBytes)
            p[Keys.DAILY_SHARE_HISTORY_JSON] = encodeDailyHistory(pruneDailyHistory(map))
        }
    }

    suspend fun recordDailyHelpedPeers(dateIso: String, peerIds: Collection<String>) {
        if (dateIso.isBlank() || peerIds.isEmpty()) return
        ds.edit { p ->
            val storedDate = p[Keys.TODAY_PEOPLE_DATE]
            val existingIds = if (storedDate == dateIso) {
                parseStringSet(p[Keys.TODAY_PEOPLE_IDS_JSON]).toMutableSet()
            } else {
                mutableSetOf()
            }
            val beforeSize = existingIds.size
            for (pid in peerIds) {
                if (pid.isNotBlank() && existingIds.size < 500) {
                    existingIds.add(pid)
                }
            }
            if (storedDate != dateIso || existingIds.size != beforeSize) {
                p[Keys.TODAY_PEOPLE_DATE] = dateIso
                p[Keys.TODAY_PEOPLE_IDS_JSON] = encodeStringSet(existingIds)
                val map = parseDailyHistory(p[Keys.DAILY_SHARE_HISTORY_JSON]).toMutableMap()
                val cur = map[dateIso] ?: DailyShareStat(dateIso)
                map[dateIso] = cur.copy(peopleCount = maxOf(cur.peopleCount, existingIds.size))
                p[Keys.DAILY_SHARE_HISTORY_JSON] = encodeDailyHistory(pruneDailyHistory(map))
            }
        }
    }

    suspend fun recordThanksEvents(events: List<ThanksRecord>) {
        if (events.isEmpty()) return
        ds.edit { p ->
            val existing = parseThanksHistory(p[Keys.THANKS_HISTORY_JSON])
            val merged = LinkedHashMap<String, ThanksRecord>()
            for (ev in existing + events) {
                if (ev.tsSec <= 0L) continue
                val key = "${ev.tsSec}|${ev.fromName}|${ev.fromCountry}"
                merged[key] = ev
            }
            val sorted = merged.values
                .sortedByDescending { it.tsSec }
                .take(60)
            p[Keys.THANKS_HISTORY_JSON] = encodeThanksHistory(sorted)
        }
    }

    private fun defaultDeviceName(): String {
        val model = android.os.Build.MODEL.orEmpty().trim()
        return model.ifEmpty { "Android" }
    }

    private fun parseTrustedPeers(raw: String?): List<TrustedPeer> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        TrustedPeer(
                            peerId = o.getString("peer_id"),
                            ikPubB64 = o.getString("ik_pub"),
                            ekPubB64 = o.getString("ek_pub"),
                            ekValidUntil = o.getLong("ek_valid_until"),
                            ekSigB64 = o.getString("ek_sig"),
                            name = o.optString("name", "Friend"),
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeTrustedPeers(peers: List<TrustedPeer>): String {
        val arr = JSONArray()
        for (peer in peers) {
            arr.put(
                JSONObject().apply {
                    put("peer_id", peer.peerId)
                    put("ik_pub", peer.ikPubB64)
                    put("ek_pub", peer.ekPubB64)
                    put("ek_valid_until", peer.ekValidUntil)
                    put("ek_sig", peer.ekSigB64)
                    put("name", peer.name)
                }
            )
        }
        return arr.toString()
    }

    private fun parseFriendInvites(raw: String?): List<FriendInviteToken> {
        if (raw.isNullOrBlank()) return emptyList()
        val now = System.currentTimeMillis() / 1000L
        return runCatching {
            val arr = JSONArray(raw)
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val tok = o.optString("token")
                    val exp = o.optLong("expires_at")
                    if (tok.length >= 16 && exp > now) {
                        add(FriendInviteToken(tok, exp))
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeFriendInvites(list: List<FriendInviteToken>): String {
        val arr = JSONArray()
        for (item in list) {
            arr.put(
                JSONObject().apply {
                    put("token", item.token)
                    put("expires_at", item.expiresAtSec)
                }
            )
        }
        return arr.toString()
    }

    private fun parsePendingPairs(raw: String?): Map<String, String> {
        if (raw.isNullOrBlank()) return emptyMap()
        return runCatching {
            val obj = JSONObject(raw)
            buildMap {
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = obj.optString(k)
                    if (k.isNotBlank() && v.length >= 16) put(k, v)
                }
            }
        }.getOrDefault(emptyMap())
    }

    private fun encodePendingPairs(map: Map<String, String>): String {
        val obj = JSONObject()
        for ((k, v) in map) obj.put(k, v)
        return obj.toString()
    }

    private fun pruneDailyHistory(map: Map<String, DailyShareStat>): Map<String, DailyShareStat> {
        val cutoff = java.time.LocalDate.now().minusDays(95).toString()
        return map.filterKeys { it >= cutoff }
    }

    private fun parseDailyHistory(raw: String?): Map<String, DailyShareStat> {
        if (raw.isNullOrBlank()) return emptyMap()
        return runCatching {
            val arr = JSONArray(raw)
            buildMap(arr.length()) {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val date = o.optString("d")
                    if (date.length == 10) {
                        put(
                            date,
                            DailyShareStat(
                                dateIso = date,
                                bytes = o.optLong("b", 0L).coerceAtLeast(0L),
                                peopleCount = o.optInt("p", 0).coerceAtLeast(0),
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyMap())
    }

    private fun encodeDailyHistory(map: Map<String, DailyShareStat>): String {
        val arr = JSONArray()
        for (entry in map.values.sortedBy { it.dateIso }) {
            arr.put(
                JSONObject().apply {
                    put("d", entry.dateIso)
                    put("b", entry.bytes)
                    put("p", entry.peopleCount)
                }
            )
        }
        return arr.toString()
    }

    private fun parseStringSet(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return runCatching {
            val arr = JSONArray(raw)
            buildSet(arr.length()) {
                for (i in 0 until arr.length()) {
                    val s = arr.optString(i)
                    if (s.isNotBlank()) add(s)
                }
            }
        }.getOrDefault(emptySet())
    }

    private fun encodeStringSet(set: Set<String>): String = JSONArray(set.toList()).toString()

    private fun parseThanksHistory(raw: String?): List<ThanksRecord> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val ts = o.optLong("ts", 0L)
                    if (ts > 0L) {
                        add(
                            ThanksRecord(
                                fromName = o.optString("n", ""),
                                fromCountry = o.optString("c", "ZZ").ifBlank { "ZZ" },
                                tsSec = ts,
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeThanksHistory(list: List<ThanksRecord>): String {
        val arr = JSONArray()
        for (r in list) {
            arr.put(
                JSONObject().apply {
                    put("n", r.fromName)
                    put("c", r.fromCountry)
                    put("ts", r.tsSec)
                }
            )
        }
        return arr.toString()
    }
}
