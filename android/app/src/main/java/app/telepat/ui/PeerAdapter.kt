package app.telepat.ui

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import androidx.annotation.StringRes
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import app.telepat.R
import app.telepat.data.PeerNode
import app.telepat.databinding.ItemPeerRowBinding
import app.telepat.databinding.ItemPeerSectionHeaderBinding
import com.google.android.material.color.MaterialColors

class PeerAdapter(
    private val onClick: (PeerNode) -> Unit,
) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

    private sealed interface Row {
        data class Header(@StringRes val titleRes: Int) : Row
        data class Peer(val node: PeerNode) : Row
    }

    private companion object {
        const val TYPE_HEADER = 0
        const val TYPE_PEER = 1
    }

    private var rows: List<Row> = emptyList()
    private var selectedPeerId: String? = null
    private var connectedPeerId: String? = null

    fun submit(newItems: List<PeerNode>, selectedId: String?, connectedId: String?) {
        val trusted = newItems.filterNot { it.isPublic }
        val open = newItems.filter { it.isPublic }
        val nextRows = buildList {
            if (trusted.isNotEmpty()) {
                add(Row.Header(R.string.connect_peers_header))
                trusted.forEach { add(Row.Peer(it)) }
            }
            if (open.isNotEmpty()) {
                if (trusted.isNotEmpty()) {
                    add(Row.Header(R.string.connect_public_peers_header))
                }
                open.forEach { add(Row.Peer(it)) }
            }
        }
        if (nextRows == rows && selectedId == selectedPeerId && connectedId == connectedPeerId) {
            return
        }
        rows = nextRows
        selectedPeerId = selectedId
        connectedPeerId = connectedId
        notifyDataSetChanged()
    }

    inner class HeaderHolder(val binding: ItemPeerSectionHeaderBinding) : RecyclerView.ViewHolder(binding.root)
    inner class PeerHolder(val binding: ItemPeerRowBinding) : RecyclerView.ViewHolder(binding.root)

    override fun getItemViewType(position: Int): Int = when (rows[position]) {
        is Row.Header -> TYPE_HEADER
        is Row.Peer -> TYPE_PEER
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        return when (viewType) {
            TYPE_HEADER -> HeaderHolder(ItemPeerSectionHeaderBinding.inflate(inflater, parent, false))
            else -> PeerHolder(ItemPeerRowBinding.inflate(inflater, parent, false))
        }
    }

    override fun getItemCount(): Int = rows.size

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        when (val row = rows[position]) {
            is Row.Header -> {
                (holder as HeaderHolder).binding.txtSectionTitle.setText(row.titleRes)
            }
            is Row.Peer -> bindPeer(holder as PeerHolder, row.node)
        }
    }

    private fun bindPeer(holder: PeerHolder, peer: PeerNode) {
        val b = holder.binding
        val ctx = b.root.context
        val isSelected = peer.peerId == selectedPeerId
        val isConnected = peer.peerId == connectedPeerId

        b.txtRowFlag.text = peer.flagEmoji
        b.txtRowName.text = peer.name
        b.imgRowFriendBadge.visibility = if (peer.isPublic) View.GONE else View.VISIBLE

        b.txtRowMeta.text = when {
            isConnected -> "${peer.countryDisplayName} • ${ctx.getString(R.string.status_connected)}"
            peer.online && peer.exitReady -> {
                val ping = if (peer.stats.medianRttMs > 0) " • ${peer.stats.medianRttMs} ms" else ""
                val likes = if (peer.thanksCount > 0) " • ♥ ${peer.thanksCount}" else ""
                "${peer.countryDisplayName}$ping$likes"
            }
            else -> "${peer.countryDisplayName} • ${ctx.getString(R.string.peer_status_offline)}"
        }

        if (peer.online && peer.exitReady && peer.qualityPct > 0) {
            b.txtRowQuality.visibility = View.VISIBLE
            b.txtRowQuality.text = ctx.getString(R.string.peer_quality_badge, peer.qualityPct)
            b.txtRowQuality.setTextColor(
                ContextCompat.getColor(
                    ctx,
                    when {
                        peer.qualityPct >= 80 -> R.color.quality_high
                        peer.qualityPct >= 50 -> R.color.quality_medium
                        else -> R.color.quality_low
                    },
                )
            )
        } else {
            b.txtRowQuality.visibility = View.VISIBLE
            b.txtRowQuality.setText(if (peer.online) R.string.peer_status_online else R.string.peer_status_offline)
            b.txtRowQuality.setTextColor(
                ContextCompat.getColor(
                    ctx,
                    if (peer.online) R.color.quality_high else R.color.md_theme_outline,
                )
            )
        }

        val bgAttr = when {
            isConnected -> com.google.android.material.R.attr.colorPrimaryContainer
            isSelected -> com.google.android.material.R.attr.colorSecondaryContainer
            else -> com.google.android.material.R.attr.colorSurfaceContainerLow
        }
        b.peerRowCard.setCardBackgroundColor(MaterialColors.getColor(b.peerRowCard, bgAttr, 0xFF1D2024.toInt()))
        b.peerRowCard.setOnClickListener { onClick(peer) }
    }
}
