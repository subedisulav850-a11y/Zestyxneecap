// Kotlin, Android 8+, packet list adapter
package com.zesty.capture.ui

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.zesty.capture.R
import com.zesty.capture.databinding.ItemPacketBinding
import com.zesty.capture.model.Packet

class PacketAdapter(private val onClick: (Packet) -> Unit) : RecyclerView.Adapter<PacketAdapter.VH>() {
    private var items: List<Packet> = emptyList()
    fun submit(l: List<Packet>) { items = l; notifyDataSetChanged() }
    class VH(val b: ItemPacketBinding) : RecyclerView.ViewHolder(b.root)
    override fun onCreateViewHolder(p: ViewGroup, t: Int) = VH(ItemPacketBinding.inflate(LayoutInflater.from(p.context), p, false))
    override fun getItemCount() = items.size
    override fun onBindViewHolder(h: VH, i: Int) {
        val p = items[i]; val c = h.b.root.context
        h.b.tvProto.text = p.proto
        h.b.tvProto.setTextColor(ContextCompat.getColor(c, when (p.proto) {
            "TCP" -> R.color.p_tcp; "UDP" -> R.color.p_udp; "ICMP", "ICMPv6" -> R.color.p_icmp; else -> R.color.muted
        }))
        val ports = if (p.srcPort >= 0) " :${p.srcPort} → :${p.dstPort}" else ""
        h.b.tvAddr.text = "${p.srcIp}$ports → ${p.dstIp}" + if (p.srcPort >= 0) "" else ""
        h.b.tvFlags.text = p.flagsOrType
        h.b.tvLen.text = "${p.len}B"
        h.b.root.setOnClickListener { onClick(p) }
    }
}
