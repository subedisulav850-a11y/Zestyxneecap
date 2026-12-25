// Kotlin, Android 8+, request list adapter
package com.zesty.capture.ui

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.zesty.capture.R
import com.zesty.capture.core.BodyView
import com.zesty.capture.databinding.ItemFlowBinding
import com.zesty.capture.model.Flow

class FlowAdapter(private val onClick: (Flow) -> Unit) : RecyclerView.Adapter<FlowAdapter.VH>() {
    private var items: List<Flow> = emptyList()

    fun submit(l: List<Flow>) { items = l; notifyDataSetChanged() }

    class VH(val b: ItemFlowBinding) : RecyclerView.ViewHolder(b.root)

    override fun onCreateViewHolder(p: ViewGroup, t: Int) = VH(ItemFlowBinding.inflate(LayoutInflater.from(p.context), p, false))
    override fun getItemCount() = items.size

    override fun onBindViewHolder(h: VH, i: Int) {
        val f = items[i]
        val c = h.b.root.context
        h.b.tvMethod.text = f.method.ifEmpty { "?" }
        h.b.tvMethod.setTextColor(ContextCompat.getColor(c, when (f.method) {
            "GET" -> R.color.m_get; "POST" -> R.color.m_post; "PUT", "PATCH" -> R.color.m_put
            "DELETE" -> R.color.m_delete; else -> R.color.m_other
        }))
        h.b.tvHost.text = (if (f.scheme == "https" || f.scheme == "wss") "🔒 " else "") + f.host
        h.b.tvPath.text = f.target.ifEmpty { f.error.ifEmpty { f.note } }
        val meta = StringBuilder()
        if (f.inProgress) meta.append("in progress") else meta.append("${f.durationMs} ms")
        if (f.resBodySize > 0) meta.append(" · ↓ ${BodyView.human(f.resBodySize)}")
        if (f.reqBodySize > 0) meta.append(" · ↑ ${BodyView.human(f.reqBodySize)}")
        if (f.error.isNotEmpty()) meta.append(" · error")
        h.b.tvMeta.text = meta
        val code = f.statusCode
        h.b.tvStatusCode.text = if (code > 0) code.toString() else if (f.error.isNotEmpty()) "ERR" else "…"
        h.b.tvStatusCode.setTextColor(ContextCompat.getColor(c, when {
            code in 200..299 -> R.color.s_2xx; code in 300..399 -> R.color.s_3xx
            code in 400..499 -> R.color.s_4xx; code >= 500 || f.error.isNotEmpty() -> R.color.s_5xx
            else -> R.color.muted
        }))
        h.b.root.setOnClickListener { onClick(f) }
    }
}
