// Kotlin, Android 8+, saved capture sessions
package com.zesty.capture.ui

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.zesty.capture.core.ExternalExport
import com.zesty.capture.core.FlowStore
import com.zesty.capture.core.Root
import com.zesty.capture.databinding.FragmentSessionsBinding
import com.zesty.capture.databinding.ItemSessionBinding
import com.zesty.capture.model.SessionMeta
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.DateFormat
import java.util.Date

class SessionsFragment : Fragment() {
    private var _b: FragmentSessionsBinding? = null
    private val b get() = _b!!
    private val adapter = Adapter()

    override fun onCreateView(i: LayoutInflater, c: ViewGroup?, s: Bundle?): View {
        _b = FragmentSessionsBinding.inflate(i, c, false); return b.root
    }

    override fun onViewCreated(v: View, s: Bundle?) {
        b.rvSessions.layoutManager = LinearLayoutManager(requireContext())
        b.rvSessions.adapter = adapter
        reload()
    }

    private fun reload() {
        viewLifecycleOwner.lifecycleScope.launch {
            val l = withContext(Dispatchers.IO) { FlowStore.listSessions() }
            if (_b == null) return@launch
            adapter.items = l; adapter.notifyDataSetChanged()
            b.emptyBox.visibility = if (l.isEmpty()) View.VISIBLE else View.GONE
        }
    }

    private fun open(m: SessionMeta) {
        viewLifecycleOwner.lifecycleScope.launch {
            val ok = withContext(Dispatchers.IO) { FlowStore.open(m.id) }
            if (!ok) toast("Cannot open while capturing") else (activity as? MainActivity)?.goToCapture()
        }
    }

    private fun har(m: SessionMeta) {
        viewLifecycleOwner.lifecycleScope.launch {
            val f = withContext(Dispatchers.IO) {
                if (!FlowStore.open(m.id)) null
                else FlowStore.exportHar(File(requireContext().cacheDir, "exports/${m.id}.har"))
            }
            if (f == null) { toast("Cannot export while capturing"); return@launch }
            val uri = FileProvider.getUriForFile(requireContext(), "${requireContext().packageName}.files", f)
            startActivity(Intent.createChooser(
                Intent(Intent.ACTION_SEND).setType("application/json").putExtra(Intent.EXTRA_STREAM, uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "Export HAR"))
        }
    }

    private fun toZesty(m: SessionMeta) {
        viewLifecycleOwner.lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                if (!Root.isGranted()) null else {
                    ExternalExport.ensureBase()
                    ExternalExport.copyDir(FlowStore.sessionDir(m.id), "sessions", m.id)
                }
            }
            toast(when {
                r == null -> "Superuser required"
                r.ok -> "Exported full session to ${ExternalExport.pathFor("sessions", m.id)}"
                else -> "Export failed: ${r.output.take(150)}"
            })
        }
    }

    private fun delete(m: SessionMeta) {
        AlertDialog.Builder(requireContext())
            .setTitle("Delete session?").setMessage("${m.label} — ${m.flowCount} requests will be removed.")
            .setPositiveButton("Delete") { _, _ -> FlowStore.delete(m.id); reload() }
            .setNegativeButton("Cancel", null).show()
    }

    private fun toast(s: String) = Toast.makeText(requireContext(), s, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() { super.onDestroyView(); _b = null }

    private inner class Adapter : RecyclerView.Adapter<Adapter.VH>() {
        var items: List<SessionMeta> = emptyList()
        inner class VH(val b: ItemSessionBinding) : RecyclerView.ViewHolder(b.root)
        override fun onCreateViewHolder(p: ViewGroup, t: Int) = VH(ItemSessionBinding.inflate(LayoutInflater.from(p.context), p, false))
        override fun getItemCount() = items.size
        override fun onBindViewHolder(h: VH, i: Int) {
            val m = items[i]
            h.b.tvTitle.text = m.label.ifEmpty { m.pkg }
            val df = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
            h.b.tvSub.text = "${m.pkg}\n${df.format(Date(m.startedAt))} · ${m.flowCount} requests" +
                if (m.endedAt == 0L) " · (interrupted)" else ""
            h.b.btnOpen.setOnClickListener { open(m) }
            h.b.btnHarS.setOnClickListener { har(m) }
            h.b.btnZesty.setOnClickListener { toZesty(m) }
            h.b.btnDelete.setOnClickListener { delete(m) }
        }
    }
}
