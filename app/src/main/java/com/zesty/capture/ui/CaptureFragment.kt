// Kotlin, Android 8+, main capture screen
package com.zesty.capture.ui

import android.content.Intent
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.zesty.capture.R
import com.zesty.capture.ZestyApp
import com.zesty.capture.core.AppEntry
import com.zesty.capture.core.AppLoader
import com.zesty.capture.core.BodyView
import com.zesty.capture.core.ExternalExport
import com.zesty.capture.core.FlowStore
import com.zesty.capture.core.Root
import com.zesty.capture.databinding.FragmentCaptureBinding
import com.zesty.capture.model.Flow
import com.zesty.capture.service.CaptureService
import com.zesty.capture.service.CaptureState
import com.zesty.capture.service.CaptureStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class CaptureFragment : Fragment() {
    private var _b: FragmentCaptureBinding? = null
    private val b get() = _b!!
    private val app get() = requireContext().applicationContext as ZestyApp
    private var selected: AppEntry? = null
    private lateinit var adapter: FlowAdapter
    private var filter = ""

    override fun onCreateView(i: LayoutInflater, c: ViewGroup?, s: Bundle?): View {
        _b = FragmentCaptureBinding.inflate(i, c, false)
        return b.root
    }

    override fun onViewCreated(v: View, s: Bundle?) {
        adapter = FlowAdapter { f -> startActivity(Intent(requireContext(), FlowDetailActivity::class.java).putExtra("id", f.id)) }
        b.rvFlows.layoutManager = LinearLayoutManager(requireContext()).apply { stackFromEnd = false }
        b.rvFlows.adapter = adapter

        selected = AppLoader.find(requireContext(), app.prefs.selectedPkg)
        renderSelected()

        b.btnPick.setOnClickListener {
            if (CaptureState.status.value is CaptureStatus.Running) { toast("Stop capture first"); return@setOnClickListener }
            AppPickerDialog.show(requireContext(), this, app.prefs) {
                selected = it; app.prefs.selectedPkg = it.pkg; renderSelected()
            }
        }
        b.btnToggle.setOnClickListener { toggle() }
        b.etFilter.addTextChangedListener(SimpleWatcher { filter = b.etFilter.text.toString().trim().lowercase(); refreshList() })
        b.btnClear.setOnClickListener {
            if (FlowStore.live) toast("Stop capture to clear") else FlowStore.clear()
        }
        b.btnSave.setOnClickListener {
            if (FlowStore.current == null) toast("Nothing captured")
            else toast(if (FlowStore.live) "Live session is saved continuously" else "Session is already stored under Sessions")
        }
        b.btnHar.setOnClickListener { exportHar() }
        b.btnToZestyCap.setOnClickListener { exportToZesty() }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { FlowStore.version.collect { refreshList() } }
                launch { CaptureState.status.collect { renderStatus(it) } }
                launch {
                    val granted = withContext(Dispatchers.IO) { Root.isGranted() }
                    b.tvRoot.text = if (granted) "root ✔" else "no root"
                    b.tvRoot.setTextColor(requireContext().getColor(if (granted) R.color.ok else R.color.danger))
                }
            }
        }
    }

    private fun renderSelected() {
        val e = selected
        if (e == null) {
            b.appLabel.text = getString(R.string.no_app); b.appPkg.text = "—"; b.appIcon.setImageResource(R.drawable.logo)
        } else {
            b.appLabel.text = e.label; b.appPkg.text = "${e.pkg} · uid ${e.uid}"; b.appIcon.setImageDrawable(e.icon)
        }
    }

    private fun toggle() {
        when (CaptureState.status.value) {
            is CaptureStatus.Running -> CaptureService.stop(requireContext())
            is CaptureStatus.Starting, is CaptureStatus.Stopping -> {}
            else -> {
                val e = selected ?: return toast("Select an app first")
                CaptureService.start(requireContext(), e.pkg, e.label, e.uid)
            }
        }
    }

    private fun renderStatus(st: CaptureStatus) {
        when (st) {
            is CaptureStatus.Running -> {
                b.btnToggle.text = getString(R.string.stop_capture); b.btnToggle.isEnabled = true
                b.tvStatus.text = "Capturing ${st.label} — traffic is redirected to the local proxy"
            }
            CaptureStatus.Starting -> { b.btnToggle.isEnabled = false; b.tvStatus.text = "Starting…" }
            CaptureStatus.Stopping -> { b.btnToggle.isEnabled = false; b.tvStatus.text = "Stopping…" }
            is CaptureStatus.Failed -> {
                b.btnToggle.text = getString(R.string.start_capture); b.btnToggle.isEnabled = true
                b.tvStatus.text = "Failed: ${st.message}"
            }
            CaptureStatus.Idle -> {
                b.btnToggle.text = getString(R.string.start_capture); b.btnToggle.isEnabled = true
                b.tvStatus.text = if (FlowStore.current != null) "Stopped. Session stored." else ""
            }
        }
        refreshList()
    }

    private fun refreshList() {
        if (_b == null) return
        val all = FlowStore.snapshot()
        val list = (if (filter.isEmpty()) all else all.filter { matches(it, filter) }).asReversed()
        adapter.submit(list)
        b.tvEmpty.visibility = if (list.isEmpty()) View.VISIBLE else View.GONE
        b.tvStats.text = "${all.size} requests · ${BodyView.human(FlowStore.totalBytes)}" +
            (FlowStore.current?.let { " · ${it.label}" } ?: "")
    }

    private fun matches(f: Flow, q: String) =
        f.host.lowercase().contains(q) || f.target.lowercase().contains(q) ||
            f.method.lowercase() == q || f.statusCode.toString() == q || f.error.lowercase().contains(q)

    private fun exportToZesty() {
        val m = FlowStore.current
        if (m == null) { toast("Nothing captured yet"); return }
        viewLifecycleOwner.lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                if (!Root.isGranted()) null else {
                    ExternalExport.ensureBase()
                    ExternalExport.copyDir(FlowStore.sessionDir(m.id), "sessions", m.id)
                }
            }
            toast(when {
                r == null -> "Superuser required"
                r.ok -> "Exported to ${ExternalExport.pathFor("sessions", m.id)}"
                else -> "Export failed: ${r.output.take(150)}"
            })
        }
    }

    private fun exportHar() {
        if (FlowStore.count() == 0) return toast("Nothing to export")
        viewLifecycleOwner.lifecycleScope.launch {
            val f = withContext(Dispatchers.IO) {
                FlowStore.exportHar(File(requireContext().cacheDir, "exports/zesty-${System.currentTimeMillis()}.har"))
            }
            share(f, "application/json")
        }
    }

    private fun share(f: File, mime: String) {
        val uri = FileProvider.getUriForFile(requireContext(), "${requireContext().packageName}.files", f)
        startActivity(Intent.createChooser(
            Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "Export"))
    }

    private fun toast(m: String) = Toast.makeText(requireContext(), m, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() { super.onDestroyView(); _b = null }
}
