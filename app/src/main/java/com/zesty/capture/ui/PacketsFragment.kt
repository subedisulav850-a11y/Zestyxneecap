// Kotlin, Android 8+, raw TCP/UDP packet capture screen — VpnService engine (no root), real relay in TunRelay
package com.zesty.capture.ui

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.fragment.app.Fragment
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.recyclerview.widget.LinearLayoutManager
import com.zesty.capture.R
import com.zesty.capture.ZestyApp
import com.zesty.capture.core.AppEntry
import com.zesty.capture.core.ExternalExport
import com.zesty.capture.core.PacketCapture
import com.zesty.capture.core.Root
import com.zesty.capture.decoder.GameProtocolDecoder
import com.zesty.capture.databinding.FragmentPacketsBinding
import com.zesty.capture.model.Packet
import com.zesty.capture.vpn.TunVpnService
import com.zesty.capture.vpn.VpnCaptureStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class PacketsFragment : Fragment() {
    private var _b: FragmentPacketsBinding? = null
    private val b get() = _b!!
    private val adapter = PacketAdapter { showPacketDialog(it) }
    private var filterApp: AppEntry? = null

    private val vpnPrepare = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == android.app.Activity.RESULT_OK) TunVpnService.start(requireContext(), filterApp?.pkg)
        else toast("VPN permission denied")
    }

    override fun onCreateView(i: LayoutInflater, c: ViewGroup?, s: Bundle?): View {
        _b = FragmentPacketsBinding.inflate(i, c, false); return b.root
    }

    override fun onViewCreated(v: View, s: Bundle?) {
        b.rvPackets.layoutManager = LinearLayoutManager(requireContext())
        b.rvPackets.adapter = adapter

        b.btnPickAppPkt.setOnClickListener {
            if (TunVpnService.status.value is VpnCaptureStatus.Running) { toast("Stop capture first"); return@setOnClickListener }
            AppPickerDialog.show(requireContext(), this, (requireContext().applicationContext as ZestyApp).prefs) {
                filterApp = it; b.btnPickAppPkt.text = it.label
            }
        }
        b.btnSniff.setOnClickListener { toggle() }
        b.swTcp.setOnCheckedChangeListener { _, _ -> renderList() }
        b.swUdp.setOnCheckedChangeListener { _, _ -> renderList() }
        b.btnExportPcap.setOnClickListener { sharePcap() }
        b.btnToZesty.setOnClickListener { toExternal() }

        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch { TunVpnService.status.collect { render(it) } }
                launch { PacketCapture.packets.collect { renderList() } }
            }
        }
    }

    private fun toggle() {
        if (TunVpnService.status.value is VpnCaptureStatus.Running) { TunVpnService.stop(requireContext()); return }
        val prepare = VpnService.prepare(requireContext())
        if (prepare != null) vpnPrepare.launch(prepare) else TunVpnService.start(requireContext(), filterApp?.pkg)
    }

    private fun render(st: VpnCaptureStatus) {
        when (st) {
            is VpnCaptureStatus.Running -> {
                b.btnSniff.text = getString(R.string.stop_sniff)
                b.tvSniffStatus.text = "Capturing ${st.pkg ?: "all apps"} via TUN — " +
                    "${PacketCapture.totalCaptured} packets (TCP ${PacketCapture.tcpCount} / UDP ${PacketCapture.udpCount})"
            }
            is VpnCaptureStatus.Failed -> { b.btnSniff.text = getString(R.string.start_sniff); b.tvSniffStatus.text = "Failed: ${st.message}" }
            VpnCaptureStatus.Idle -> {
                b.btnSniff.text = getString(R.string.start_sniff)
                b.tvSniffStatus.text = PacketCapture.currentFile?.let { "Stopped. ${PacketCapture.totalCaptured} packets in ${it.name}" } ?: ""
            }
        }
    }

    private fun renderList() {
        if (_b == null) return
        val wantTcp = b.swTcp.isChecked; val wantUdp = b.swUdp.isChecked
        val list = PacketCapture.packets.value.asReversed().filter {
            (it.proto == "TCP" && wantTcp) || (it.proto == "UDP" && wantUdp) || (it.proto != "TCP" && it.proto != "UDP")
        }
        adapter.submit(list)
        b.tvEmptyPkt.visibility = if (list.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun showPacketDialog(p: Packet) {
        val ports = if (p.srcPort >= 0) "${p.srcPort} -> ${p.dstPort}" else "-"
        val dir = if (p.outbound) "app -> network" else "network -> app"
        val header = buildString {
            appendLine("${p.proto}  ${p.srcIp} -> ${p.dstIp}  (ports $ports)  [$dir]")
            appendLine("len=${p.len}  flags/type=${p.flagsOrType}")
            appendLine(); append(p.rawHex)
        }
        val tv = textView(header)
        val dlg = AlertDialog.Builder(requireContext()).setTitle("Packet #${p.index}")
            .setView(scrollOf(tv))
            .setPositiveButton("Copy hex") { _, _ -> copyToClipboard(p.rawHex) }
            .setNeutralButton("Close", null)
        if (p.proto == "UDP") dlg.setNegativeButton("Decode (TEA)") { _, _ -> decodeUdp(p) }
        dlg.show()
    }

    private fun decodeUdp(p: Packet) {
        val prefs = (requireContext().applicationContext as ZestyApp).prefs
        val keyHex = prefs.udpKeyHex
        if (keyHex.length != 32) { toast("Set a 32-hex UDP key in the Decoder tab first"); return }
        val key = ByteArray(16) { ((Character.digit(keyHex[it * 2], 16) shl 4) + Character.digit(keyHex[it * 2 + 1], 16)).toByte() }
        val raw = hexToBytes(p.rawHex)
        if (raw.isEmpty()) { toast("No raw bytes (truncated in the live list — pull from the .pcap for this one)"); return }
        val version = (raw[0].toInt() and 0xff) shr 4
        val udpStart = if (version == 4) ((raw[0].toInt() and 0x0f) * 4) + 8 else 40 + 8
        if (udpStart >= raw.size) { toast("Packet too short to contain a UDP payload"); return }
        val payload = raw.copyOfRange(udpStart, raw.size)
        val result = GameProtocolDecoder.decodeUdpPacket(payload, GameProtocolDecoder.Session(key, prefs.udpMask))
        val text = buildString {
            if (!result.ok) append("Not decoded: ${result.error}")
            else {
                appendLine("cmd=${result.cmd} (${result.cmdName})  flags=${result.flags}  ${if (result.encrypted) "ENCRYPTED" else "PLAIN"}")
                appendLine("layout=${result.layout} (${result.type})  crc7=${if (result.crc7Ok) "OK" else "BAD"}")
                appendLine(); append(result.protobuf?.toString(2) ?: "plain hex: ${result.plainHex}")
            }
        }
        val tv = textView(text)
        AlertDialog.Builder(requireContext()).setTitle("UDP decode")
            .setView(scrollOf(tv))
            .setPositiveButton("Copy") { _, _ -> copyToClipboard(text) }
            .setNegativeButton("Close", null).show()
    }

    private fun textView(s: String) = androidx.appcompat.widget.AppCompatTextView(requireContext()).apply {
        text = s; setTextIsSelectable(true); setPadding(32, 24, 32, 24)
        typeface = android.graphics.Typeface.MONOSPACE; textSize = 11f
    }
    private fun scrollOf(v: View) = android.widget.ScrollView(requireContext()).apply { addView(v) }

    private fun hexToBytes(h: String): ByteArray {
        val clean = h.trim(); if (clean.length < 2) return ByteArray(0)
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) out[i] = ((Character.digit(clean[i * 2], 16) shl 4) + Character.digit(clean[i * 2 + 1], 16)).toByte()
        return out
    }

    private fun copyToClipboard(s: String) {
        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
        cm.setPrimaryClip(android.content.ClipData.newPlainText("zesty", s))
        toast("Copied")
    }

    private fun sharePcap() {
        val f = PacketCapture.currentFile
        if (f == null || !f.exists()) return toast("No capture file yet")
        val uri = androidx.core.content.FileProvider.getUriForFile(requireContext(), "${requireContext().packageName}.files", f)
        startActivity(Intent.createChooser(
            Intent(Intent.ACTION_SEND).setType("application/vnd.tcpdump.pcap")
                .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "Export pcap"))
    }

    private fun toExternal() {
        val f = PacketCapture.currentFile
        if (f == null || !f.exists()) return toast("No capture file yet")
        viewLifecycleOwner.lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                if (!Root.isGranted()) null else { ExternalExport.ensureBase(); ExternalExport.copyFile(f, "pcaps") }
            }
            toast(when { r == null -> "Root not available for the external copy (pcap is still on-device; use Export .pcap to share it instead)"
                r.ok -> "Copied to ${ExternalExport.pathFor("pcaps", f.name)}"; else -> "Copy failed: ${r.output.take(150)}" })
        }
    }

    private fun toast(s: String) = Toast.makeText(requireContext(), s, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() { super.onDestroyView(); _b = null }
}
