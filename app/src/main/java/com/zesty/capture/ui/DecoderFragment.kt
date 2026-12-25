// Kotlin, Android 8+, AES/inflate/protobuf decoder tab (port of the standalone Zesty AES Decode app)
package com.zesty.capture.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.Toast
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import com.zesty.capture.R
import com.zesty.capture.ZestyApp
import com.zesty.capture.core.ExternalExport
import com.zesty.capture.core.Root
import com.zesty.capture.databinding.FragmentDecoderBinding
import com.zesty.capture.decoder.DecoderCore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

class DecoderFragment : Fragment() {
    private var _b: FragmentDecoderBinding? = null
    private val b get() = _b!!
    private var lastDoc: JSONObject? = null
    private var busy = false

    override fun onCreateView(i: LayoutInflater, c: ViewGroup?, s: Bundle?): View {
        _b = FragmentDecoderBinding.inflate(i, c, false); return b.root
    }

    override fun onViewCreated(v: View, s: Bundle?) {
        b.statusText.text = "com.zesty.capture.decoder · v${DecoderCore.VERSION}"
        b.btnPaste.setOnClickListener { onPaste() }
        b.btnClearDec.setOnClickListener { onClear() }
        b.btnDecode.setOnClickListener { onDecode() }
        b.btnCopyDec.setOnClickListener { onCopy() }
        b.btnSaveDec.setOnClickListener { onSave() }
        b.btnToZestyDec.setOnClickListener { onExportZesty() }

        val prefs = (requireContext().applicationContext as ZestyApp).prefs
        b.etUdpKey.setText(prefs.udpKeyHex)
        b.etUdpMask.setText(prefs.udpMask)
        b.btnSaveUdpSession.setOnClickListener {
            val key = b.etUdpKey.text.toString().trim()
            val mask = b.etUdpMask.text.toString().trim()
            if (key.isNotEmpty() && (key.length != 32 || !key.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' })) {
                Toast.makeText(requireContext(), "Key must be 32 hex chars (16 bytes)", Toast.LENGTH_SHORT).show(); return@setOnClickListener
            }
            if (mask.isNotEmpty() && (mask.length != 5 || !mask.all { it in '0'..'4' })) {
                Toast.makeText(requireContext(), "Mask must be 5 digits, 0-4", Toast.LENGTH_SHORT).show(); return@setOnClickListener
            }
            prefs.udpKeyHex = key; prefs.udpMask = mask
            Toast.makeText(requireContext(), "UDP session saved", Toast.LENGTH_SHORT).show()
        }
    }

    /** Plain hex mode = no AES/inflate/protobuf guessing: just normalizes whatever text/hex/base64 was pasted into readable hex + ASCII, like a hex editor. */
    private fun isPlainHexMode() = _b?.modeHex?.isChecked == true

    private fun plainHexDecode(text: String): Pair<String, String> {
        val bytes = DecoderCore.parseInput(text)
        val summary = "plain hex · ${bytes.size} bytes"
        return summary to com.zesty.capture.core.BodyView.hexDump(bytes, maxBytes = 1_000_000)
    }

    private fun onPaste() {
        val cm = requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = cm.primaryClip?.getItemAt(0)?.coerceToText(requireContext())?.toString()
        if (text.isNullOrBlank()) { b.statusText.text = "clipboard empty"; return }
        b.inputBox.setText(text); b.statusText.text = "pasted"
    }

    private fun onClear() {
        b.inputBox.setText(""); b.summaryBox.text = ""; b.outputBox.text = ""
        lastDoc = null; b.statusText.text = "ready"
    }

    private fun onDecode() {
        if (busy) return
        val text = b.inputBox.text?.toString()?.trim().orEmpty()
        if (text.isEmpty()) { b.statusText.text = "no input"; return }
        busy = true; b.btnDecode.isEnabled = false; b.btnDecode.text = "Decoding…"; b.statusText.text = "decoding…"
        viewLifecycleOwner.lifecycleScope.launch {
            val plainHex = isPlainHexMode()
            val result = withContext(Dispatchers.Default) {
                try {
                    if (plainHex) {
                        val (summary, dump) = plainHexDecode(text)
                        Result.success(Triple(null as JSONObject?, listOf(summary), dump))
                    } else {
                        val data = DecoderCore.parseInput(text)
                        val (doc, lines) = DecoderCore.decode(data)
                        Result.success(Triple(doc, lines, doc.toString(2)))
                    }
                } catch (e: Exception) { Result.failure(e) }
            }
            if (_b == null) return@launch
            busy = false; b.btnDecode.isEnabled = true; b.btnDecode.text = getString(R.string.decode)
            result.fold(
                onSuccess = { (doc, lines, payload) ->
                    b.summaryBox.text = lines.joinToString("\n"); b.outputBox.text = payload; lastDoc = doc
                    b.statusText.text = if (doc == null) "ok · ${lines.firstOrNull() ?: "plain hex"}" else {
                        val nFrames = doc.optJSONArray("frames")?.length() ?: 0
                        val bytes = doc.optJSONObject("source")?.optInt("bytes") ?: 0
                        val fmt = doc.optJSONArray("frames")?.optJSONObject(0)?.optString("format") ?: "?"
                        "ok · $fmt · ${nFrames}f · ${bytes}B"
                    }
                },
                onFailure = { e ->
                    b.summaryBox.text = "${e.javaClass.simpleName}: ${e.message}"; b.outputBox.text = ""
                    lastDoc = null; b.statusText.text = "failed"
                }
            )
        }
    }

    private fun onCopy() {
        val text = b.outputBox.text?.toString().orEmpty()
        if (text.isBlank()) return
        (requireContext().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .setPrimaryClip(ClipData.newPlainText("zesty", text))
        b.statusText.text = "copied"
        Toast.makeText(requireContext(), "Copied", Toast.LENGTH_SHORT).show()
    }

    private fun outputForSave(): Pair<String, String>? {
        val doc = lastDoc
        val text = b.outputBox.text?.toString()
        if (doc == null && text.isNullOrBlank()) return null
        return if (doc != null) doc.toString(2) to "json" else text!! to "txt"
    }

    private fun onSave() {
        val (content, ext) = outputForSave() ?: return toast("Nothing decoded yet")
        viewLifecycleOwner.lifecycleScope.launch {
            val f = withContext(Dispatchers.IO) {
                File(requireContext().cacheDir, "exports/zesty_decode_${System.currentTimeMillis()}.$ext")
                    .also { it.parentFile?.mkdirs(); it.writeText(content) }
            }
            val uri = androidx.core.content.FileProvider.getUriForFile(requireContext(), "${requireContext().packageName}.files", f)
            startActivity(android.content.Intent.createChooser(
                android.content.Intent(android.content.Intent.ACTION_SEND).setType(if (ext == "json") "application/json" else "text/plain")
                    .putExtra(android.content.Intent.EXTRA_STREAM, uri)
                    .addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION), "Save decoded output"))
        }
    }

    private fun onExportZesty() {
        val (content, ext) = outputForSave() ?: return toast("Nothing decoded yet")
        viewLifecycleOwner.lifecycleScope.launch {
            val r = withContext(Dispatchers.IO) {
                if (!Root.isGranted()) null else {
                    val f = File(requireContext().cacheDir, "exports/zesty_decode_${System.currentTimeMillis()}.$ext")
                    f.parentFile?.mkdirs(); f.writeText(content)
                    ExternalExport.ensureBase(); ExternalExport.copyFile(f, "decoded")
                }
            }
            toast(when { r == null -> "Superuser required"; r.ok -> "Saved to ${ExternalExport.pathFor("decoded")}"; else -> "Copy failed: ${r.output.take(150)}" })
        }
    }

    private fun toast(s: String) = Toast.makeText(requireContext(), s, Toast.LENGTH_SHORT).show()

    override fun onDestroyView() { super.onDestroyView(); _b = null }
}
