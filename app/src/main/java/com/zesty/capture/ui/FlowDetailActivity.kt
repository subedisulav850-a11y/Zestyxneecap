// Kotlin, Android 8+, request / response viewer
package com.zesty.capture.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.os.Bundle
import android.view.View
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import androidx.lifecycle.lifecycleScope
import com.zesty.capture.core.BodyView
import com.zesty.capture.core.FlowStore
import com.zesty.capture.databinding.ActivityFlowDetailBinding
import com.zesty.capture.model.Flow
import com.zesty.capture.model.Header
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class FlowDetailActivity : AppCompatActivity() {
    private lateinit var b: ActivityFlowDetailBinding
    private var flow: Flow? = null
    private var resBytes: ByteArray? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityFlowDetailBinding.inflate(layoutInflater)
        setContentView(b.root)

        val id = intent.getLongExtra("id", -1)
        val f = FlowStore.snapshot().firstOrNull { it.id == id }
        if (f == null) { finish(); return }
        flow = f

        b.btnBack.setOnClickListener { finish() }
        b.tvTitle.text = "${f.method} ${f.host}${f.target}"
        b.tabs.check(b.tabOverview.id)
        b.tabs.addOnButtonCheckedListener { _, checked, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            b.scrOverview.visibility = if (checked == b.tabOverview.id) View.VISIBLE else View.GONE
            b.scrRequest.visibility = if (checked == b.tabRequest.id) View.VISIBLE else View.GONE
            b.scrResponse.visibility = if (checked == b.tabResponse.id) View.VISIBLE else View.GONE
        }

        b.tvOverview.text = overview(f)
        b.tvReqHeaders.text = headersText("${f.method} ${f.target} ${f.httpVersion}", f.reqHeaders)
        b.tvResHeaders.text = if (f.statusCode > 0) headersText("${f.httpVersion} ${f.statusCode} ${f.statusText}", f.resHeaders) else "(no response)"

        b.btnUrl.setOnClickListener { copy(f.url) }
        b.btnCurl.setOnClickListener { copy(curl(f)) }
        b.btnBody.setOnClickListener { saveBody() }
        b.btnCopyBody.setOnClickListener { copyBody() }

        lifecycleScope.launch {
            val (req, res) = withContext(Dispatchers.IO) {
                BodyView.loadDecoded(FlowStore.bodyFile(f.id, true), f.reqHeader("Content-Encoding"), 8L shl 20) to
                    BodyView.loadDecoded(FlowStore.bodyFile(f.id, false), f.resHeader("Content-Encoding"), 8L shl 20)
            }
            resBytes = res
            b.tvReqBody.text = render(req, f.reqHeader("Content-Type") ?: "", f.reqHeader("Content-Encoding"), f.reqBodySize, f.reqTruncated, "request")
            val ct = f.resHeader("Content-Type") ?: ""
            if (res != null && ct.lowercase().startsWith("image/")) {
                val bmp = withContext(Dispatchers.Default) { BitmapFactory.decodeByteArray(res, 0, res.size) }
                if (bmp != null) { b.ivImage.setImageBitmap(bmp); b.ivImage.visibility = View.VISIBLE }
            }
            b.tvResBody.text = render(res, ct, f.resHeader("Content-Encoding"), f.resBodySize, f.resTruncated, "response")
        }
    }

    private fun headersText(first: String, h: List<Header>) =
        first + "\n" + h.joinToString("\n") { "${it.name}: ${it.value}" }

    private fun overview(f: Flow): String {
        val df = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)
        return buildString {
            appendLine("URL      ${f.url}")
            appendLine("App      ${f.appPackage}")
            appendLine("Method   ${f.method}")
            appendLine("Status   ${if (f.statusCode > 0) "${f.statusCode} ${f.statusText}" else "—"}")
            appendLine("Started  ${df.format(Date(f.startedAt))}")
            appendLine("Duration ${if (f.inProgress) "in progress" else "${f.durationMs} ms"}")
            if (f.firstByteAt > 0) appendLine("TTFB     ${f.firstByteAt - f.startedAt} ms")
            appendLine("Request  ${BodyView.human(f.reqBodySize)}${if (f.reqTruncated) " (stored part truncated)" else ""}")
            appendLine("Response ${BodyView.human(f.resBodySize)}${if (f.resTruncated) " (stored part truncated)" else ""}")
            if (f.tlsProtocol.isNotEmpty()) { appendLine("TLS      ${f.tlsProtocol}"); appendLine("Cipher   ${f.tlsCipher}") }
            if (f.note.isNotEmpty()) appendLine("Note     ${f.note}")
            if (f.error.isNotEmpty()) appendLine("Error    ${f.error}")
        }
    }

    private fun render(body: ByteArray?, ct: String, ce: String?, size: Long, trunc: Boolean, side: String): String {
        if (body == null) return if (size == 0L) "(no $side body)" else "(body file missing)"
        val sb = StringBuilder()
        if (trunc) sb.appendLine("[stored body truncated at configured limit]\n")
        if (BodyView.isUnsupportedEncoding(ce)) {
            sb.appendLine("[Content-Encoding: $ce cannot be decoded on-device; showing raw bytes]\n")
            sb.append(BodyView.hexDump(body)); return sb.toString()
        }
        if (BodyView.looksText(ct, body)) {
            val text = String(body, Charsets.UTF_8)
            val shown = if (text.length > 400_000) text.substring(0, 400_000) + "\n… (view truncated)" else text
            sb.append(BodyView.prettyJsonOrNull(shown) ?: shown)
        } else sb.append(BodyView.hexDump(body))
        return sb.toString()
    }

    private fun curl(f: Flow): String {
        val sb = StringBuilder("curl -i -X ${f.method} ${shq(f.url)}")
        for (h in f.reqHeaders) {
            if (h.name.equals("Host", true) || h.name.equals("Content-Length", true)) continue
            sb.append(" \\\n  -H ").append(shq("${h.name}: ${h.value}"))
        }
        val body = BodyView.loadDecoded(FlowStore.bodyFile(f.id, true), f.reqHeader("Content-Encoding"), 1L shl 20)
        if (body != null && BodyView.looksText(f.reqHeader("Content-Type") ?: "", body))
            sb.append(" \\\n  --data-raw ").append(shq(String(body, Charsets.UTF_8)))
        return sb.toString()
    }

    private fun shq(s: String) = "'" + s.replace("'", "'\\''") + "'"

    private fun copy(text: String) {
        (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager).setPrimaryClip(ClipData.newPlainText("zesty", text))
        Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show()
    }

    private fun copyBody() {
        val f = flow ?: return
        val data = resBytes
        if (data == null) { Toast.makeText(this, "No response body", Toast.LENGTH_SHORT).show(); return }
        val ct = f.resHeader("Content-Type") ?: ""
        if (!BodyView.looksText(ct, data)) { Toast.makeText(this, "Binary body — use Save body instead", Toast.LENGTH_SHORT).show(); return }
        copy(String(data, Charsets.UTF_8))
    }

    private fun saveBody() {
        val f = flow ?: return
        val data = resBytes ?: return Toast.makeText(this, "No response body", Toast.LENGTH_SHORT).show()
        val ext = when {
            (f.resHeader("Content-Type") ?: "").contains("json") -> "json"
            (f.resHeader("Content-Type") ?: "").startsWith("image/png") -> "png"
            (f.resHeader("Content-Type") ?: "").startsWith("image/jpeg") -> "jpg"
            (f.resHeader("Content-Type") ?: "").contains("html") -> "html"
            else -> "bin"
        }
        lifecycleScope.launch {
            val out = withContext(Dispatchers.IO) {
                File(cacheDir, "exports/body-${f.id}.$ext").also { it.parentFile?.mkdirs(); it.writeBytes(data) }
            }
            val uri = FileProvider.getUriForFile(this@FlowDetailActivity, "$packageName.files", out)
            startActivity(Intent.createChooser(
                Intent(Intent.ACTION_SEND).setType("*/*").putExtra(Intent.EXTRA_STREAM, uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), "Save body"))
        }
    }
}
