// Kotlin, Android 8+, flow list + on-disk session storage (jsonl + body files) + HAR export
package com.zesty.capture.core

import android.content.Context
import com.zesty.capture.model.Flow
import com.zesty.capture.model.SessionMeta
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicLong

object FlowStore {
    private lateinit var root: File
    private val lock = Any()
    private val list = ArrayList<Flow>()
    private val nextId = AtomicLong(1)
    private var out: FileOutputStream? = null

    /** Bumped on every change; UI collects this and re-reads [snapshot]. */
    val version = MutableStateFlow(0L)

    @Volatile var current: SessionMeta? = null; private set
    @Volatile var live = false; private set
    @Volatile var maxBodyBytes = 16L * 1024 * 1024
    @Volatile var totalBytes = 0L

    fun init(ctx: Context) {
        if (!::root.isInitialized) root = File(ctx.applicationContext.filesDir, "sessions").also { it.mkdirs() }
    }

    fun snapshot(): List<Flow> = synchronized(lock) { ArrayList(list) }
    fun count(): Int = synchronized(lock) { list.size }

    // ---- live capture ----
    fun beginLive(pkg: String, label: String): SessionMeta {
        synchronized(lock) {
            closeFile()
            list.clear(); nextId.set(1); totalBytes = 0
            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val meta = SessionMeta("${stamp}_$pkg", pkg, label, System.currentTimeMillis(), 0, 0)
            sessionDir(meta.id).mkdirs(); File(sessionDir(meta.id), "bodies").mkdirs()
            out = FileOutputStream(File(sessionDir(meta.id), "flows.jsonl"), true)
            current = meta; live = true
            writeMeta(meta)
        }
        version.value++
        return meta()
    }

    private fun meta() = current!!

    fun endLive() {
        synchronized(lock) {
            val m = current ?: return
            m.endedAt = System.currentTimeMillis(); m.flowCount = list.size
            closeFile(); writeMeta(m); live = false
        }
        version.value++
    }

    fun newFlow(): Flow {
        val f = Flow(nextId.getAndIncrement(), System.currentTimeMillis())
        synchronized(lock) { list.add(f) }
        version.value++
        return f
    }

    fun touch() { version.value++ }

    /** Persist a finished flow (headers, sizes, errors). Body files are already on disk. */
    fun complete(f: Flow) {
        if (f.endedAt == 0L) f.endedAt = System.currentTimeMillis()
        synchronized(lock) {
            try { out?.write((f.toJson().toString() + "\n").toByteArray()); out?.flush() } catch (_: Exception) {}
            totalBytes += f.reqBodySize + f.resBodySize
        }
        version.value++
    }

    fun clear() {
        synchronized(lock) {
            if (live) return
            list.clear(); current = null
        }
        version.value++
    }

    fun bodyFile(flowId: Long, request: Boolean): File {
        val id = current?.id ?: return File(root, "none")
        return File(File(sessionDir(id), "bodies"), "$flowId.${if (request) "req" else "res"}")
    }

    fun openBodySink(flowId: Long, request: Boolean): BodySink =
        BodySink(bodyFile(flowId, request), maxBodyBytes)

    // ---- sessions on disk ----
    fun sessionDir(id: String) = File(root, id)

    private fun writeMeta(m: SessionMeta) {
        try { File(sessionDir(m.id), "meta.json").writeText(m.toJson().toString()) } catch (_: Exception) {}
    }

    private fun closeFile() { try { out?.close() } catch (_: Exception) {}; out = null }

    fun listSessions(): List<SessionMeta> =
        (root.listFiles() ?: emptyArray()).mapNotNull { d ->
            try { SessionMeta.fromJson(JSONObject(File(d, "meta.json").readText())) } catch (_: Exception) { null }
        }.sortedByDescending { it.startedAt }

    /** Saved session -> flow list (only when not capturing). */
    fun open(id: String): Boolean {
        if (live) return false
        val dir = sessionDir(id)
        val meta = try { SessionMeta.fromJson(JSONObject(File(dir, "meta.json").readText())) } catch (_: Exception) { return false }
        val loaded = ArrayList<Flow>()
        try {
            File(dir, "flows.jsonl").forEachLine { l ->
                if (l.isNotBlank()) try { loaded.add(Flow.fromJson(JSONObject(l))) } catch (_: Exception) {}
            }
        } catch (_: Exception) {}
        synchronized(lock) {
            list.clear(); list.addAll(loaded); current = meta
            totalBytes = loaded.sumOf { it.reqBodySize + it.resBodySize }
        }
        version.value++
        return true
    }

    fun delete(id: String) {
        if (live && current?.id == id) return
        sessionDir(id).deleteRecursively()
        if (current?.id == id) clear()
    }

    // ---- HAR 1.2 export ----
    fun exportHar(target: File): File {
        val flows = snapshot()
        val entries = JSONArray()
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US)
        for (f in flows) {
            val reqBody = BodyView.loadDecoded(bodyFile(f.id, true), f.reqHeader("Content-Encoding"), 8L * 1024 * 1024)
            val resBody = BodyView.loadDecoded(bodyFile(f.id, false), f.resHeader("Content-Encoding"), 8L * 1024 * 1024)
            val mime = f.resHeader("Content-Type") ?: ""
            val resText = resBody?.let { if (BodyView.looksText(mime, it)) String(it, Charsets.UTF_8) else null }
            val content = JSONObject().put("size", f.resBodySize).put("mimeType", mime)
            if (resBody != null) {
                if (resText != null) content.put("text", resText)
                else content.put("text", Base64.getEncoder().encodeToString(resBody)).put("encoding", "base64")
            }
            val req = JSONObject().put("method", f.method).put("url", f.url).put("httpVersion", f.httpVersion)
                .put("cookies", JSONArray()).put("headers", harHeaders(f.reqHeaders)).put("queryString", JSONArray())
                .put("headersSize", -1).put("bodySize", f.reqBodySize)
            if (reqBody != null) {
                val rm = f.reqHeader("Content-Type") ?: ""
                val txt = if (BodyView.looksText(rm, reqBody)) String(reqBody, Charsets.UTF_8)
                else Base64.getEncoder().encodeToString(reqBody)
                req.put("postData", JSONObject().put("mimeType", rm).put("text", txt))
            }
            val res = JSONObject().put("status", f.statusCode).put("statusText", f.statusText)
                .put("httpVersion", f.httpVersion).put("cookies", JSONArray())
                .put("headers", harHeaders(f.resHeaders)).put("content", content)
                .put("redirectURL", f.resHeader("Location") ?: "").put("headersSize", -1).put("bodySize", f.resBodySize)
            val dur = f.durationMs.toDouble()
            entries.put(
                JSONObject().put("startedDateTime", iso.format(Date(f.startedAt))).put("time", dur)
                    .put("request", req).put("response", res).put("cache", JSONObject())
                    .put("timings", JSONObject().put("send", 0).put("wait", dur).put("receive", 0))
                    .put("_zestyApp", f.appPackage).put("_zestyError", f.error)
            )
        }
        val har = JSONObject().put(
            "log", JSONObject().put("version", "1.2")
                .put("creator", JSONObject().put("name", "Zesty Capture Proxy").put("version", "1.0.0"))
                .put("entries", entries)
        )
        target.parentFile?.mkdirs()
        target.writeText(har.toString(2))
        return target
    }

    private fun harHeaders(h: List<com.zesty.capture.model.Header>) =
        JSONArray().also { a -> h.forEach { a.put(JSONObject().put("name", it.name).put("value", it.value)) } }
}

/** Writes body bytes to disk, capped at [limit]; keeps counting past the cap. */
class BodySink(private val file: File, private val limit: Long) : OutputStream() {
    private var fos: FileOutputStream? = null
    var total = 0L; private set
    var truncated = false; private set

    override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)

    override fun write(b: ByteArray, off: Int, len: Int) {
        if (len <= 0) return
        val room = (limit - total).coerceAtLeast(0)
        val n = minOf(room, len.toLong()).toInt()
        if (n > 0) {
            if (fos == null) { file.parentFile?.mkdirs(); fos = FileOutputStream(file) }
            fos!!.write(b, off, n)
        }
        if (n < len) truncated = true
        total += len
    }

    override fun close() { try { fos?.close() } catch (_: Exception) {}; fos = null }
}
