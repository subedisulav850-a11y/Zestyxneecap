// Kotlin, Android 8+, body decoding helpers for the viewer and HAR export
package com.zesty.capture.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

object BodyView {
    /** Reads the stored body and undoes gzip/deflate. Returns null when no body file. br/zstd are returned raw. */
    fun loadDecoded(f: File, contentEncoding: String?, maxBytes: Long): ByteArray? {
        if (!f.exists()) return null
        val raw = f.inputStream().use { readCapped(it, maxBytes) }
        return decode(raw, contentEncoding)
    }

    fun decode(raw: ByteArray, contentEncoding: String?): ByteArray {
        val enc = contentEncoding?.trim()?.lowercase() ?: return raw
        return try {
            when {
                enc.contains("gzip") -> GZIPInputStream(ByteArrayInputStream(raw)).use { readCapped(it, 64L * 1024 * 1024) }
                enc.contains("deflate") -> try {
                    InflaterInputStream(ByteArrayInputStream(raw)).use { readCapped(it, 64L * 1024 * 1024) }
                } catch (_: Exception) {
                    InflaterInputStream(ByteArrayInputStream(raw), Inflater(true)).use { readCapped(it, 64L * 1024 * 1024) }
                }
                else -> raw
            }
        } catch (_: Exception) { raw }
    }

    fun isUnsupportedEncoding(ce: String?): Boolean {
        val e = ce?.lowercase() ?: return false
        return e.contains("br") || e.contains("zstd")
    }

    private fun readCapped(i: InputStream, max: Long): ByteArray {
        val bo = ByteArrayOutputStream(); val buf = ByteArray(16384); var total = 0L
        while (true) {
            val n = i.read(buf); if (n < 0) break
            bo.write(buf, 0, n); total += n
            if (total >= max) break
        }
        return bo.toByteArray()
    }

    fun looksText(contentType: String, bytes: ByteArray): Boolean {
        val ct = contentType.lowercase()
        if (ct.startsWith("text/") || ct.contains("json") || ct.contains("xml") || ct.contains("javascript") ||
            ct.contains("x-www-form-urlencoded") || ct.contains("graphql")) return true
        if (ct.startsWith("image/") || ct.startsWith("video/") || ct.startsWith("audio/") ||
            ct.contains("octet-stream") || ct.contains("protobuf") || ct.contains("zip")) return false
        val n = minOf(bytes.size, 512)
        if (n == 0) return true
        var bad = 0
        for (i in 0 until n) {
            val c = bytes[i].toInt() and 0xff
            if (c == 0 || (c < 32 && c != 9 && c != 10 && c != 13)) bad++
        }
        return bad * 20 < n
    }

    fun prettyJsonOrNull(text: String): String? {
        val t = text.trim()
        return try {
            when {
                t.startsWith("{") -> JSONObject(t).toString(2)
                t.startsWith("[") -> JSONArray(t).toString(2)
                else -> null
            }
        } catch (_: Exception) { null }
    }

    fun hexDump(b: ByteArray, maxBytes: Int = 4096): String {
        val sb = StringBuilder(); val n = minOf(b.size, maxBytes)
        var i = 0
        while (i < n) {
            sb.append("%06x  ".format(i))
            val end = minOf(i + 16, n)
            for (j in i until i + 16) sb.append(if (j < end) "%02x ".format(b[j]) else "   ")
            sb.append(" ")
            for (j in i until end) { val c = b[j].toInt() and 0xff; sb.append(if (c in 32..126) c.toChar() else '.') }
            sb.append('\n'); i += 16
        }
        if (b.size > n) sb.append("… ${b.size - n} more bytes")
        return sb.toString()
    }

    fun human(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024 * 1024 -> "%.1f KB".format(n / 1024.0)
        else -> "%.2f MB".format(n / 1048576.0)
    }
}
