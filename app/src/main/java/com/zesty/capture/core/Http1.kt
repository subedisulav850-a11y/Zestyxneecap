// Kotlin, Android 8+, HTTP/1.x head parser and body pump (framing-preserving)
package com.zesty.capture.core

import com.zesty.capture.model.Header
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

object Http1 {
    class Head(val startLine: String, val headers: List<Header>, val raw: ByteArray) {
        fun header(n: String) = headers.firstOrNull { it.name.equals(n, true) }?.value
        fun hasToken(n: String, token: String) =
            headers.any { it.name.equals(n, true) && it.value.split(',').any { t -> t.trim().equals(token, true) } }
    }

    enum class Framing { NONE, LENGTH, CHUNKED, UNTIL_CLOSE }

    private const val MAX_HEAD = 128 * 1024

    /** Reads one message head. Returns null if the stream ends before any byte. Raw bytes are kept for exact forwarding. */
    fun readHead(input: InputStream): Head? {
        val buf = ByteArrayOutputStream(512)
        var last4 = 0
        var started = false
        while (true) {
            val b = input.read()
            if (b < 0) {
                if (!started) return null
                throw EOFException("EOF inside message head")
            }
            // tolerate stray CRLF between pipelined messages
            if (!started && (b == '\r'.code || b == '\n'.code)) continue
            started = true
            buf.write(b)
            last4 = (last4 shl 8) or b
            if (last4 == 0x0D0A0D0A || (last4 and 0xFFFF) == 0x0A0A) break
            if (buf.size() > MAX_HEAD) throw EOFException("head too large")
        }
        val raw = buf.toByteArray()
        val text = String(raw, Charsets.ISO_8859_1)
        val lines = text.split("\r\n", "\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) throw EOFException("empty head")
        val headers = ArrayList<Header>()
        for (i in 1 until lines.size) {
            val l = lines[i]
            val c = l.indexOf(':')
            if (c <= 0) continue
            headers.add(Header(l.substring(0, c).trim(), l.substring(c + 1).trim()))
        }
        return Head(lines[0], headers, raw)
    }

    fun requestFraming(h: Head): Pair<Framing, Long> {
        if (h.hasToken("Transfer-Encoding", "chunked")) return Framing.CHUNKED to -1
        val cl = h.header("Content-Length")?.trim()?.toLongOrNull()
        if (cl != null && cl >= 0) return (if (cl == 0L) Framing.NONE else Framing.LENGTH) to cl
        return Framing.NONE to 0
    }

    fun responseFraming(method: String, status: Int, h: Head): Pair<Framing, Long> {
        if (method.equals("HEAD", true) || status in 100..199 || status == 204 || status == 304) return Framing.NONE to 0
        if (h.hasToken("Transfer-Encoding", "chunked")) return Framing.CHUNKED to -1
        val cl = h.header("Content-Length")?.trim()?.toLongOrNull()
        if (cl != null && cl >= 0) return (if (cl == 0L) Framing.NONE else Framing.LENGTH) to cl
        return Framing.UNTIL_CLOSE to -1
    }

    private fun readLineRaw(input: InputStream): ByteArray {
        val bo = ByteArrayOutputStream(32)
        while (true) {
            val b = input.read()
            if (b < 0) throw EOFException("EOF in chunk framing")
            bo.write(b)
            if (b == '\n'.code) break
            if (bo.size() > 8192) throw EOFException("chunk line too long")
        }
        return bo.toByteArray()
    }

    private fun copyExact(input: InputStream, n: Long, out: OutputStream, sink: OutputStream?) {
        val buf = ByteArray(16384); var left = n
        while (left > 0) {
            val r = input.read(buf, 0, minOf(buf.size.toLong(), left).toInt())
            if (r < 0) throw EOFException("EOF in body")
            out.write(buf, 0, r); out.flush()
            sink?.write(buf, 0, r)
            left -= r
        }
    }

    /**
     * Copies a body from [input] to [out] with its original framing intact, and writes the de-framed
     * payload to [sink]. Returns true if the stream was consumed to EOF (connection cannot be reused).
     */
    fun pumpBody(framing: Framing, length: Long, input: InputStream, out: OutputStream, sink: OutputStream?): Boolean {
        when (framing) {
            Framing.NONE -> return false
            Framing.LENGTH -> { copyExact(input, length, out, sink); return false }
            Framing.CHUNKED -> {
                while (true) {
                    val line = readLineRaw(input)
                    out.write(line)
                    val sizeTxt = String(line, Charsets.ISO_8859_1).trim().substringBefore(';').trim()
                    val size = sizeTxt.toLongOrNull(16) ?: throw EOFException("bad chunk size '$sizeTxt'")
                    if (size == 0L) {
                        while (true) { // trailers up to the empty line
                            val t = readLineRaw(input)
                            out.write(t)
                            if (t.size <= 2) break
                        }
                        out.flush()
                        return false
                    }
                    copyExact(input, size, out, sink)
                    out.write(readLineRaw(input)) // CRLF after chunk data
                    out.flush()
                }
            }
            Framing.UNTIL_CLOSE -> {
                val buf = ByteArray(16384)
                while (true) {
                    val r = input.read(buf); if (r < 0) break
                    out.write(buf, 0, r); out.flush(); sink?.write(buf, 0, r)
                }
                return true
            }
        }
    }
}
