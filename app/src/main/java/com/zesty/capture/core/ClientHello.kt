// Kotlin, Android 8+, minimal TLS ClientHello reader (record framing + SNI extraction)
package com.zesty.capture.core

import java.io.EOFException
import java.io.InputStream

object ClientHello {
    class Parsed(val bytes: ByteArray, val sni: String?)

    /** Reads exactly the first TLS record (must be a handshake record) and extracts server_name. */
    fun read(input: InputStream): Parsed {
        val hdr = readFully(input, 5)
        if (hdr[0].toInt() != 0x16) throw EOFException("not a TLS handshake record")
        val len = ((hdr[3].toInt() and 0xff) shl 8) or (hdr[4].toInt() and 0xff)
        if (len <= 0 || len > 16384 + 2048) throw EOFException("bad record length $len")
        val body = readFully(input, len)
        return Parsed(hdr + body, parseSni(body))
    }

    private fun readFully(i: InputStream, n: Int): ByteArray {
        val b = ByteArray(n); var o = 0
        while (o < n) { val r = i.read(b, o, n - o); if (r < 0) throw EOFException("EOF in ClientHello"); o += r }
        return b
    }

    private fun u8(b: ByteArray, p: Int) = b[p].toInt() and 0xff
    private fun u16(b: ByteArray, p: Int) = (u8(b, p) shl 8) or u8(b, p + 1)

    /** body = handshake message(s) inside the first record. Returns null when no SNI (or fragmented hello). */
    fun parseSni(b: ByteArray): String? {
        try {
            var p = 0
            if (u8(b, p) != 0x01) return null       // client_hello
            p += 4                                   // type + 3-byte length
            p += 2 + 32                              // version + random
            p += 1 + u8(b, p)                        // session id
            p += 2 + u16(b, p)                       // cipher suites
            p += 1 + u8(b, p)                        // compression
            if (p + 2 > b.size) return null
            val extEnd = p + 2 + u16(b, p); p += 2
            while (p + 4 <= extEnd && p + 4 <= b.size) {
                val type = u16(b, p); val len = u16(b, p + 2); p += 4
                if (type == 0x0000) {                // server_name
                    var q = p + 2                    // skip list length
                    while (q + 3 <= p + len) {
                        val nameType = u8(b, q); val nl = u16(b, q + 1); q += 3
                        if (nameType == 0 && q + nl <= b.size) return String(b, q, nl, Charsets.US_ASCII)
                        q += nl
                    }
                    return null
                }
                p += len
            }
        } catch (_: IndexOutOfBoundsException) { }
        return null
    }
}
