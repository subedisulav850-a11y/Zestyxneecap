// Kotlin, Android 8+, port of the UDP auto-decode from x_udp_decode.py:
// CRC7 check, TEA-CBC (OICQ-style) decrypt, brute-force header-layout search, generic protobuf walk.
// This is NOT the HTTP decoder's AES-CBC pipeline — it's a separate app-layer UDP protocol.
package com.zesty.capture.decoder

import org.json.JSONObject
import kotlin.experimental.xor

object GameProtocolDecoder {
    private val CRC7_TABLE = intArrayOf(
        0,9,18,27,36,45,54,63,72,65,90,83,108,101,126,119,25,16,11,2,61,52,47,38,
        81,88,67,74,117,124,103,110,50,59,32,41,22,31,4,13,122,115,104,97,94,87,76,69,
        43,34,57,48,15,6,29,20,99,106,113,120,71,78,85,92,100,109,118,127,64,73,82,91,
        44,37,62,55,8,1,26,19,125,116,111,102,89,80,75,66,53,60,39,46,17,24,3,10,
        86,95,68,77,114,123,96,105,30,23,12,5,58,51,40,33,79,70,93,84,107,98,121,112,
        7,14,21,28,35,42,49,56,65,72,83,90,101,108,119,126,9,0,27,18,45,36,63,54,
        88,81,74,67,124,117,110,103,16,25,2,11,52,61,38,47,115,122,97,104,87,94,69,76,
        59,50,41,32,31,22,13,4,106,99,120,113,78,71,92,85,34,43,48,57,6,15,20,29,
        37,44,55,62,1,8,19,26,109,100,127,118,73,64,91,82,60,53,46,39,24,17,10,3,
        116,125,102,111,80,89,66,75,23,30,5,12,51,58,33,40,95,86,77,68,123,114,105,96,
        14,7,28,21,42,35,56,49,70,79,84,93,98,107,112,121
    )
    private const val TEA_DELTA = 0x9E3779B9.toInt()
    private const val TEA_ROUNDS = 16

    private val FIELD_SIZES = intArrayOf(1, 2, 2, 1, 2)   // sendOption, cmd, orderId, flags, length
    private val FIELD_NAMES = arrayOf("sendOption", "cmd", "orderId", "flags", "length")
    val CMD_NAMES = mapOf(1 to "HELLO", 2 to "ACK", 3 to "PING", 101 to "SERVER_STATE",
        447 to "MATCH_PROCESS", 448 to "MATCH_LOADING", 849 to "BULK_STATE")

    data class Session(val key: ByteArray, val mask: String) // key = 16 bytes, mask = 5 chars of '0'..'4', a permutation marker

    class DecodedUdp(
        val ok: Boolean, val error: String?, val cmd: Int, val cmdName: String,
        val sendOption: Int, val orderId: Int, val flags: Int, val encrypted: Boolean,
        val crc7Ok: Boolean, val layout: String, val type: String, val plainHex: String,
        val protobuf: JSONObject?
    )

    private fun u8(d: ByteArray, i: Int) = d[i].toInt() and 0xff

    private fun crc7(buf: ByteArray, start: Int): Int {
        var c = 0
        for (i in start until buf.size) c = CRC7_TABLE[((2 * c) xor u8(buf, i)) and 0xFF] and 0x7F
        return c
    }

    private fun teaDec(v0in: Long, v1in: Long, k: LongArray): Pair<Long, Long> {
        val m = 0xFFFFFFFFL
        var v0 = v0in; var v1 = v1in
        var s = (TEA_DELTA.toLong() * TEA_ROUNDS) and m
        repeat(TEA_ROUNDS) {
            v1 = (v1 - ((((v0 shl 4) + k[2]) and m) xor ((v0 + s) and m) xor ((v0 ushr 5) + k[3]))) and m
            v0 = (v0 - ((((v1 shl 4) + k[0]) and m) xor ((v1 + s) and m) xor ((v1 ushr 5) + k[1]))) and m
            s = (s - TEA_DELTA) and m
        }
        return v0 to v1
    }

    private fun u32le(b: ByteArray, off: Int): Long {
        var v = 0L
        for (i in 0 until 4) v = v or ((b[off + i].toLong() and 0xff) shl (8 * i))
        return v
    }
    private fun put32le(v: Long, out: ByteArray, off: Int) {
        for (i in 0 until 4) out[off + i] = ((v shr (8 * i)) and 0xff).toByte()
    }

    /** TEA-CBC as used by the OICQ/mobile-game wire format: XOR-feedback both before and after the TEA block. */
    private fun teaCbcDecrypt(body: ByteArray, key: ByteArray): ByteArray {
        val k = LongArray(4) { u32le(key, it * 4) }
        val out = ByteArray(body.size)
        var prevCipher = ByteArray(8)
        var prevIntermediate = ByteArray(8)
        var i = 0
        while (i < body.size) {
            val x = ByteArray(8) { j -> (body[i + j] xor prevIntermediate[j]) }
            val (a, b) = teaDec(u32le(x, 0), u32le(x, 4), k)
            val d = ByteArray(8).also { put32le(a, it, 0); put32le(b, it, 4) }
            val outBlock = ByteArray(8) { j -> (d[j] xor prevCipher[j]) }
            System.arraycopy(outBlock, 0, out, i, 8)
            prevCipher = body.copyOfRange(i, i + 8)
            prevIntermediate = d
            i += 8
        }
        return out
    }

    private fun oicqUnpad(padded: ByteArray): ByteArray? {
        if (padded.size < 8) return null
        for (i in 0 until 7) if (padded[padded.size - 1 - i].toInt() != 0) return null
        val padLen = padded[0].toInt() and 0x07
        val s = 3 + padLen
        val e = padded.size - 7
        return if (s < e) padded.copyOfRange(s, e) else ByteArray(0)
    }

    /** Generic protobuf varint/LEN walk, nested where a LEN field doesn't decode as printable UTF-8. */
    fun decodeProtobuf(data: ByteArray): JSONObject? {
        val result = JSONObject()
        var offset = 0
        var any = false
        while (offset < data.size) {
            val (header, o1) = readVarint(data, offset) ?: break
            offset = o1
            val fieldNumber = (header shr 3).toInt()
            val wireType = (header and 0x7).toInt()
            when (wireType) {
                0 -> { val (v, o2) = readVarint(data, offset) ?: break; offset = o2; result.put(fieldNumber.toString(), v); any = true }
                2 -> {
                    val (len, o2) = readVarint(data, offset) ?: break
                    offset = o2
                    val l = len.toInt()
                    if (l < 0 || offset + l > data.size) break
                    val value = data.copyOfRange(offset, offset + l); offset += l
                    val text = runCatching { String(value, Charsets.UTF_8) }.getOrNull()
                    if (text != null && text.isNotEmpty() && text.all { it.code in 32..126 || it == '\n' || it == '\r' || it == '\t' }) {
                        result.put(fieldNumber.toString(), text)
                    } else {
                        val nested = decodeProtobuf(value)
                        result.put(fieldNumber.toString(), nested ?: bytesToHex(value))
                    }
                    any = true
                }
                1 -> offset += 8
                5 -> offset += 4
                else -> return if (any) result else null
            }
        }
        return if (any) result else null
    }

    private fun readVarint(data: ByteArray, start: Int): Pair<Long, Int>? {
        var result = 0L; var shift = 0; var offset = start
        while (offset < data.size) {
            val b = u8(data, offset)
            result = result or ((b.toLong() and 0x7F) shl shift)
            offset++
            if (b and 0x80 == 0) return result to offset
            shift += 7
            if (shift > 63) return null
        }
        return null
    }

    private fun bytesToHex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    private fun parseHeader(data: ByteArray, layout: IntArray, k0: Int): IntArray? {
        val v80 = (k0 shl 8) or k0
        var off = 2
        val f = IntArray(6) // 0..4 = fields by code order below, 5 = headerLen
        for (code in layout) {
            val n = FIELD_SIZES[code]
            if (off + n > data.size) return null
            val value = if (n == 1) (u8(data, off) xor k0) and 0xff
            else (((u8(data, off) or (u8(data, off + 1) shl 8)) xor v80) and 0xFFFF)
            f[code] = value
            off += n
        }
        f[5] = off
        return f
    }

    private fun allLayouts(): List<Pair<String, IntArray>> {
        val out = ArrayList<Pair<String, IntArray>>()
        fun permute(arr: IntArray, k: Int, acc: ArrayList<IntArray>) {
            if (k == arr.size) { acc.add(arr.copyOf()); return }
            for (i in k until arr.size) {
                arr[k] = arr[i].also { arr[i] = arr[k] }
                permute(arr, k + 1, acc); arr[k] = arr[i].also { arr[i] = arr[k] }
            }
        }
        val fullPerms = ArrayList<IntArray>(); permute(intArrayOf(0, 1, 2, 3, 4), 0, fullPerms)
        fullPerms.forEach { out.add("RUDP" to it) }
        val sub = ArrayList<IntArray>(); permute(intArrayOf(0, 1, 3, 4), 0, sub)
        sub.forEach { out.add("nonRUDP" to it) }
        return out
    }

    private fun attempt(data: ByteArray, key: ByteArray, name: String, layout: IntArray, h: IntArray, body: ByteArray): DecodedUdp? {
        val flags = h[3]
        val encrypted = (flags and 1) != 0
        val content: ByteArray
        if (encrypted) {
            if (body.size < 8 || body.size % 8 != 0) return null
            val padded = try { teaCbcDecrypt(body, key) } catch (_: Exception) { return null }
            content = oicqUnpad(padded) ?: return null
        } else content = body
        val crcOk = (u8(data, 1) and 0x7F) == crc7(data, 2)
        return DecodedUdp(
            true, null, h[1], CMD_NAMES[h[1]] ?: "cmd_${h[1]}", h[0], h[2], flags, encrypted, crcOk,
            layout.joinToString(""), name, bytesToHex(content), runCatching { decodeProtobuf(content) }.getOrNull()
        )
    }

    /** data = one raw UDP payload (post UDP-header application bytes). key = 16-byte TEA key; mask = 5-char layout hint, or blank to brute-force. */
    fun decodeUdpPacket(data: ByteArray, session: Session?): DecodedUdp {
        if (data.size < 8) return DecodedUdp(false, "too short", 0, "", 0, 0, 0, false, false, "", "", "", null)
        if (session == null) return DecodedUdp(false, "no UDP key/mask loaded yet", 0, "", 0, 0, 0, false,
            (u8(data, 1) and 0x7F) == crc7(data, 2), "", "", "", null)
        val k0 = u8(session.key, 0)
        if (session.mask.length == 5 && session.mask.all { it in '0'..'4' }) {
            val layout = session.mask.map { it - '0' }.toIntArray()
            val h = parseHeader(data, layout, k0)
            if (h != null && h[3] <= 7 && h[0] <= 7 && h[4] == data.size - h[5]) {
                val body = data.copyOfRange(h[5], h[5] + h[4])
                attempt(data, session.key, "RUDP", layout, h, body)?.let { return it }
            }
        }
        for ((name, layout) in allLayouts()) {
            val h = parseHeader(data, layout, k0) ?: continue
            if (h[3] > 7 || h[0] > 7) continue
            if (h[4] != data.size - h[5]) continue
            val body = data.copyOfRange(h[5], h[5] + h[4])
            attempt(data, session.key, name, layout, h, body)?.let { return it }
        }
        return DecodedUdp(false, "no layout matched", 0, "", 0, 0, 0, false,
            (u8(data, 1) and 0x7F) == crc7(data, 2), "", "", "", null)
    }
}
