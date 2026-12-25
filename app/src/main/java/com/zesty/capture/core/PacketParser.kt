// Kotlin, Android 8+, IPv4/IPv6 + TCP/UDP/ICMP header parser (read-only, used for the live packet list)
package com.zesty.capture.core

import com.zesty.capture.model.Packet

object PacketParser {
    const val HEX_CAP = 8192 // bytes of hex kept per packet in memory; the .pcap on disk always has the full packet
    private fun u8(b: ByteArray, p: Int) = b[p].toInt() and 0xff
    private fun u16(b: ByteArray, p: Int) = (u8(b, p) shl 8) or u8(b, p + 1)
    private fun ipv4(b: ByteArray, p: Int) = "${u8(b,p)}.${u8(b,p+1)}.${u8(b,p+2)}.${u8(b,p+3)}"
    private fun ipv6(b: ByteArray, p: Int): String {
        val parts = (0 until 8).map { "%x".format(u16(b, p + it * 2)) }
        return parts.joinToString(":")
    }

    private fun hex(b: ByteArray): String {
        val n = minOf(b.size, HEX_CAP)
        val sb = StringBuilder(n * 2)
        for (i in 0 until n) sb.append("%02x".format(b[i]))
        return sb.toString()
    }

    private fun tcpFlags(f: Int): String {
        val names = listOf("FIN" to 0x01, "SYN" to 0x02, "RST" to 0x04, "PSH" to 0x08, "ACK" to 0x10, "URG" to 0x20)
        val l = names.filter { (f and it.second) != 0 }.map { it.first }
        return if (l.isEmpty()) "-" else l.joinToString(",")
    }

    /** raw = the IP packet as stored in our LINKTYPE_RAW pcap (no L2 header). */
    fun parse(index: Long, tsEpochMs: Long, raw: ByteArray, origLen: Int): Packet? {
        if (raw.isEmpty()) return null
        val version = (u8(raw, 0) shr 4)
        return try {
            when (version) {
                4 -> parseV4(index, tsEpochMs, raw, origLen)
                6 -> parseV6(index, tsEpochMs, raw, origLen)
                else -> null
            }
        } catch (_: Exception) { null }
    }

    private fun parseV4(index: Long, ts: Long, b: ByteArray, origLen: Int): Packet? {
        if (b.size < 20) return null
        val ihl = (u8(b, 0) and 0x0f) * 4
        if (ihl < 20 || b.size < ihl) return null
        val flagsFrag = u16(b, 6)
        val moreFrag = (flagsFrag and 0x2000) != 0
        val fragOff = flagsFrag and 0x1FFF
        val proto = u8(b, 9)
        val src = ipv4(b, 12); val dst = ipv4(b, 16)
        if (fragOff != 0) return Packet(index, ts, origLen, b.size, "ip-fragment", src, dst, -1, -1, "offset=$fragOff", hex(b))
        return l4(index, ts, b, ihl, proto, src, dst, origLen, moreFrag)
    }

    private fun parseV6(index: Long, ts: Long, b: ByteArray, origLen: Int): Packet? {
        if (b.size < 40) return null
        val proto = u8(b, 6)
        val src = ipv6(b, 8); val dst = ipv6(b, 24)
        return l4(index, ts, b, 40, proto, src, dst, origLen, false)
    }

    private fun l4(index: Long, ts: Long, b: ByteArray, off: Int, proto: Int, src: String, dst: String, origLen: Int, frag: Boolean): Packet {
        when (proto) {
            6 -> { // TCP
                if (b.size < off + 14) return Packet(index, ts, origLen, b.size, "TCP", src, dst, -1, -1, "truncated", hex(b))
                val sport = u16(b, off); val dport = u16(b, off + 2)
                val flags = u8(b, off + 13)
                return Packet(index, ts, origLen, b.size, "TCP", src, dst, sport, dport, tcpFlags(flags), hex(b))
            }
            17 -> { // UDP
                if (b.size < off + 8) return Packet(index, ts, origLen, b.size, "UDP", src, dst, -1, -1, "truncated", hex(b))
                val sport = u16(b, off); val dport = u16(b, off + 2)
                return Packet(index, ts, origLen, b.size, "UDP", src, dst, sport, dport, "", hex(b))
            }
            1 -> { // ICMP
                val type = if (b.size > off) u8(b, off) else -1
                val code = if (b.size > off + 1) u8(b, off + 1) else -1
                return Packet(index, ts, origLen, b.size, "ICMP", src, dst, -1, -1, "type=$type code=$code", hex(b))
            }
            58 -> { // ICMPv6
                val type = if (b.size > off) u8(b, off) else -1
                return Packet(index, ts, origLen, b.size, "ICMPv6", src, dst, -1, -1, "type=$type", hex(b))
            }
            else -> return Packet(index, ts, origLen, b.size, "proto-$proto", src, dst, -1, -1, if (frag) "more-frags" else "", hex(b))
        }
    }
}
