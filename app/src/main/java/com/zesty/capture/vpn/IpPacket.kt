// Kotlin, Android 8+, minimal IPv4 + TCP/UDP header read/write for the TUN relay (no IPv6 forwarding yet)
package com.zesty.capture.vpn

import java.nio.ByteBuffer

object IpPacket {
    fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xff
    fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
    fun u32(b: ByteArray, i: Int): Long =
        ((u8(b, i).toLong() shl 24) or (u8(b, i + 1).toLong() shl 16) or (u8(b, i + 2).toLong() shl 8) or u8(b, i + 3).toLong())

    fun putU16(b: ByteArray, i: Int, v: Int) { b[i] = (v ushr 8).toByte(); b[i + 1] = v.toByte() }
    fun putU32(b: ByteArray, i: Int, v: Long) {
        b[i] = (v ushr 24).toByte(); b[i + 1] = (v ushr 16).toByte(); b[i + 2] = (v ushr 8).toByte(); b[i + 3] = v.toByte()
    }

    fun ipString(b: ByteArray, off: Int) = "${u8(b,off)}.${u8(b,off+1)}.${u8(b,off+2)}.${u8(b,off+3)}"

    fun ipv4Header(b: ByteArray) = (u8(b, 0) and 0x0f) * 4

    /** Internet checksum (RFC 1071) over [data], seeded with [initial] (e.g. pseudo-header partial sum). */
    fun checksum(data: ByteArray, off: Int, len: Int, initial: Long = 0): Int {
        var sum = initial
        var i = off; val end = off + len
        while (i + 1 < end) { sum += ((u8(data, i).toLong() shl 8) or u8(data, i + 1).toLong()); i += 2 }
        if (i < end) sum += (u8(data, i).toLong() shl 8)
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun pseudoHeaderSum(srcIp: ByteArray, dstIp: ByteArray, proto: Int, len: Int): Long {
        var sum = 0L
        sum += (u8(srcIp, 0).toLong() shl 8) or u8(srcIp, 1).toLong(); sum += (u8(srcIp, 2).toLong() shl 8) or u8(srcIp, 3).toLong()
        sum += (u8(dstIp, 0).toLong() shl 8) or u8(dstIp, 1).toLong(); sum += (u8(dstIp, 2).toLong() shl 8) or u8(dstIp, 3).toLong()
        sum += proto.toLong(); sum += len.toLong()
        return sum
    }

    fun fixIpChecksum(pkt: ByteArray, ihl: Int) {
        pkt[10] = 0; pkt[11] = 0
        val c = checksum(pkt, 0, ihl)
        pkt[10] = (c ushr 8).toByte(); pkt[11] = c.toByte()
    }

    /** Builds a complete IPv4 packet: header + [payload] (already-framed TCP or UDP segment, checksum zeroed). */
    fun buildIpv4(srcIp: ByteArray, dstIp: ByteArray, proto: Int, payload: ByteArray, ident: Int): ByteArray {
        val totalLen = 20 + payload.size
        val pkt = ByteArray(totalLen)
        pkt[0] = 0x45; pkt[1] = 0
        putU16(pkt, 2, totalLen)
        putU16(pkt, 4, ident)
        putU16(pkt, 6, 0x4000) // DF
        pkt[8] = 64; pkt[9] = proto.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4); System.arraycopy(dstIp, 0, pkt, 16, 4)
        fixIpChecksum(pkt, 20)
        System.arraycopy(payload, 0, pkt, 20, payload.size)
        return pkt
    }

    fun buildTcp(
        srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, window: Int, data: ByteArray
    ): ByteArray {
        val hdr = ByteArray(20 + data.size)
        putU16(hdr, 0, srcPort); putU16(hdr, 2, dstPort)
        putU32(hdr, 4, seq); putU32(hdr, 8, ack)
        hdr[12] = 0x50 // data offset = 5 words
        hdr[13] = flags.toByte()
        putU16(hdr, 14, window)
        System.arraycopy(data, 0, hdr, 20, data.size)
        val sum = checksum(hdr, 0, hdr.size, pseudoHeaderSum(srcIp, dstIp, 6, hdr.size))
        putU16(hdr, 16, sum)
        return hdr
    }

    fun buildUdp(srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, data: ByteArray): ByteArray {
        val len = 8 + data.size
        val hdr = ByteArray(len)
        putU16(hdr, 0, srcPort); putU16(hdr, 2, dstPort); putU16(hdr, 4, len)
        System.arraycopy(data, 0, hdr, 8, data.size)
        val sum = checksum(hdr, 0, len, pseudoHeaderSum(srcIp, dstIp, 17, len))
        putU16(hdr, 6, if (sum == 0) 0xFFFF else sum)
        return hdr
    }

    const val TCP_FIN = 0x01; const val TCP_SYN = 0x02; const val TCP_RST = 0x04
    const val TCP_PSH = 0x08; const val TCP_ACK = 0x10
}
