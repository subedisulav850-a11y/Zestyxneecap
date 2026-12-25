// Kotlin, Android 8+, minimal classic pcap (libpcap) file writer, linktype RAW (no L2 header)
package com.zesty.capture.core

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** We write LINKTYPE_RAW (101): just the IPv4/IPv6 packet, no Ethernet/SLL framing — simplest to produce from a raw-socket capture and simplest to parse back. */
class PcapWriter(file: File) {
    private val raf = RandomAccessFile(file, "rw")
    @Volatile var bytesWritten = 0L; private set
    @Volatile var packetCount = 0L; private set

    init {
        raf.setLength(0)
        val hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        hdr.putInt(0xa1b2c3d4.toInt()) // magic, microsecond resolution
        hdr.putShort(2); hdr.putShort(4)  // version 2.4
        hdr.putInt(0); hdr.putInt(0)       // thiszone, sigfigs
        hdr.putInt(262144)                 // snaplen
        hdr.putInt(101)                    // LINKTYPE_RAW
        raf.write(hdr.array())
        bytesWritten = 24
    }

    @Synchronized
    fun write(tsEpochMs: Long, data: ByteArray, origLen: Int) {
        val rec = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        rec.putInt((tsEpochMs / 1000).toInt())
        rec.putInt(((tsEpochMs % 1000) * 1000).toInt())
        rec.putInt(data.size)
        rec.putInt(origLen)
        raf.write(rec.array())
        raf.write(data)
        bytesWritten += 16 + data.size
        packetCount++
    }

    @Synchronized fun close() { try { raf.close() } catch (_: Exception) {} }
}
