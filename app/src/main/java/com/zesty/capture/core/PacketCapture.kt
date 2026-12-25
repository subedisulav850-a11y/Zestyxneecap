// Kotlin, Android 8+, packet store fed by the VPN engine: live list ring + full pcap on disk
package com.zesty.capture.core

import com.zesty.capture.model.Packet
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File

object PacketCapture {
    val packets = MutableStateFlow<List<Packet>>(emptyList())
    @Volatile var totalCaptured = 0L; private set
    @Volatile var totalBytes = 0L; private set
    @Volatile var tcpCount = 0L; private set
    @Volatile var udpCount = 0L; private set
    @Volatile var currentFile: File? = null; private set

    private const val RING_MAX = 5_000 // UI list cap only; the .pcap on disk keeps every packet
    private val lock = Any()
    private val ring = ArrayDeque<Packet>()
    private var writer: PcapWriter? = null
    private var dirty = false
    private var index = 0L

    fun begin(file: File) {
        synchronized(lock) {
            writer?.close()
            file.parentFile?.mkdirs()
            writer = PcapWriter(file)
            currentFile = file
            ring.clear(); index = 0; totalCaptured = 0; totalBytes = 0; tcpCount = 0; udpCount = 0; dirty = true
        }
        publish()
    }

    /** [buf]/[len] = one raw IP packet (LINKTYPE_RAW). Copies what it needs. */
    fun record(buf: ByteArray, len: Int, outbound: Boolean) {
        if (len <= 0) return
        val now = System.currentTimeMillis()
        val raw = buf.copyOf(len)
        synchronized(lock) {
            val w = writer ?: return
            try { w.write(now, raw, len) } catch (_: Exception) {}
            val p = PacketParser.parse(index++, now, raw, len)?.copy(outbound = outbound) ?: return
            totalCaptured++; totalBytes += len
            if (p.proto == "TCP") tcpCount++ else if (p.proto == "UDP") udpCount++
            ring.addLast(p)
            while (ring.size > RING_MAX) ring.removeFirst()
            dirty = true
        }
    }

    /** Called by a ticker so the UI isn't re-rendered per packet. */
    fun publish() {
        val snap = synchronized(lock) { if (!dirty) return; dirty = false; ring.toList() }
        packets.value = snap
    }

    fun end() {
        synchronized(lock) { writer?.close(); writer = null }
        publish()
    }

    fun clearList() {
        synchronized(lock) { ring.clear(); dirty = true }
        publish()
    }
}
