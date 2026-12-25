// Kotlin, Android 8+, user-space TCP/UDP relay over a TUN device (VpnService-based capture, no root needed).
// Honest scope: single-path relay, no retransmission/window-scaling/fast-retransmit — correct for one phone's
// own traffic over a reliable local pipe, not a general TCP/IP stack. Good enough to capture + decode + forward.
package com.zesty.capture.vpn

import com.zesty.capture.core.PacketCapture
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class TunRelay(
    private val tunIn: FileInputStream,
    private val tunOut: FileOutputStream,
    private val onTcpBytes: ((TcpKey, ByteArray, Boolean) -> Unit)? = null // (session, payload, fromApp)
) {
    private val running = AtomicBoolean(false)
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "zesty-tun-worker").apply { isDaemon = true } }
    private val writeLock = Any()
    private var ident = 1
    private lateinit var udpSelectorThread: Thread
    private var selector: Selector? = null

    fun start() {
        running.set(true)
        selector = Selector.open()
        udpSelectorThread = Thread({ udpSelectorLoop() }, "zesty-udp-selector").apply { isDaemon = true }
        udpSelectorThread.start()
        Thread({ readLoop() }, "zesty-tun-read").apply { isDaemon = true }.start()
    }

    fun stop() {
        running.set(false)
        try { selector?.wakeup() } catch (_: Exception) {}
        for (s in Nat.tcp.values) try { s.upstream?.close() } catch (_: Exception) {}
        for (s in Nat.udp.values) try { s.socket?.close() } catch (_: Exception) {}
        Nat.tcp.clear(); Nat.udp.clear()
        pool.shutdownNow()
        try { selector?.close() } catch (_: Exception) {}
    }

    private fun writeToTun(pkt: ByteArray) {
        synchronized(writeLock) { try { tunOut.write(pkt) } catch (_: Exception) {} }
    }

    private fun readLoop() {
        val buf = ByteArray(32 * 1024)
        while (running.get()) {
            val n = try { tunIn.read(buf) } catch (_: Exception) { break }
            if (n <= 0) continue
            PacketCapture.record(buf, n, outbound = true)
            try { handleFromApp(buf.copyOf(n)) } catch (_: Exception) {}
        }
    }

    private fun handleFromApp(pkt: ByteArray) {
        if (pkt.isEmpty()) return
        val version = pkt[0].toInt() and 0xff shr 4
        if (version != 4) return // IPv6 not forwarded in this relay: route table only sends v4 into the tun
        val ihl = IpPacket.ipv4Header(pkt)
        if (ihl < 20 || pkt.size < ihl) return
        val proto = IpPacket.u8(pkt, 9)
        val srcIp = pkt.copyOfRange(12, 16); val dstIp = pkt.copyOfRange(16, 20)
        val srcStr = IpPacket.ipString(pkt, 12); val dstStr = IpPacket.ipString(pkt, 16)
        when (proto) {
            6 -> handleTcpFromApp(pkt, ihl, srcIp, dstIp, srcStr, dstStr)
            17 -> handleUdpFromApp(pkt, ihl, srcIp, dstIp, srcStr, dstStr)
        }
    }

    // ---------------- TCP ----------------

    private fun handleTcpFromApp(pkt: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, srcStr: String, dstStr: String) {
        val o = ihl
        val srcPort = IpPacket.u16(pkt, o); val dstPort = IpPacket.u16(pkt, o + 2)
        val seq = IpPacket.u32(pkt, o + 4); val ack = IpPacket.u32(pkt, o + 8)
        val dataOff = ((IpPacket.u8(pkt, o + 12) shr 4) and 0x0f) * 4
        val flags = IpPacket.u8(pkt, o + 13)
        val payload = if (pkt.size > o + dataOff) pkt.copyOfRange(o + dataOff, pkt.size) else ByteArray(0)
        val key = TcpKey(srcStr, srcPort, dstStr, dstPort)

        if (flags and IpPacket.TCP_SYN != 0 && flags and IpPacket.TCP_ACK == 0) {
            val s = TcpSession(key)
            s.clientSeqBase = seq; s.clientSeq = seq + 1
            s.serverSeqBase = (Math.random() * Int.MAX_VALUE).toLong()
            s.serverSeq = s.serverSeqBase + 1
            Nat.tcp[key] = s
            sendTcp(s, dstIp, srcIp, dstPort, srcPort, s.serverSeqBase, s.clientSeq, IpPacket.TCP_SYN or IpPacket.TCP_ACK, ByteArray(0))
            pool.execute { connectUpstream(s, dstStr, dstPort) }
            return
        }
        val s = Nat.tcp[key] ?: run {
            if (flags and IpPacket.TCP_RST == 0) sendRstFor(pkt, ihl, srcIp, dstIp, srcPort, dstPort, ack)
            return
        }
        s.lastActivity = System.currentTimeMillis()

        if (flags and IpPacket.TCP_RST != 0) { closeSession(s); return }

        if (payload.isNotEmpty()) {
            s.clientSeq = seq + payload.size
            onTcpBytes?.invoke(key, payload, true)
            try { s.upOut?.write(payload); s.upOut?.flush() } catch (_: Exception) { sendRst(s, dstIp, srcIp); closeSession(s); return }
            sendTcp(s, dstIp, srcIp, dstPort, srcPort, s.serverSeq, s.clientSeq, IpPacket.TCP_ACK, ByteArray(0))
        }
        if (flags and IpPacket.TCP_FIN != 0) {
            s.clientSeq = seq + 1
            try { s.upstream?.shutdownOutput() } catch (_: Exception) {}
            sendTcp(s, dstIp, srcIp, dstPort, srcPort, s.serverSeq, s.clientSeq, IpPacket.TCP_ACK, ByteArray(0))
        }
    }

    private fun connectUpstream(s: TcpSession, host: String, port: Int) {
        try {
            val sock = Socket()
            sock.tcpNoDelay = true
            sock.connect(InetSocketAddress(host, port), 15_000)
            s.upstream = sock; s.upOut = sock.outputStream
            val buf = ByteArray(16 * 1024)
            val input = sock.getInputStream()
            while (running.get()) {
                val n = input.read(buf); if (n < 0) break
                val chunk = buf.copyOf(n)
                onTcpBytes?.invoke(s.key, chunk, false)
                pushToApp(s, chunk)
            }
        } catch (_: Exception) {
        } finally { closeSession(s) }
    }

    /** Max segment we hand the app at once; the app's TCP stack reassembles, it doesn't need to match a real MTU exactly. */
    private fun pushToApp(s: TcpSession, data: ByteArray) {
        val dstIp = s.key.srcIp.split('.').map { it.toInt().toByte() }.toByteArray() // app's own IP (dest of our reply)
        val srcIp = s.key.dstIp.split('.').map { it.toInt().toByte() }.toByteArray() // the real server (source of our reply)
        var off = 0
        while (off < data.size) {
            val n = minOf(1400, data.size - off)
            val chunk = data.copyOfRange(off, off + n)
            sendTcp(s, srcIp, dstIp, s.key.dstPort, s.key.srcPort, s.serverSeq, s.clientSeq, IpPacket.TCP_PSH or IpPacket.TCP_ACK, chunk)
            s.serverSeq += n
            off += n
        }
    }

    private fun sendTcp(s: TcpSession?, srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, seq: Long, ack: Long, flags: Int, data: ByteArray) {
        val seg = IpPacket.buildTcp(srcIp, dstIp, srcPort, dstPort, seq, ack, flags, 65535, data)
        val pkt = IpPacket.buildIpv4(srcIp, dstIp, 6, seg, ident++)
        PacketCapture.record(pkt, pkt.size, outbound = false)
        writeToTun(pkt)
    }

    private fun sendRst(s: TcpSession, srcIp: ByteArray, dstIp: ByteArray) {
        sendTcp(s, srcIp, dstIp, s.key.dstPort, s.key.srcPort, s.serverSeq, s.clientSeq, IpPacket.TCP_RST or IpPacket.TCP_ACK, ByteArray(0))
    }

    private fun sendRstFor(pkt: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, srcPort: Int, dstPort: Int, ackIn: Long) {
        val seg = IpPacket.buildTcp(dstIp, srcIp, dstPort, srcPort, ackIn, 0, IpPacket.TCP_RST, 0, ByteArray(0))
        writeToTun(IpPacket.buildIpv4(dstIp, srcIp, 6, seg, ident++))
    }

    private fun closeSession(s: TcpSession) {
        try { s.upstream?.close() } catch (_: Exception) {}
        Nat.tcp.remove(s.key)
    }

    // ---------------- UDP ----------------

    private fun handleUdpFromApp(pkt: ByteArray, ihl: Int, srcIp: ByteArray, dstIp: ByteArray, srcStr: String, dstStr: String) {
        val o = ihl
        val srcPort = IpPacket.u16(pkt, o); val dstPort = IpPacket.u16(pkt, o + 2)
        val len = IpPacket.u16(pkt, o + 4)
        if (len < 8 || o + len > pkt.size) return
        val payload = pkt.copyOfRange(o + 8, o + len)
        val key = UdpKey(srcStr, srcPort, dstStr, dstPort)
        var s = Nat.udp[key]
        if (s == null) {
            s = UdpSession(key)
            val ch = DatagramChannel.open()
            ch.configureBlocking(false)
            try { ch.connect(InetSocketAddress(dstStr, dstPort)) } catch (_: Exception) { return }
            s.socket = ch
            Nat.udp[key] = s
            selector?.wakeup()
            pool.execute {
                try {
                    var attempts = 0
                    while (!ch.isConnected && attempts < 100) { Thread.sleep(10); attempts++ }
                    synchronized(this) { ch.register(selector, SelectionKey.OP_READ, s) }
                    selector?.wakeup()
                } catch (_: Exception) {}
            }
        }
        s.lastActivity = System.currentTimeMillis()
        try { s.socket?.write(ByteBuffer.wrap(payload)) } catch (_: Exception) {}
    }

    private fun udpSelectorLoop() {
        val buf = ByteBuffer.allocate(64 * 1024)
        while (running.get()) {
            try {
                val n = selector?.select(500) ?: 0
                if (n == 0) { reapIdleUdp(); continue }
                val it = selector!!.selectedKeys().iterator()
                while (it.hasNext()) {
                    val k = it.next(); it.remove()
                    if (!k.isValid) continue
                    val s = k.attachment() as UdpSession
                    buf.clear()
                    val r = try { (k.channel() as DatagramChannel).read(buf) } catch (_: Exception) { -1 }
                    if (r < 0) { closeUdp(s); continue }
                    if (r == 0) continue
                    buf.flip()
                    val data = ByteArray(r); buf.get(data)
                    val srcIp = s.key.dstIp.split('.').map { it.toInt().toByte() }.toByteArray()
                    val dstIp = s.key.srcIp.split('.').map { it.toInt().toByte() }.toByteArray()
                    val seg = IpPacket.buildUdp(srcIp, dstIp, s.key.dstPort, s.key.srcPort, data)
                    val pkt = IpPacket.buildIpv4(srcIp, dstIp, 17, seg, ident++)
                    PacketCapture.record(pkt, pkt.size, outbound = false)
                    writeToTun(pkt)
                }
            } catch (_: Exception) {}
        }
    }

    private fun reapIdleUdp() {
        val now = System.currentTimeMillis()
        for (s in Nat.udp.values.toList()) if (now - s.lastActivity > 120_000) closeUdp(s)
    }

    private fun closeUdp(s: UdpSession) {
        try { s.socket?.close() } catch (_: Exception) {}
        Nat.udp.remove(s.key)
    }
}
