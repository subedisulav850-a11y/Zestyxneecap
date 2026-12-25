// Kotlin, Android 8+, TCP/UDP session tables for the TUN relay (NAT between app<->TUN and relay<->real socket)
package com.zesty.capture.vpn

import java.net.InetAddress

data class TcpKey(val srcIp: String, val srcPort: Int, val dstIp: String, val dstPort: Int)
data class UdpKey(val srcIp: String, val srcPort: Int, val dstIp: String, val dstPort: Int)

class TcpSession(val key: TcpKey) {
    var clientSeq: Long = 0          // next sequence number we expect FROM the app
    var clientSeqBase: Long = 0
    var serverSeq: Long = 0          // next sequence number we send back AS the server (to the app)
    var serverSeqBase: Long = 0
    var state: String = "SYN_RCVD"   // SYN_RCVD, ESTABLISHED, FIN_WAIT, CLOSED
    var upstream: java.net.Socket? = null
    var upOut: java.io.OutputStream? = null
    var lastActivity: Long = System.currentTimeMillis()
    val pendingToApp = java.util.concurrent.ConcurrentLinkedQueue<ByteArray>()
}

class UdpSession(val key: UdpKey) {
    var socket: java.nio.channels.DatagramChannel? = null
    var lastActivity: Long = System.currentTimeMillis()
}

object Nat {
    val tcp = java.util.concurrent.ConcurrentHashMap<TcpKey, TcpSession>()
    val udp = java.util.concurrent.ConcurrentHashMap<UdpKey, UdpSession>()

    fun ipToInt(a: InetAddress): Int {
        val b = a.address; return ((b[0].toInt() and 0xff) shl 24) or ((b[1].toInt() and 0xff) shl 16) or
            ((b[2].toInt() and 0xff) shl 8) or (b[3].toInt() and 0xff)
    }
}
