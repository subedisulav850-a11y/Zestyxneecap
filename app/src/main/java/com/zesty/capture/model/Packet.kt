// Kotlin, Android 8+, one parsed packet summary (headers only; full bytes live in the .pcap on disk)
package com.zesty.capture.model

data class Packet(
    val index: Long,
    val tsEpochMs: Long,
    val len: Int,
    val capLen: Int,
    val proto: String,     // TCP | UDP | ICMP | ICMPv6 | ARP | other-<n> | ip-fragment
    val srcIp: String,
    val dstIp: String,
    val srcPort: Int,      // -1 when not applicable
    val dstPort: Int,
    val flagsOrType: String, // TCP flags (e.g. "SYN,ACK"), or ICMP type/code, else ""
    val rawHex: String,      // full L3 packet bytes as hex, capped (see PacketParser.HEX_CAP)
    val outbound: Boolean = true // true = app -> network, false = network -> app
)
