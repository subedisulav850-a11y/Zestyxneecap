// Kotlin, Android 8+, root: per-UID iptables REDIRECT into the loopback proxy
package com.zesty.capture.core

object Redirect {
    private const val NAT = "ZESTY_CAP"
    private const val BLK = "ZESTY_BLK"

    private fun rulesFor(ipt: String, uid: Int, ports: List<Int>, blockQuic: Boolean): List<String> {
        val c = ArrayList<String>()
        c += "$ipt -w -t nat -N $NAT 2>/dev/null"
        c += "$ipt -w -t nat -F $NAT"
        for (p in ports)
            c += "$ipt -w -t nat -A $NAT -p tcp --dport $p -m owner --uid-owner $uid -j REDIRECT --to-ports ${Prefs.localPort(p)}"
        c += "while $ipt -w -t nat -D OUTPUT -j $NAT 2>/dev/null; do :; done"
        c += "$ipt -w -t nat -I OUTPUT 1 -j $NAT"
        c += "$ipt -w -N $BLK 2>/dev/null"
        c += "$ipt -w -F $BLK"
        if (blockQuic) c += "$ipt -w -A $BLK -p udp --dport 443 -m owner --uid-owner $uid -j REJECT"
        c += "while $ipt -w -D OUTPUT -j $BLK 2>/dev/null; do :; done"
        c += "$ipt -w -I OUTPUT 1 -j $BLK"
        return c
    }

    /** IPv4 must succeed. IPv6 NAT is optional: if the kernel has no ip6table_nat, v6 TCP to those ports is rejected so apps fall back to v4. */
    fun apply(uid: Int, ports: List<Int>, blockQuic: Boolean): Root.Result {
        val v4 = Root.exec(*rulesFor("iptables", uid, ports, blockQuic).toTypedArray())
        if (!v4.ok) { remove(); return v4 }
        val v6 = Root.exec(*rulesFor("ip6tables", uid, ports, blockQuic).toTypedArray())
        if (!v6.ok) {
            val fb = ArrayList<String>()
            fb += "ip6tables -w -N $BLK 2>/dev/null"; fb += "ip6tables -w -F $BLK"
            for (p in ports)
                fb += "ip6tables -w -A $BLK -p tcp --dport $p -m owner --uid-owner $uid -j REJECT --reject-with tcp-reset"
            if (blockQuic) fb += "ip6tables -w -A $BLK -p udp --dport 443 -m owner --uid-owner $uid -j REJECT"
            fb += "while ip6tables -w -D OUTPUT -j $BLK 2>/dev/null; do :; done"
            fb += "ip6tables -w -I OUTPUT 1 -j $BLK"
            Root.exec(*fb.toTypedArray())
        }
        return v4
    }

    fun remove(): Root.Result {
        val c = ArrayList<String>()
        for (ipt in listOf("iptables", "ip6tables")) {
            c += "while $ipt -w -t nat -D OUTPUT -j $NAT 2>/dev/null; do :; done"
            c += "$ipt -w -t nat -F $NAT 2>/dev/null"; c += "$ipt -w -t nat -X $NAT 2>/dev/null"
            c += "while $ipt -w -D OUTPUT -j $BLK 2>/dev/null; do :; done"
            c += "$ipt -w -F $BLK 2>/dev/null"; c += "$ipt -w -X $BLK 2>/dev/null"
        }
        c += "true"
        return Root.exec(*c.toTypedArray())
    }
}
