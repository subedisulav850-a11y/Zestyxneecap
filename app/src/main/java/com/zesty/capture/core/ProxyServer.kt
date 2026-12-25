// Kotlin, Android 8+, loopback listeners (one per redirected port, IPv4 + IPv6)
package com.zesty.capture.core

import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.Executors

class ProxyServer(private val ports: List<Int>, private val env: ProxyEnv) {
    private val pool = Executors.newCachedThreadPool { r -> Thread(r, "zesty-conn").apply { isDaemon = true } }
    private val servers = ArrayList<ServerSocket>()
    @Volatile private var running = false

    /** Returns the list of local ports that failed to bind (empty = all good). */
    fun start(): List<String> {
        running = true
        val failed = ArrayList<String>()
        val addrs = listOf("127.0.0.1", "::1")
        for (p in ports) {
            val local = Prefs.localPort(p)
            var bound = false
            for (a in addrs) {
                try {
                    val ss = ServerSocket(local, 256, InetAddress.getByName(a))
                    ss.reuseAddress = true
                    servers.add(ss)
                    Thread({ acceptLoop(ss, p) }, "zesty-accept-$local").apply { isDaemon = true }.start()
                    bound = true
                } catch (e: Exception) {
                    if (a == "127.0.0.1") failed.add("$a:$local (${e.message})")
                }
            }
            if (!bound && failed.none { it.contains(":$local ") }) failed.add("port $local")
        }
        return failed
    }

    private fun acceptLoop(ss: ServerSocket, origPort: Int) {
        while (running && !ss.isClosed) {
            try {
                val c = ss.accept()
                pool.execute(ConnectionHandler(c, origPort, env))
            } catch (_: Exception) {
                if (!running) break
            }
        }
    }

    fun stop() {
        running = false
        servers.forEach { try { it.close() } catch (_: Exception) {} }
        servers.clear()
        pool.shutdownNow()
    }
}
