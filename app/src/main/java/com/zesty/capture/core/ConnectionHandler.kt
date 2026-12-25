// Kotlin, Android 8+, one redirected client connection: plain HTTP/1.x or TLS MITM, logged as flows
package com.zesty.capture.core

import com.zesty.capture.model.Flow
import java.io.BufferedInputStream
import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.io.SequenceInputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

class ProxyEnv(val ca: CaManager, val appPackage: String, val mitm: Boolean)

class ConnectionHandler(
    private val client: Socket,
    private val origPort: Int,
    private val env: ProxyEnv
) : Runnable {

    private class Upstream(val socket: Socket, val input: InputStream, val output: OutputStream) {
        fun close() { try { socket.close() } catch (_: Exception) {} }
    }

    override fun run() {
        try {
            client.tcpNoDelay = true
            val rawIn = BufferedInputStream(client.getInputStream(), 16384)
            val rawOut = client.getOutputStream()
            rawIn.mark(1)
            val first = rawIn.read()
            if (first < 0) return
            rawIn.reset()
            if (first == 0x16) handleTls(rawIn, rawOut) else serveHttp(rawIn, rawOut, "http", null, "", "")
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    // ---------- TLS ----------

    private fun handleTls(rawIn: InputStream, rawOut: OutputStream) {
        val hello = ClientHello.read(rawIn)
        val sni = hello.sni
        if (sni == null) {
            failedFlow("https", "", "TLS connection without SNI: destination unknown (IP-literal HTTPS is not resolvable in this mode)")
            return
        }
        if (!env.mitm) { passthrough(sni, hello.bytes, rawIn, rawOut); return }

        val engine = env.ca.contextFor(sni).createSSLEngine().apply { useClientMode = false }
        val io = TlsEngineIo(engine, SequenceInputStream(ByteArrayInputStream(hello.bytes), rawIn), rawOut)
        try {
            io.handshake()
        } catch (e: Exception) {
            failedFlow("https", sni, "Client rejected our certificate or TLS failed (CA not in system store, or app pins): ${e.message}")
            return
        }
        try {
            serveHttp(io.input, io.output, "https", sni, io.protocol, io.cipher)
        } finally { io.close() }
    }

    private fun failedFlow(scheme: String, host: String, msg: String) {
        val f = FlowStore.newFlow()
        f.appPackage = env.appPackage; f.scheme = scheme; f.host = host; f.port = origPort
        f.method = "TLS"; f.error = msg
        FlowStore.complete(f)
    }

    private fun passthrough(host: String, hello: ByteArray, rawIn: InputStream, rawOut: OutputStream) {
        val f = FlowStore.newFlow()
        f.appPackage = env.appPackage; f.scheme = "tunnel"; f.host = host; f.port = origPort; f.method = "TLS"
        f.note = "MITM off: encrypted tunnel, contents not visible"
        var up: Upstream? = null
        try {
            up = connectUpstream(host, origPort, false)
            up.output.write(hello); up.output.flush()
            val (a, b) = tunnel(rawIn, rawOut, up)
            f.reqBodySize = a; f.resBodySize = b
        } catch (e: Exception) {
            f.error = "${e.javaClass.simpleName}: ${e.message}"
        } finally {
            up?.close(); FlowStore.complete(f)
        }
    }

    // ---------- HTTP/1.x ----------

    private fun hostOnly(h: String): String {
        val t = h.trim()
        return if (t.startsWith("[")) t.substringBefore(']').removePrefix("[") else t.substringBefore(':')
    }

    private fun statusOf(h: Http1.Head): Int = h.startLine.split(' ', limit = 3).getOrNull(1)?.toIntOrNull() ?: 0

    private fun serveHttp(cin: InputStream, cout: OutputStream, scheme: String, sniHost: String?, tlsProto: String, tlsCipher: String) {
        var up: Upstream? = null
        try {
            while (true) {
                val reqHead = Http1.readHead(cin) ?: break
                val parts = reqHead.startLine.split(' ', limit = 3)
                if (parts.size < 3 || parts[0] == "PRI") {
                    failedFlow(scheme, sniHost ?: "", if (parts[0] == "PRI") "HTTP/2 prior-knowledge (h2c) is not supported" else "Not HTTP/1.x traffic")
                    break
                }
                val method = parts[0]; val target = parts[1]; val version = parts[2]
                val flow = FlowStore.newFlow()
                flow.appPackage = env.appPackage; flow.scheme = scheme; flow.method = method; flow.target = target
                flow.httpVersion = version; flow.reqHeaders = reqHead.headers; flow.port = origPort
                flow.tlsProtocol = tlsProto; flow.tlsCipher = tlsCipher
                flow.host = sniHost ?: reqHead.header("Host")?.let { hostOnly(it) } ?: ""
                FlowStore.touch()

                var reqSink: BodySink? = null
                var resSink: BodySink? = null
                var keep = false
                try {
                    if (flow.host.isEmpty()) throw EOFException("no Host header and no SNI")
                    if (up == null) up = connectUpstream(flow.host, origPort, scheme == "https")
                    val u = up!!

                    val (reqFr, reqLen) = Http1.requestFraming(reqHead)
                    u.output.write(reqHead.raw); u.output.flush()

                    var pending: Http1.Head? = null
                    var closeAfter = false
                    if (reqFr != Http1.Framing.NONE) {
                        if (reqHead.header("Expect")?.contains("100-continue", true) == true) {
                            val h = Http1.readHead(u.input) ?: throw EOFException("upstream closed")
                            val st = statusOf(h)
                            if (st in 100..199) { cout.write(h.raw); cout.flush() } else pending = h
                        }
                        if (pending == null) {
                            reqSink = FlowStore.openBodySink(flow.id, true)
                            closeAfter = Http1.pumpBody(reqFr, reqLen, cin, u.output, reqSink)
                            u.output.flush()
                        } else closeAfter = true
                    }

                    var resHeadOpt: Http1.Head? = null
                    while (resHeadOpt == null) {
                        val h = pending ?: Http1.readHead(u.input) ?: throw EOFException("upstream closed before response")
                        pending = null
                        val st = statusOf(h)
                        if (st in 100..199 && st != 101) { cout.write(h.raw); cout.flush() } else resHeadOpt = h
                    }
                    val resHead: Http1.Head = resHeadOpt
                    val status = statusOf(resHead)
                    flow.firstByteAt = System.currentTimeMillis()
                    flow.statusCode = status
                    flow.statusText = resHead.startLine.split(' ', limit = 3).getOrNull(2) ?: ""
                    flow.resHeaders = resHead.headers
                    if (flow.httpVersion.isEmpty()) flow.httpVersion = resHead.startLine.substringBefore(' ')
                    FlowStore.touch()

                    cout.write(resHead.raw); cout.flush()

                    if (status == 101) {
                        if (resHead.header("Upgrade")?.equals("websocket", true) == true)
                            flow.scheme = if (scheme == "https") "wss" else "ws"
                        flow.note = "Protocol switched (101). Frames are tunnelled, not decoded."
                        val (a, b) = tunnel(cin, cout, u)
                        flow.note += " up ${BodyView.human(a)} / down ${BodyView.human(b)}"
                        keep = false
                    } else {
                        val (resFr, resLen) = Http1.responseFraming(method, status, resHead)
                        if (resFr != Http1.Framing.NONE) resSink = FlowStore.openBodySink(flow.id, false)
                        val untilClose = Http1.pumpBody(resFr, resLen, u.input, cout, resSink)
                        keep = !untilClose && !closeAfter &&
                            !reqHead.hasToken("Connection", "close") && !resHead.hasToken("Connection", "close") &&
                            !(version == "HTTP/1.0" && !reqHead.hasToken("Connection", "keep-alive"))
                    }
                } catch (e: Exception) {
                    if (flow.error.isEmpty()) flow.error = "${e.javaClass.simpleName}: ${e.message}"
                    keep = false
                } finally {
                    reqSink?.close(); resSink?.close()
                    flow.reqBodySize = reqSink?.total ?: 0; flow.reqTruncated = reqSink?.truncated ?: false
                    flow.resBodySize = resSink?.total ?: 0; flow.resTruncated = resSink?.truncated ?: false
                    FlowStore.complete(flow)
                }
                if (!keep) break
            }
        } finally { up?.close() }
    }

    // ---------- plumbing ----------

    private fun connectUpstream(host: String, port: Int, tls: Boolean): Upstream {
        val s = Socket()
        s.connect(InetSocketAddress(host, port), 15_000)
        s.tcpNoDelay = true
        if (!tls) return Upstream(s, BufferedInputStream(s.getInputStream(), 16384), s.getOutputStream())
        val ssl = SSLContext.getDefault().socketFactory.createSocket(s, host, port, true) as SSLSocket
        val p = ssl.sslParameters
        p.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = p
        ssl.startHandshake()
        return Upstream(ssl, BufferedInputStream(ssl.inputStream, 16384), ssl.outputStream)
    }

    /** Bidirectional pipe until either side ends. Returns (client->upstream, upstream->client) byte counts. */
    private fun tunnel(cin: InputStream, cout: OutputStream, up: Upstream): Pair<Long, Long> {
        var upBytes = 0L; var downBytes = 0L
        val t = Thread {
            try {
                val buf = ByteArray(16384)
                while (true) {
                    val r = cin.read(buf); if (r < 0) break
                    up.output.write(buf, 0, r); up.output.flush(); upBytes += r
                }
            } catch (_: Exception) {
            } finally { up.close() }
        }
        t.isDaemon = true; t.start()
        try {
            val buf = ByteArray(16384)
            while (true) {
                val r = up.input.read(buf); if (r < 0) break
                cout.write(buf, 0, r); cout.flush(); downBytes += r
            }
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
            up.close()
        }
        t.join(2000)
        return upBytes to downBytes
    }
}
