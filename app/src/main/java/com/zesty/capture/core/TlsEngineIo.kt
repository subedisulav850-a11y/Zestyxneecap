// Kotlin, Android 8+, blocking SSLEngine driver (server side) over plain streams
package com.zesty.capture.core

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLEngineResult.Status

/**
 * Drives an SSLEngine over blocking streams so ClientHello bytes already consumed (for SNI) can be replayed
 * through [rawIn]. One reader thread and one writer thread may run concurrently.
 */
class TlsEngineIo(
    private val engine: SSLEngine,
    private val rawIn: InputStream,
    private val rawOut: OutputStream
) {
    private val writeLock = Any()
    private var netIn: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize + 1024) // write mode
    private var appIn: ByteBuffer = ByteBuffer.allocate(engine.session.applicationBufferSize + 1024) // write mode
    private var netOut: ByteBuffer = ByteBuffer.allocate(engine.session.packetBufferSize + 1024)
    @Volatile private var inboundDone = false

    val protocol: String get() = engine.session.protocol
    val cipher: String get() = engine.session.cipherSuite

    val input = object : InputStream() {
        override fun read(): Int { val b = ByteArray(1); return if (read(b, 0, 1) < 0) -1 else b[0].toInt() and 0xff }
        override fun read(b: ByteArray, off: Int, len: Int): Int = this@TlsEngineIo.read(b, off, len)
    }

    val output = object : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
        override fun write(b: ByteArray, off: Int, len: Int) = this@TlsEngineIo.write(b, off, len)
        override fun flush() { synchronized(writeLock) { rawOut.flush() } }
        override fun close() = this@TlsEngineIo.close()
    }

    fun handshake() {
        engine.beginHandshake()
        var hs = engine.handshakeStatus
        while (hs != HandshakeStatus.NOT_HANDSHAKING && hs != HandshakeStatus.FINISHED) {
            hs = when (hs) {
                HandshakeStatus.NEED_TASK -> { runTasks(); engine.handshakeStatus }
                HandshakeStatus.NEED_WRAP -> wrapStep(EMPTY)
                else -> unwrapStep() // NEED_UNWRAP and NEED_UNWRAP_AGAIN
            }
        }
    }

    private fun runTasks() {
        while (true) { val t = engine.delegatedTask ?: break; t.run() }
    }

    private fun fill() {
        if (!netIn.hasRemaining()) {
            val bigger = ByteBuffer.allocate(netIn.capacity() * 2)
            netIn.flip(); bigger.put(netIn); netIn = bigger
        }
        val n = rawIn.read(netIn.array(), netIn.arrayOffset() + netIn.position(), netIn.remaining())
        if (n < 0) throw EOFException("peer closed during TLS")
        netIn.position(netIn.position() + n)
    }

    /** One unwrap attempt (reads from the socket when the engine needs more). Returns the new handshake status. */
    private fun unwrapStep(): HandshakeStatus {
        while (true) {
            netIn.flip()
            val r = try { engine.unwrap(netIn, appIn) } finally { netIn.compact() }
            when (r.status) {
                Status.BUFFER_UNDERFLOW -> { fill() }
                Status.BUFFER_OVERFLOW -> {
                    val bigger = ByteBuffer.allocate(appIn.capacity() * 2)
                    appIn.flip(); bigger.put(appIn); appIn = bigger
                }
                Status.CLOSED -> { inboundDone = true; return r.handshakeStatus }
                Status.OK -> return r.handshakeStatus
                else -> throw IOException("unwrap: ${r.status}")
            }
        }
    }

    private fun wrapStep(src: ByteBuffer): HandshakeStatus {
        synchronized(writeLock) {
            while (true) {
                netOut.clear()
                val r: SSLEngineResult = engine.wrap(src, netOut)
                netOut.flip()
                if (netOut.hasRemaining()) rawOut.write(netOut.array(), netOut.arrayOffset() + netOut.position(), netOut.remaining())
                when (r.status) {
                    Status.BUFFER_OVERFLOW -> netOut = ByteBuffer.allocate(netOut.capacity() * 2)
                    Status.CLOSED, Status.OK -> { rawOut.flush(); return r.handshakeStatus }
                    else -> throw IOException("wrap: ${r.status}")
                }
            }
        }
    }

    private fun settle(initial: HandshakeStatus) {
        var hs = initial
        while (true) {
            hs = when (hs) {
                HandshakeStatus.NEED_TASK -> { runTasks(); engine.handshakeStatus }
                HandshakeStatus.NEED_WRAP -> wrapStep(EMPTY)
                else -> return
            }
        }
    }

    private fun read(dst: ByteArray, off: Int, len: Int): Int {
        if (len == 0) return 0
        while (true) {
            if (appIn.position() > 0) {
                appIn.flip()
                val n = minOf(len, appIn.remaining())
                appIn.get(dst, off, n)
                appIn.compact()
                return n
            }
            if (inboundDone) return -1
            val hs = try { unwrapStep() } catch (e: EOFException) { inboundDone = true; return -1 }
            settle(hs)
        }
    }

    private fun write(src: ByteArray, off: Int, len: Int) {
        val bb = ByteBuffer.wrap(src, off, len)
        while (bb.hasRemaining()) {
            val hs = wrapStep(bb)
            settle(hs)
        }
    }

    fun close() {
        try { engine.closeOutbound(); wrapStep(EMPTY) } catch (_: Exception) {}
    }

    private companion object { val EMPTY: ByteBuffer = ByteBuffer.allocate(0) }
}
