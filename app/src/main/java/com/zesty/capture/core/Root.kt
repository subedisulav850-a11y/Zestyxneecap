// Kotlin, Android 8+, root shell helper (su via ProcessBuilder, no extra deps)
package com.zesty.capture.core

import java.util.concurrent.TimeUnit

object Root {
    data class Result(val code: Int, val output: String) {
        val ok get() = code == 0
    }

    @Volatile private var cachedGranted: Boolean? = null

    /** Runs the commands in one su session. Output is stdout+stderr merged. */
    fun exec(vararg commands: String, timeoutSec: Long = 25): Result {
        return try {
            val p = ProcessBuilder("su").redirectErrorStream(true).start()
            p.outputStream.bufferedWriter().use { w ->
                for (c in commands) { w.write(c); w.write("\n") }
                w.write("exit \$?\n")
            }
            val out = StringBuilder()
            val reader = Thread {
                try { p.inputStream.bufferedReader().forEachLine { out.appendLine(it) } } catch (_: Exception) {}
            }
            reader.start()
            if (!p.waitFor(timeoutSec, TimeUnit.SECONDS)) {
                p.destroyForcibly()
                return Result(-1, out.toString() + "\n[timeout]")
            }
            reader.join(1000)
            Result(p.exitValue(), out.toString().trim())
        } catch (e: Exception) {
            Result(-2, "su failed: ${e.message}")
        }
    }

    /** Triggers the superuser grant prompt if needed. Blocking. */
    fun isGranted(force: Boolean = false): Boolean {
        if (!force) cachedGranted?.let { return it }
        val r = exec("id", timeoutSec = 60)
        val ok = r.ok && r.output.contains("uid=0")
        cachedGranted = ok
        return ok
    }

    fun shQuote(s: String) = "'" + s.replace("'", "'\\''") + "'"
}
