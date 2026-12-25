// Kotlin, Android 8+, root: copies session/export data onto shared storage for the user to browse with a file manager
package com.zesty.capture.core

import java.io.File

object ExternalExport {
    const val BASE = "/storage/emulated/0/ZestyXProxy"

    fun ensureBase(): Root.Result = Root.exec("mkdir -p ${Root.shQuote(BASE)}", "chmod 777 ${Root.shQuote(BASE)}")

    /** Copies a single file into ZestyXProxy/[subdir]/, root-owned path included so scoped storage can't block it. */
    fun copyFile(src: File, subdir: String, destName: String = src.name): Root.Result {
        val dir = "$BASE/$subdir".trimEnd('/')
        val dst = "$dir/$destName"
        return Root.exec(
            "mkdir -p ${Root.shQuote(dir)}",
            "cp -f ${Root.shQuote(src.absolutePath)} ${Root.shQuote(dst)}",
            "chmod 666 ${Root.shQuote(dst)}"
        )
    }

    /** Copies a whole directory tree (e.g. a full session: flows.jsonl + bodies/) under ZestyXProxy/[subdir]/[dirName]. */
    fun copyDir(src: File, subdir: String, dirName: String = src.name): Root.Result {
        val dst = "$BASE/$subdir/$dirName".let { it.replace(Regex("/+"), "/") }
        return Root.exec(
            "mkdir -p ${Root.shQuote(dst)}",
            "cp -rf ${Root.shQuote(src.absolutePath)}/. ${Root.shQuote(dst)}/",
            "chmod -R 777 ${Root.shQuote(dst)}"
        )
    }

    fun pathFor(subdir: String, name: String = "") = ("$BASE/$subdir/$name").replace(Regex("/+"), "/").trimEnd('/')
}
