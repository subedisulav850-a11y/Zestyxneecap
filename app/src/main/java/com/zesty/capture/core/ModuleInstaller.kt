// Kotlin, Android 8+, root: system-CA trust (runtime + Magisk/KernelSU/APatch module)
package com.zesty.capture.core

import android.content.Context
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

object ModuleInstaller {
    const val MODULE_ID = "zesty_capture_proxy"
    private const val MODULE_DIR = "/data/adb/modules/$MODULE_ID"

    private val ASSET_FILES = listOf(
        "module.prop" to "module.prop",
        "service.sh" to "service.sh",
        "customize.sh" to "customize.sh",
        "update-binary" to "META-INF/com/google/android/update-binary",
        "updater-script" to "META-INF/com/google/android/updater-script"
    )

    /** Flashable zip (Magisk / KernelSU / APatch "install from storage"). */
    fun buildZip(ctx: Context, ca: CaManager, out: File): File {
        ca.init()
        out.parentFile?.mkdirs()
        ZipOutputStream(out.outputStream().buffered()).use { z ->
            for ((asset, entry) in ASSET_FILES) {
                z.putNextEntry(ZipEntry(entry))
                z.write(ctx.assets.open("module/$asset").use { it.readBytes() })
                z.closeEntry()
            }
            z.putNextEntry(ZipEntry("system/etc/security/cacerts/${ca.subjectHashOld()}.0"))
            z.write(ca.pem().toByteArray())
            z.closeEntry()
        }
        return out
    }

    /** Writes the module straight into /data/adb/modules. Active after reboot. */
    fun installModule(ctx: Context, ca: CaManager): Root.Result {
        val stage = File(ctx.cacheDir, "module_stage")
        stage.deleteRecursively(); stage.mkdirs()
        val zip = buildZip(ctx, ca, File(ctx.cacheDir, "ZestyCaptureProxy-module.zip"))
        val unz = File(stage, "x").also { it.mkdirs() }
        java.util.zip.ZipInputStream(zip.inputStream().buffered()).use { zi ->
            var e = zi.nextEntry
            while (e != null) {
                if (!e.isDirectory && !e.name.startsWith("META-INF/")) {
                    val f = File(unz, e.name); f.parentFile?.mkdirs(); f.outputStream().use { zi.copyTo(it) }
                }
                e = zi.nextEntry
            }
        }
        val d = Root.shQuote(MODULE_DIR); val s = Root.shQuote(unz.absolutePath)
        val cacerts = "$MODULE_DIR/system/etc/security/cacerts"
        return Root.exec(
            "rm -rf $d", "mkdir -p $d", "cp -r $s/. $d/",
            "chown -R 0:0 $d", "chmod 755 $d/service.sh",
            "chmod 755 $d/system $d/system/etc $d/system/etc/security $cacerts",
            "chmod 644 $cacerts/*",
            "chcon -R u:object_r:system_security_cacerts_file:s0 $cacerts 2>/dev/null",
            "rm -f $d/disable $d/remove",
            "ls -l $cacerts"
        )
    }

    fun isModuleInstalled(): Boolean = Root.exec("[ -f $MODULE_DIR/module.prop ] && echo yes").output.contains("yes")

    /** Is our CA already in the store apps actually read right now? */
    fun isTrustedNow(ca: CaManager): Boolean {
        val h = ca.subjectHashOld() + ".0"
        val r = Root.exec("ls /apex/com.android.conscrypt/cacerts/$h /system/etc/security/cacerts/$h 2>/dev/null")
        return r.output.contains(h)
    }

    /** Immediate trust without reboot (bind-mounted merged store). Lost at reboot; use the module for persistence. */
    fun installRuntime(ctx: Context, ca: CaManager): Root.Result {
        ca.init()
        val tmp = "/data/local/tmp/zesty-certs"
        val cert = Root.shQuote(ca.hashedFile().absolutePath)
        val script = """
            rm -rf $tmp; mkdir -p $tmp
            SRC=/system/etc/security/cacerts
            [ -d /apex/com.android.conscrypt/cacerts ] && SRC=/apex/com.android.conscrypt/cacerts
            cp ${'$'}SRC/* $tmp/ 2>/dev/null
            cp $cert $tmp/
            chown -R 0:0 $tmp; chmod 755 $tmp; chmod 644 $tmp/*
            chcon -R u:object_r:system_file:s0 $tmp 2>/dev/null
            if [ -d /apex/com.android.conscrypt/cacerts ]; then
              mount --bind $tmp /apex/com.android.conscrypt/cacerts || exit 1
              for pid in 1 ${'$'}(pgrep zygote) ${'$'}(pgrep zygote64); do
                [ -d /proc/${'$'}pid/ns ] || continue
                nsenter --mount=/proc/${'$'}pid/ns/mnt -- /bin/sh -c "mount --bind $tmp /apex/com.android.conscrypt/cacerts" 2>/dev/null
              done
            else
              mount --bind $tmp /system/etc/security/cacerts || exit 1
            fi
            echo mounted
        """.trimIndent()
        return Root.exec(script)
    }
}
