// Kotlin, Android 8+, installed-app list for the picker
package com.zesty.capture.core

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable

data class AppEntry(val label: String, val pkg: String, val uid: Int, val icon: Drawable, val system: Boolean)

object AppLoader {
    /** Blocking; call off the main thread. Apps without INTERNET permission are skipped. */
    fun load(ctx: Context, includeSystem: Boolean): List<AppEntry> {
        val pm = ctx.packageManager
        return pm.getInstalledApplications(0).asSequence()
            .filter { it.packageName != ctx.packageName }
            .filter { pm.checkPermission("android.permission.INTERNET", it.packageName) == PackageManager.PERMISSION_GRANTED }
            .map { ai ->
                val sys = (ai.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
                Triple(ai, sys, 0)
            }
            .filter { includeSystem || !it.second }
            .map { (ai, sys, _) ->
                AppEntry(pm.getApplicationLabel(ai).toString(), ai.packageName, ai.uid, pm.getApplicationIcon(ai), sys)
            }
            .sortedBy { it.label.lowercase() }
            .toList()
    }

    fun find(ctx: Context, pkg: String): AppEntry? = try {
        val pm = ctx.packageManager
        val ai = pm.getApplicationInfo(pkg, 0)
        AppEntry(pm.getApplicationLabel(ai).toString(), pkg, ai.uid, pm.getApplicationIcon(ai),
            (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
    } catch (_: Exception) { null }
}
