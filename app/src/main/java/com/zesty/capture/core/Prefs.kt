// Kotlin, Android 8+, app settings
package com.zesty.capture.core

import android.content.Context
import android.content.SharedPreferences

class Prefs(ctx: Context) {
    private val sp: SharedPreferences = ctx.applicationContext.getSharedPreferences("zesty_prefs", Context.MODE_PRIVATE)

    var selectedPkg: String
        get() = sp.getString("pkg", "") ?: ""
        set(v) = sp.edit().putString("pkg", v).apply()

    /** Original destination ports that get redirected. Each gets a local listener on 20000+port. */
    var portsCsv: String
        get() = sp.getString("ports", "80,443,8080,8443") ?: "80,443,8080,8443"
        set(v) = sp.edit().putString("ports", v).apply()

    var mitm: Boolean
        get() = sp.getBoolean("mitm", true)
        set(v) = sp.edit().putBoolean("mitm", v).apply()

    var blockQuic: Boolean
        get() = sp.getBoolean("quic", true)
        set(v) = sp.edit().putBoolean("quic", v).apply()

    var maxBodyMb: Int
        get() = sp.getInt("maxbody", 16)
        set(v) = sp.edit().putInt("maxbody", v.coerceIn(1, 256)).apply()

    // UDP game-protocol session (manually entered, or extracted elsewhere and pasted in):
    // hex key (32 hex chars = 16 bytes TEA key) + 5-char layout mask using digits 0-4, a permutation of them.
    var udpKeyHex: String
        get() = sp.getString("udp_key", "") ?: ""
        set(v) = sp.edit().putString("udp_key", v.trim()).apply()

    var udpMask: String
        get() = sp.getString("udp_mask", "") ?: ""
        set(v) = sp.edit().putString("udp_mask", v.trim()).apply()

    var showSystemApps: Boolean
        get() = sp.getBoolean("sysapps", false)
        set(v) = sp.edit().putBoolean("sysapps", v).apply()

    fun ports(): List<Int> = parsePorts(portsCsv)

    companion object {
        const val LOCAL_BASE = 20000
        fun parsePorts(csv: String): List<Int> =
            csv.split(',', ' ', ';').mapNotNull { it.trim().toIntOrNull() }
                .filter { it in 1..(65535 - LOCAL_BASE) && it != 0 }.distinct()
        fun localPort(orig: Int) = LOCAL_BASE + orig
    }
}
