// Kotlin, Android 8+, Application: shared CA + store init
package com.zesty.capture

import android.app.Application
import com.zesty.capture.core.CaManager
import com.zesty.capture.core.FlowStore
import com.zesty.capture.core.Prefs
import java.io.File

class ZestyApp : Application() {
    val ca: CaManager by lazy { CaManager(File(filesDir, "ca")) }
    val prefs: Prefs by lazy { Prefs(this) }

    override fun onCreate() {
        super.onCreate()
        instance = this
        FlowStore.init(this)
    }

    companion object {
        lateinit var instance: ZestyApp; private set
    }
}
