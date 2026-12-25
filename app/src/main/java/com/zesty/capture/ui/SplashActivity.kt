// Kotlin, Android 8+, loading screen: root grant, stale-rule cleanup, CA preparation
package com.zesty.capture.ui

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.zesty.capture.ZestyApp
import com.zesty.capture.core.Redirect
import com.zesty.capture.core.Root
import com.zesty.capture.databinding.ActivitySplashBinding
import com.zesty.capture.service.CaptureState
import com.zesty.capture.service.CaptureStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SplashActivity : AppCompatActivity() {
    private lateinit var b: ActivitySplashBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivitySplashBinding.inflate(layoutInflater)
        setContentView(b.root)

        lifecycleScope.launch {
            val t0 = System.currentTimeMillis()
            b.splashStatus.text = "Requesting superuser…"
            val granted = withContext(Dispatchers.IO) { Root.isGranted(force = true) }
            b.splashStatus.text = if (granted) "Root granted" else "No root access (capture disabled)"

            if (granted && CaptureState.status.value !is CaptureStatus.Running) {
                b.splashStatus.text = "Clearing stale redirect rules…"
                withContext(Dispatchers.IO) { Redirect.remove() }
            }

            b.splashStatus.text = "Preparing certificate authority…"
            withContext(Dispatchers.IO) { (application as ZestyApp).ca.init() }

            val wait = 1400 - (System.currentTimeMillis() - t0)
            if (wait > 0) delay(wait)
            startActivity(Intent(this@SplashActivity, MainActivity::class.java))
            finish()
        }
    }
}
