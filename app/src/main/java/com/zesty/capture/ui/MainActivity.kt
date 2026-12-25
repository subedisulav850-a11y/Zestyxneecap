// Kotlin, Android 8+, host activity with bottom navigation
package com.zesty.capture.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import com.zesty.capture.R
import com.zesty.capture.databinding.ActivityMainBinding

class MainActivity : AppCompatActivity() {
    private lateinit var b: ActivityMainBinding

    private val notifPerm = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        b = ActivityMainBinding.inflate(layoutInflater)
        setContentView(b.root)

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)

        b.bottomNav.setOnItemSelectedListener {
            show(
                when (it.itemId) {
                    R.id.nav_packets -> PacketsFragment()
                    R.id.nav_decoder -> DecoderFragment()
                    R.id.nav_sessions -> SessionsFragment()
                    R.id.nav_settings -> SettingsFragment()
                    else -> CaptureFragment()
                }
            )
            true
        }
        if (savedInstanceState == null) show(CaptureFragment())
    }

    fun goToCapture() { b.bottomNav.selectedItemId = R.id.nav_capture }

    private fun show(f: Fragment) {
        supportFragmentManager.beginTransaction().replace(R.id.container, f).commit()
    }
}
