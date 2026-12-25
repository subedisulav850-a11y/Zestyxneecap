// Kotlin, Android 8+, foreground service: CA -> listeners -> root redirect, and the reverse on stop
package com.zesty.capture.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import com.zesty.capture.R
import com.zesty.capture.ZestyApp
import com.zesty.capture.core.FlowStore
import com.zesty.capture.core.ProxyEnv
import com.zesty.capture.core.ProxyServer
import com.zesty.capture.core.Redirect
import com.zesty.capture.core.Root
import com.zesty.capture.ui.MainActivity
import java.util.concurrent.Executors

class CaptureService : Service() {
    private val worker = Executors.newSingleThreadExecutor()
    private val ui = Handler(Looper.getMainLooper())
    private var server: ProxyServer? = null
    private var redirected = false
    @Volatile private var label = ""
    @Volatile private var active = false

    private val ticker = object : Runnable {
        override fun run() {
            if (!active) return
            notifyText("${FlowStore.count()} requests · $label")
            ui.postDelayed(this, 2000)
        }
    }

    override fun onBind(i: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> { worker.execute { teardown(); ui.post { stopSelf() } } }
            ACTION_START -> {
                val pkg = intent.getStringExtra(EXTRA_PKG) ?: ""
                val lbl = intent.getStringExtra(EXTRA_LABEL) ?: pkg
                val uid = intent.getIntExtra(EXTRA_UID, -1)
                label = lbl
                enterForeground("Starting capture…")
                CaptureState.status.value = CaptureStatus.Starting
                worker.execute { startCapture(pkg, lbl, uid) }
            }
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startCapture(pkg: String, lbl: String, uid: Int) {
        val app = ZestyApp.instance
        try {
            if (uid < 0 || pkg.isEmpty()) return fail("No app selected")
            if (!Root.isGranted()) return fail("Superuser permission denied")
            app.ca.init()
            val ports = app.prefs.ports()
            if (ports.isEmpty()) return fail("No valid ports configured (Settings)")

            FlowStore.maxBodyBytes = app.prefs.maxBodyMb * 1024L * 1024L
            FlowStore.beginLive(pkg, lbl)
            val s = ProxyServer(ports, ProxyEnv(app.ca, pkg, app.prefs.mitm))
            val failed = s.start()
            if (failed.isNotEmpty()) { s.stop(); FlowStore.endLive(); return fail("Cannot bind local ports: ${failed.joinToString()}") }
            server = s

            val r = Redirect.apply(uid, ports, app.prefs.blockQuic)
            if (!r.ok) { s.stop(); server = null; FlowStore.endLive(); return fail("iptables failed: ${r.output.take(300)}") }
            redirected = true

            active = true
            CaptureState.status.value = CaptureStatus.Running(pkg, lbl, System.currentTimeMillis())
            ui.post(ticker)
        } catch (e: Exception) {
            teardown(); fail("${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun fail(msg: String) {
        CaptureState.status.value = CaptureStatus.Failed(msg)
        ui.post { stopSelf() }
    }

    /** Single cleanup path for stop, failure and service death. */
    @Synchronized
    private fun teardown() {
        if (CaptureState.status.value is CaptureStatus.Running) CaptureState.status.value = CaptureStatus.Stopping
        active = false
        if (redirected) { Redirect.remove(); redirected = false }
        server?.stop(); server = null
        if (FlowStore.live) FlowStore.endLive()
        if (CaptureState.status.value !is CaptureStatus.Failed) CaptureState.status.value = CaptureStatus.Idle
    }

    override fun onTaskRemoved(rootIntent: Intent?) { worker.execute { teardown() }; super.onTaskRemoved(rootIntent) }

    override fun onDestroy() {
        ui.removeCallbacks(ticker)
        if (redirected || server != null) teardown() // must not leave the app's traffic redirected into a dead port
        worker.shutdown()
        super.onDestroy()
    }

    // ---- notification ----
    private fun channel() {
        if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL) == null)
                nm.createNotificationChannel(NotificationChannel(CHANNEL, "Capture status", NotificationManager.IMPORTANCE_LOW))
        }
    }

    private fun build(text: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(
            this, 1, Intent(this, CaptureService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_zesty)
            .setContentTitle("Zesty Capture Proxy")
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(0, "Stop", stop)
            .build()
    }

    private fun enterForeground(text: String) {
        channel()
        val n = build(text)
        if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIF_ID, n)
    }

    private fun notifyText(text: String) {
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, build(text))
    }

    companion object {
        const val ACTION_START = "com.zesty.capture.START"
        const val ACTION_STOP = "com.zesty.capture.STOP"
        const val EXTRA_PKG = "pkg"
        const val EXTRA_LABEL = "label"
        const val EXTRA_UID = "uid"
        private const val CHANNEL = "capture"
        private const val NOTIF_ID = 7

        fun start(ctx: Context, pkg: String, label: String, uid: Int) {
            val i = Intent(ctx, CaptureService::class.java).setAction(ACTION_START)
                .putExtra(EXTRA_PKG, pkg).putExtra(EXTRA_LABEL, label).putExtra(EXTRA_UID, uid)
            androidx.core.content.ContextCompat.startForegroundService(ctx, i)
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, CaptureService::class.java).setAction(ACTION_STOP))
        }
    }
}
