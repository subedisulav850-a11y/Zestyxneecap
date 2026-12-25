// Kotlin, Android 8+, VpnService: establishes the TUN device and drives TunRelay. No root required.
package com.zesty.capture.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.zesty.capture.R
import com.zesty.capture.core.FlowStore
import com.zesty.capture.core.PacketCapture
import com.zesty.capture.ui.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

sealed class VpnCaptureStatus {
    object Idle : VpnCaptureStatus()
    data class Running(val pkg: String?, val since: Long) : VpnCaptureStatus()
    data class Failed(val message: String) : VpnCaptureStatus()
}

class TunVpnService : VpnService() {
    private var fd: ParcelFileDescriptor? = null
    private var relay: TunRelay? = null
    @Volatile private var tickerRunning = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) { teardown(); stopSelf(); return START_NOT_STICKY }
        val pkg = intent?.getStringExtra(EXTRA_PKG)
        startTun(pkg)
        return START_STICKY
    }

    private fun startTun(pkg: String?) {
        try {
            val b = Builder()
                .setSession("Zesty X Proxy")
                .addAddress(TUN_ADDR, 32)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("8.8.8.8")
                .setMtu(1500)
                .setBlocking(true)
            if (pkg != null) { try { b.addAllowedApplication(pkg) } catch (_: Exception) {} }
            if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
            val established = b.establish() ?: return fail("VPN permission not granted or another VPN is active")
            fd = established
            enterForeground(pkg)

            val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
            val file = File(File(filesDir, "pcaps"), "zesty_vpn_${stamp}.pcap")
            PacketCapture.begin(file)

            val input = FileInputStream(established.fileDescriptor)
            val output = FileOutputStream(established.fileDescriptor)
            val r = TunRelay(input, output)
            relay = r
            r.start()
            status.value = VpnCaptureStatus.Running(pkg, System.currentTimeMillis())
            tickerRunning = true
            Thread({ while (tickerRunning) { PacketCapture.publish(); Thread.sleep(400) } }, "zesty-pkt-ticker").apply { isDaemon = true }.start()
        } catch (e: Exception) {
            fail("${e.javaClass.simpleName}: ${e.message}")
        }
    }

    private fun fail(msg: String) {
        status.value = VpnCaptureStatus.Failed(msg)
        teardown()
        stopSelf()
    }

    private fun teardown() {
        tickerRunning = false
        try { relay?.stop() } catch (_: Exception) {}
        relay = null
        try { fd?.close() } catch (_: Exception) {}
        fd = null
        PacketCapture.end()
        if (status.value !is VpnCaptureStatus.Failed) status.value = VpnCaptureStatus.Idle
    }

    override fun onDestroy() { teardown(); super.onDestroy() }
    override fun onRevoke() { teardown(); stopSelf(); super.onRevoke() }

    private fun enterForeground(pkg: String?) {
        if (Build.VERSION.SDK_INT >= 26) {
            val nm = getSystemService(NotificationManager::class.java)
            if (nm.getNotificationChannel(CHANNEL) == null)
                nm.createNotificationChannel(NotificationChannel(CHANNEL, "VPN capture", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunVpnService::class.java).setAction(ACTION_STOP), PendingIntent.FLAG_IMMUTABLE)
        val n: Notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat_zesty)
            .setContentTitle("Zesty X Proxy — VPN capture")
            .setContentText(if (pkg != null) "Capturing $pkg" else "Capturing all apps")
            .setOngoing(true).setContentIntent(open).addAction(0, "Stop", stop).build()
        startForeground(NOTIF_ID, n)
    }

    companion object {
        const val ACTION_STOP = "com.zesty.capture.vpn.STOP"
        const val EXTRA_PKG = "pkg"
        const val TUN_ADDR = "10.0.8.2"
        private const val CHANNEL = "vpn_capture"
        private const val NOTIF_ID = 9
        val status = MutableStateFlow<VpnCaptureStatus>(VpnCaptureStatus.Idle)

        fun start(ctx: Context, pkg: String?) {
            ctx.startService(Intent(ctx, TunVpnService::class.java).putExtra(EXTRA_PKG, pkg))
        }
        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, TunVpnService::class.java).setAction(ACTION_STOP))
        }
    }
}
