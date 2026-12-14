package com.aegis.rmm

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.graphics.PixelFormat
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.ImageReader
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder

/**
 * Android Host Screen Capture Foreground Service (MediaProjection API)
 *
 * Security & Anti-Abuse Controls:
 *  1. Captures frames strictly in RAM (`ImageReader`) and encrypts immediately via
 *     `RustCoreBridge.encryptFrame()` — NEVER writes temp images/videos to storage.
 *  2. Automatically pauses/blackouts frames whenever `RemoteControlAccessibilityService.isSensitiveScreenActive`
 *     is true (banking apps / password screens).
 *  3. Displays a persistent Foreground Notification with a 1-Tap "ตัดการเชื่อมต่อฉุกเฉิน (Kill Switch)"
 *     button that terminates the session, stops capture, and calls `RustCoreBridge.destroySessionAndZeroize()`.
 */
class ScreenCaptureService : Service() {

    private var mediaProjection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var imageReader: ImageReader? = null
    private var captureThread: HandlerThread? = null
    private var captureHandler: Handler? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_EMERGENCY_KILL) {
            emergencyKillSession()
            return START_NOT_STICKY
        }

        val resultCode = intent?.getIntExtra(EXTRA_RESULT_CODE, -1) ?: -1
        val resultData: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent?.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent?.getParcelableExtra(EXTRA_RESULT_DATA)
        }

        if (resultCode == -1 || resultData == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        startForeground(NOTIFICATION_ID, buildPersistentNotification())
        startCapturePipeline(resultCode, resultData)
        return START_NOT_STICKY
    }

    private fun startCapturePipeline(resultCode: Int, data: Intent) {
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        mediaProjection = mpm.getMediaProjection(resultCode, data)

        val metrics = resources.displayMetrics
        val width = metrics.widthPixels
        val height = metrics.heightPixels
        val dpi = metrics.densityDpi

        captureThread = HandlerThread("AegisScreenCapture").apply { start() }
        captureHandler = Handler(captureThread!!.looper)

        imageReader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2).apply {
            setOnImageAvailableListener({ reader ->
                val image = reader.acquireLatestImage() ?: return@setOnImageAvailableListener
                try {
                    // Pause transmission automatically on banking apps / password screens
                    if (RemoteControlAccessibilityService.isSensitiveScreenActive) {
                        return@setOnImageAvailableListener
                    }

                    val plane = image.planes[0]
                    val buffer = plane.buffer
                    val rawBytes = ByteArray(buffer.remaining())
                    buffer.get(rawBytes)

                    // Encrypt strictly in memory via Rust ChaCha20-Poly1305 before transmission
                    val encryptedFrame = RustCoreBridge.encryptFrame(rawBytes)
                    rawBytes.fill(0) // Wipe raw RGBA frame from JVM heap immediately
                    onEncryptedFrameCallback?.invoke(encryptedFrame)
                } finally {
                    image.close()
                }
            }, captureHandler)
        }

        virtualDisplay = mediaProjection?.createVirtualDisplay(
            "AegisRmmCapture",
            width,
            height,
            dpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            imageReader!!.surface,
            null,
            captureHandler
        )
    }

    private fun buildPersistentNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Aegis RMM Active Remote Session",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Persistent indicator while your Android screen is being shared."
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }

        val killIntent = Intent(this, ScreenCaptureService::class.java).apply {
            action = ACTION_EMERGENCY_KILL
        }
        val killPendingIntent = PendingIntent.getService(
            this,
            0,
            killIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setContentTitle("Aegis RMM: กำลังถูกควบคุมระยะไกล (E2EE)")
            .setContentText("แตะปุ่มด้านล่างเพื่อตัดการเชื่อมต่อฉุกเฉินและทำลายกุญแจทันที")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "ตัดการเชื่อมต่อฉุกเฉิน (Kill Switch)",
                    killPendingIntent
                ).build()
            )
            .build()
    }

    /**
     * Emergency Kill Switch: stops screen capture, disables Accessibility input,
     * and zeroizes all session keys inside Rust RAM immediately.
     */
    private fun emergencyKillSession() {
        RemoteControlAccessibilityService.revokeActiveSession()
        RustCoreBridge.destroySessionAndZeroize()
        cleanupCapture()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun cleanupCapture() {
        virtualDisplay?.release()
        virtualDisplay = null
        imageReader?.close()
        imageReader = null
        mediaProjection?.stop()
        mediaProjection = null
        captureThread?.quitSafely()
        captureThread = null
    }

    override fun onDestroy() {
        cleanupCapture()
        super.onDestroy()
    }

    companion object {
        const val CHANNEL_ID = "aegis_rmm_remote_session"
        const val NOTIFICATION_ID = 9001
        const val ACTION_EMERGENCY_KILL = "com.aegis.rmm.ACTION_EMERGENCY_KILL"
        const val EXTRA_RESULT_CODE = "extra_result_code"
        const val EXTRA_RESULT_DATA = "extra_result_data"

        @Volatile
        var onEncryptedFrameCallback: ((ByteArray) -> Unit)? = null
    }
}
