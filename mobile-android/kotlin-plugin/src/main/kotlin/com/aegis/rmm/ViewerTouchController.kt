package com.aegis.rmm

import android.app.Activity
import android.content.Context
import android.view.GestureDetector
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.WindowManager
import org.json.JSONObject

/**
 * Android Viewer Mode Controller
 *
 * - Enforces `FLAG_SECURE` on Login, 2FA, and Settings screens
 * - Maps Android touch gestures to Remote Mouse/Scroll/Zoom events:
 *     * Single Tap        -> Left Click
 *     * Long Press        -> Right Click
 *     * Two-Finger Drag   -> Mouse Wheel Scroll
 *     * Pinch-to-Zoom     -> Local Viewport Zoom
 * - Special IT Keyboard Keys (`Ctrl`, `Alt`, `Del`, `Win`, `Esc`, `Tab`, `F1`–`F12`)
 * - UAC Elevation Request gated by fresh 6-digit TOTP 2FA code
 */
class ViewerTouchController(
    context: Context,
    private val onEncryptedInputReady: (ByteArray) -> Unit,
    private val onViewportScaleChanged: (Float) -> Unit
) {
    private var scaleFactor = 1.0f
    private var lastTwoFingerY = 0f

    private val gestureDetector = GestureDetector(
        context,
        object : GestureDetector.SimpleOnGestureListener() {
            override fun onSingleTapConfirmed(e: MotionEvent): Boolean {
                sendMouseEvent("left_click", e.x, e.y, 0f)
                return true
            }

            override fun onLongPress(e: MotionEvent) {
                sendMouseEvent("right_click", e.x, e.y, 0f)
            }
        }
    )

    private val scaleDetector = ScaleGestureDetector(
        context,
        object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
            override fun onScale(detector: ScaleGestureDetector): Boolean {
                scaleFactor = (scaleFactor * detector.scaleFactor).coerceIn(0.5f, 4.0f)
                onViewportScaleChanged(scaleFactor)
                return true
            }
        }
    )

    fun onTouchEvent(event: MotionEvent): Boolean {
        scaleDetector.onTouchEvent(event)
        gestureDetector.onTouchEvent(event)

        // Two-finger vertical drag -> remote scroll wheel
        if (event.pointerCount == 2) {
            val avgY = (event.getY(0) + event.getY(1)) / 2f
            when (event.actionMasked) {
                MotionEvent.ACTION_POINTER_DOWN -> lastTwoFingerY = avgY
                MotionEvent.ACTION_MOVE -> {
                    val deltaY = avgY - lastTwoFingerY
                    if (kotlin.math.abs(deltaY) > 6f) {
                        sendMouseEvent("scroll", event.getX(0), avgY, deltaY)
                        lastTwoFingerY = avgY
                    }
                }
            }
        }
        return true
    }

    private fun sendMouseEvent(action: String, x: Float, y: Float, scrollDelta: Float) {
        val payload = JSONObject().apply {
            put("type", "mouse")
            put("action", action)
            put("x", x)
            put("y", y)
            put("scroll_delta", scrollDelta)
        }.toString().toByteArray(Charsets.UTF_8)

        val encrypted = RustCoreBridge.encryptFrame(payload)
        onEncryptedInputReady(encrypted)
    }

    /**
     * Send Special IT Keyboard combination (e.g. `Ctrl`, `Alt`, `Del`, `Win`, `Esc`, `Tab`, `F1`..`F12`).
     */
    fun sendSpecialKeyCombo(keys: List<String>) {
        val payload = JSONObject().apply {
            put("type", "key_combo")
            put("keys", org.json.JSONArray(keys))
        }.toString().toByteArray(Charsets.UTF_8)

        onEncryptedInputReady(RustCoreBridge.encryptFrame(payload))
    }

    /**
     * Request UAC Elevation on remote Windows Host — requires fresh 6-digit TOTP 2FA code.
     */
    fun requestUacElevation(sessionId: String, totpCode: String, reason: String): Boolean {
        if (!Regex("^\\d{6}$").matches(totpCode.trim())) return false
        val payload = JSONObject().apply {
            put("type", "uac_elevation_request")
            put("session_id", sessionId)
            put("totp_code", totpCode.trim())
            put("reason", reason.trim())
        }.toString().toByteArray(Charsets.UTF_8)

        onEncryptedInputReady(RustCoreBridge.encryptFrame(payload))
        return true
    }

    companion object {
        val IT_SPECIAL_KEYS = listOf(
            "Ctrl", "Alt", "Del", "Win", "Esc", "Tab",
            "F1", "F2", "F3", "F4", "F5", "F6",
            "F7", "F8", "F9", "F10", "F11", "F12"
        )

        /**
         * Enable `FLAG_SECURE` on Login, 2FA, and Settings Activities to block
         * screenshots and screen-recording malware.
         */
        fun enforceScreenCaptureProtection(activity: Activity) {
            activity.window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
    }
}
