package com.aegis.rmm

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.view.accessibility.AccessibilityEvent
import org.json.JSONObject

/**
 * Android Host Remote Input Service (AccessibilityService)
 *
 * Security & Anti-Abuse Controls:
 *  1. Executes `dispatchGesture()` ONLY when `verifiedSessionActive == true` AND the packet
 *     passes Ed25519/ChaCha20-Poly1305 verification inside `RustCoreBridge`.
 *  2. Sensitive Screen Detection: Automatically pauses remote input and signals
 *     `ScreenCaptureService` to blackout frames whenever the user opens a banking app
 *     or focuses a password input field (`isPassword == true`).
 */
class RemoteControlAccessibilityService : AccessibilityService() {

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event == null) return

        val pkg = event.packageName?.toString()?.lowercase() ?: ""
        val isBankingApp = SENSITIVE_PACKAGE_PREFIXES.any { pkg.startsWith(it) }
        val isPasswordField = event.isPassword ||
            (event.source?.isPassword == true)

        isSensitiveScreenActive = isBankingApp || isPasswordField
    }

    override fun onInterrupt() {
        revokeActiveSession()
    }

    override fun onDestroy() {
        revokeActiveSession()
        instance = null
        super.onDestroy()
    }

    /**
     * Decrypt & verify an incoming control packet via Rust Core, then dispatch
     * touch/swipe gesture ONLY if session is verified and screen is not sensitive.
     */
    fun handleEncryptedControlPacket(seq: Long, ciphertext: ByteArray): Boolean {
        if (!verifiedSessionActive || isSensitiveScreenActive) {
            return false
        }

        val jsonStr = RustCoreBridge.verifyAndDecryptControlPacket(seq, ciphertext) ?: return false
        val obj = JSONObject(jsonStr)
        val type = obj.optString("type")

        return when (type) {
            "tap" -> dispatchTap(
                obj.getDouble("x").toFloat(),
                obj.getDouble("y").toFloat(),
                obj.optLong("duration_ms", 50L)
            )
            "swipe" -> dispatchSwipe(
                obj.getDouble("start_x").toFloat(),
                obj.getDouble("start_y").toFloat(),
                obj.getDouble("end_x").toFloat(),
                obj.getDouble("end_y").toFloat(),
                obj.optLong("duration_ms", 250L)
            )
            else -> false
        }
    }

    private fun dispatchTap(x: Float, y: Float, durationMs: Long): Boolean {
        val path = Path().apply { moveTo(x, y) }
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs.coerceIn(10L, 1500L))
        return dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    private fun dispatchSwipe(
        startX: Float,
        startY: Float,
        endX: Float,
        endY: Float,
        durationMs: Long
    ): Boolean {
        val path = Path().apply {
            moveTo(startX, startY)
            lineTo(endX, endY)
        }
        val stroke = GestureDescription.StrokeDescription(path, 0L, durationMs.coerceIn(50L, 2000L))
        return dispatchGesture(GestureDescription.Builder().addStroke(stroke).build(), null, null)
    }

    companion object {
        @Volatile
        var instance: RemoteControlAccessibilityService? = null
            private set

        @Volatile
        var verifiedSessionActive: Boolean = false
            private set

        @Volatile
        var isSensitiveScreenActive: Boolean = false
            private set

        // Common banking / authenticator / password manager package prefixes (extensible via policy)
        private val SENSITIVE_PACKAGE_PREFIXES = listOf(
            "com.scb.",
            "com.kasikorn.",
            "ktbcs.netbank",
            "com.bbl.mobilebanking",
            "com.ttbbank.",
            "com.krungsri.",
            "com.google.android.apps.authenticator2",
            "com.bitwarden.",
            "com.agilebits.onepassword"
        )

        fun activateVerifiedSession() {
            verifiedSessionActive = true
        }

        fun revokeActiveSession() {
            verifiedSessionActive = false
        }
    }
}
