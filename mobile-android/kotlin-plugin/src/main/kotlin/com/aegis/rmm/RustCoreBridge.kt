package com.aegis.rmm

/**
 * JNI / FFI Bridge to `core-rust` (`libaegis_core.so`).
 * All cryptographic keys, X25519 ECDH, Ed25519 verification, and ChaCha20-Poly1305
 * encryption execute inside Rust memory with `zeroize` hygiene.
 */
object RustCoreBridge {
    init {
        System.loadLibrary("aegis_core")
    }

    external fun initiateE2eeHandshake(sessionId: String, localEd25519Seed: ByteArray): String

    external fun completeE2eeHandshake(
        sessionId: String,
        peerBundleJson: String,
        peerEd25519PubB64: String
    ): String // Returns JSON VisualVerificationCode { numeric_code, emojis }

    external fun encryptFrame(plaintext: ByteArray): ByteArray

    external fun decryptFrame(seq: Long, ciphertext: ByteArray): ByteArray

    external fun verifyAndDecryptControlPacket(
        seq: Long,
        ciphertext: ByteArray
    ): String?

    external fun destroySessionAndZeroize()
}
