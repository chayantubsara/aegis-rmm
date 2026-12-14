package com.aegis.rmm

import java.net.URL
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException

/**
 * TLS Certificate Pinning Client for communicating with the organization's
 * Cloudflare Worker signaling endpoint.
 *
 * Verifies that at least one certificate in the server's TLS chain matches
 * a pinned SHA-256 SPKI fingerprint (defeats rogue CA / corporate MitM proxies).
 */
class SecureNetworkClient(
    private val workerHost: String,
    private val pinnedSpkiSha256Set: Set<String>
) {

    fun openPinnedConnection(path: String, method: String = "POST"): HttpsURLConnection {
        val url = URL("https://$workerHost$path")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            requestMethod = method
            connectTimeout = 10_000
            readTimeout = 15_000
            doInput = true
            doOutput = method != "GET"
            setRequestProperty("Content-Type", "application/json")
        }

        conn.connect()
        verifyServerCertificatePin(conn)
        return conn
    }

    private fun verifyServerCertificatePin(conn: HttpsURLConnection) {
        val certs = conn.serverCertificates
        val digest = MessageDigest.getInstance("SHA-256")

        val matched = certs.any { cert ->
            val spkiHash = digest.digest(cert.publicKey.encoded)
            val pin = "sha256/" + android.util.Base64.encodeToString(spkiHash, android.util.Base64.NO_WRAP)
            pinnedSpkiSha256Set.contains(pin)
        }

        if (!matched) {
            conn.disconnect()
            throw SSLPeerUnverifiedException(
                "Certificate Pinning verification failed for host: $workerHost"
            )
        }
    }
}
