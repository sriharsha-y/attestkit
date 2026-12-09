package io.github.sriharshay.attestkit

import java.security.MessageDigest

/**
 * The binding convention shared by every AttestKit SDK and the server verifier:
 * `clientData = UTF-8(body) || challengeBytes`.
 */
object Binding {
    /** Bytes to sign with an attested key, or to hash for Play Integrity / App Attest. */
    @JvmStatic
    fun clientData(body: String, challenge: ByteArray): ByteArray = body.toByteArray(Charsets.UTF_8) + challenge

    /** Play Integrity `requestHash`: base64url (no padding) of SHA-256(clientData). */
    @JvmStatic
    fun requestHash(body: String, challenge: ByteArray): String = Base64Url.encode(sha256(clientData(body, challenge)))

    @JvmStatic
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    /** Decodes a challenge sent by the server as base64url (padding optional). */
    @JvmStatic
    fun decodeChallenge(base64Url: String): ByteArray = Base64Url.decode(base64Url)
}

/** Minimal RFC 4648 base64url codec (works on every API level and in JVM unit tests). */
object Base64Url {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    private val REVERSE = IntArray(128) { -1 }.also { r ->
        ALPHABET.forEachIndexed { i, c -> r[c.code] = i }
        r['+'.code] = 62
        r['/'.code] = 63
    }

    @JvmStatic
    fun encode(data: ByteArray): String {
        val sb = StringBuilder((data.size + 2) / 3 * 4)
        var i = 0
        while (i + 3 <= data.size) {
            val n = (data[i].toInt() and 0xff shl 16) or (data[i + 1].toInt() and 0xff shl 8) or (data[i + 2].toInt() and 0xff)
            sb.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63]).append(ALPHABET[n shr 6 and 63]).append(ALPHABET[n and 63])
            i += 3
        }
        when (data.size - i) {
            1 -> {
                val n = data[i].toInt() and 0xff shl 16
                sb.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63])
            }
            2 -> {
                val n = (data[i].toInt() and 0xff shl 16) or (data[i + 1].toInt() and 0xff shl 8)
                sb.append(ALPHABET[n shr 18 and 63]).append(ALPHABET[n shr 12 and 63]).append(ALPHABET[n shr 6 and 63])
            }
        }
        return sb.toString()
    }

    /** Standard base64 (with padding), for sending binary values to servers that expect it. */
    @JvmStatic
    fun encodeStandard(data: ByteArray): String {
        val s = encode(data).replace('-', '+').replace('_', '/')
        return s + "=".repeat((4 - s.length % 4) % 4)
    }

    @JvmStatic
    fun decode(input: String): ByteArray {
        val s = input.trimEnd('=')
        require(s.length % 4 != 1) { "Invalid base64 length" }
        val out = java.io.ByteArrayOutputStream(s.length * 3 / 4)
        var buf = 0
        var bits = 0
        for (c in s) {
            val v = if (c.code < 128) REVERSE[c.code] else -1
            require(v >= 0) { "Invalid base64 character" }
            buf = (buf shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out.write(buf shr bits and 0xff)
            }
        }
        return out.toByteArray()
    }
}
