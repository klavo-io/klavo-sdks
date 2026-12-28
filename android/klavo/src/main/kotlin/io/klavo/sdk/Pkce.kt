package io.klavo.sdk

import java.security.MessageDigest
import java.security.SecureRandom

data class KlavoPkce(
    val verifier: String,
    val challenge: String,
    val state: String,
    val nonce: String,
) {
    companion object {
        private val rng = SecureRandom()
        private const val URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        private val DECODE_TABLE = IntArray(128) { -1 }.apply {
            URL_ALPHABET.forEachIndexed { idx, ch -> this[ch.code] = idx }
            this['+'.code] = 62
            this['/'.code] = 63
        }

        fun generate(): KlavoPkce {
            val verifier = randomUrlSafe(32)
            return KlavoPkce(
                verifier = verifier,
                challenge = challengeFor(verifier),
                state = randomUrlSafe(24),
                nonce = randomUrlSafe(24),
            )
        }

        fun challengeFor(verifier: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(verifier.toByteArray(Charsets.US_ASCII))
            return base64UrlNoPad(digest)
        }

        /** Pure-Kotlin RFC 4648 base64url encoder (safe on Android API 24+ without java.util.Base64). */
        fun base64UrlNoPad(bytes: ByteArray): String {
            if (bytes.isEmpty()) return ""
            val out = StringBuilder(((bytes.size * 4) + 2) / 3)
            var i = 0
            while (i < bytes.size) {
                val b0 = bytes[i].toInt() and 0xFF
                val has1 = i + 1 < bytes.size
                val has2 = i + 2 < bytes.size
                val b1 = if (has1) bytes[i + 1].toInt() and 0xFF else 0
                val b2 = if (has2) bytes[i + 2].toInt() and 0xFF else 0

                out.append(URL_ALPHABET[b0 ushr 2])
                out.append(URL_ALPHABET[((b0 and 0x03) shl 4) or (b1 ushr 4)])
                if (has1) out.append(URL_ALPHABET[((b1 and 0x0F) shl 2) or (b2 ushr 6)])
                if (has2) out.append(URL_ALPHABET[b2 and 0x3F])
                i += 3
            }
            return out.toString()
        }

        /** Pure-Kotlin RFC 4648 base64url decoder (safe on Android API 24+ without java.util.Base64). */
        fun base64UrlDecode(value: String): ByteArray {
            val clean = value.trimEnd('=')
            if (clean.isEmpty()) return ByteArray(0)
            val rem = clean.length % 4
            require(rem != 1) { "Invalid base64url length" }

            val outLen = (clean.length * 3) / 4
            val out = ByteArray(outLen)
            var outIdx = 0
            var i = 0
            while (i < clean.length) {
                val c0 = decodeChar(clean[i])
                val c1 = decodeChar(clean[i + 1])
                val has2 = i + 2 < clean.length
                val has3 = i + 3 < clean.length
                val c2 = if (has2) decodeChar(clean[i + 2]) else 0
                val c3 = if (has3) decodeChar(clean[i + 3]) else 0

                val triplet = (c0 shl 18) or (c1 shl 12) or (c2 shl 6) or c3
                out[outIdx++] = ((triplet ushr 16) and 0xFF).toByte()
                if (has2 && outIdx < outLen) out[outIdx++] = ((triplet ushr 8) and 0xFF).toByte()
                if (has3 && outIdx < outLen) out[outIdx++] = (triplet and 0xFF).toByte()
                i += 4
            }
            return out
        }

        private fun decodeChar(ch: Char): Int {
            val code = ch.code
            if (code >= DECODE_TABLE.size || DECODE_TABLE[code] == -1) {
                throw IllegalArgumentException("Invalid base64url character: '$ch'")
            }
            return DECODE_TABLE[code]
        }

        private fun randomUrlSafe(byteCount: Int): String {
            val buf = ByteArray(byteCount)
            rng.nextBytes(buf)
            return base64UrlNoPad(buf)
        }
    }
}
