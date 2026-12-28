package io.klavo.sdk

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface KlavoTokenStore {
    suspend fun save(session: KlavoSession)
    suspend fun load(): KlavoSession?
    suspend fun clear()
}

class InMemoryTokenStore(private var session: KlavoSession? = null) : KlavoTokenStore {
    override suspend fun save(session: KlavoSession) { this.session = session }
    override suspend fun load(): KlavoSession? = session
    override suspend fun clear() { session = null }
}

/**
 * Hardware-backed token store using AndroidKeyStore 256-bit AES/GCM/NoPadding directly
 * inside context.noBackupFilesDir (zero dependency on deprecated security-crypto).
 *
 * File format: [1-byte version=1 (GCM AAD)][12-byte GCM IV][AES-256-GCM ciphertext + 16-byte tag].
 * All Keystore and disk operations run on Dispatchers.IO under a Mutex.
 * Wipes key + file strictly on cryptographic/parse corruption (never transient I/O errors).
 */
class KeystoreTokenStore(
    context: Context,
    private val keyAlias: String = "io.klavo.sdk.session_key",
    private val fileName: String = "klavo_auth.bin",
) : KlavoTokenStore {
    private val file = File(context.noBackupFilesDir, fileName)
    private val mutex = Mutex()

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(keyAlias, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(
            KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        return gen.generateKey()
    }

    override suspend fun save(session: KlavoSession) {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                val payload = JSONObject().apply {
                    put("access_token", session.accessToken)
                    if (session.refreshToken != null) put("refresh_token", session.refreshToken)
                    put("expires_at_ms", session.expiresAtEpochMs)
                    if (session.scope != null) put("scope", session.scope)
                }.toString().toByteArray(Charsets.UTF_8)

                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
                cipher.updateAAD(byteArrayOf(FORMAT_VERSION))
                val iv = cipher.iv
                val ciphertext = cipher.doFinal(payload)
                val blob = ByteArray(1 + iv.size + ciphertext.size)
                blob[0] = FORMAT_VERSION
                System.arraycopy(iv, 0, blob, 1, iv.size)
                System.arraycopy(ciphertext, 0, blob, 1 + iv.size, ciphertext.size)

                val tmp = File(file.parentFile, "$fileName.tmp")
                tmp.writeBytes(blob)
                if (!tmp.renameTo(file)) {
                    file.writeBytes(blob)
                    tmp.delete()
                }
            }
        }
    }

    override suspend fun load(): KlavoSession? = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (!file.exists()) return@withLock null
            try {
                val blob = file.readBytes()
                if (blob.size < 1 + IV_LENGTH + 16 || blob[0] != FORMAT_VERSION) {
                    clearUnlocked()
                    return@withLock null
                }
                val iv = blob.copyOfRange(1, 1 + IV_LENGTH)
                val ct = blob.copyOfRange(1 + IV_LENGTH, blob.size)
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
                cipher.updateAAD(blob.copyOfRange(0, 1))
                val json = JSONObject(String(cipher.doFinal(ct), Charsets.UTF_8))
                val accessToken = json.getString("access_token")
                KlavoSession(
                    accessToken = accessToken,
                    refreshToken = json.optString("refresh_token").takeIf { it.isNotEmpty() },
                    expiresAtEpochMs = json.getLong("expires_at_ms"),
                    scope = json.optString("scope").takeIf { it.isNotEmpty() },
                    principal = KlavoPrincipal.decodeUnsafe(accessToken),
                )
            } catch (_: GeneralSecurityException) {
                clearUnlocked()
                null
            } catch (_: JSONException) {
                clearUnlocked()
                null
            } catch (_: IllegalArgumentException) {
                clearUnlocked()
                null
            }
        }
    }

    override suspend fun clear() {
        withContext(Dispatchers.IO) {
            mutex.withLock {
                clearUnlocked()
            }
        }
    }

    private fun clearUnlocked() {
        val tmp = File(file.parentFile, "$fileName.tmp")
        if (tmp.exists()) tmp.delete()
        if (file.exists()) file.delete()
        try {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(keyAlias)) ks.deleteEntry(keyAlias)
        } catch (_: Exception) {
            // Best-effort cleanup
        }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val FORMAT_VERSION: Byte = 1
        const val IV_LENGTH = 12
    }
}
