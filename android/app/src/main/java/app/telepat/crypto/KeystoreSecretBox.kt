package app.telepat.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts long-lived Telepat identity private keys (IK_priv, EK_priv) at rest using
 * an Android Keystore AES-256-GCM key (RFC-0001 §3.2.1).
 *
 * Does NOT require screen unlock so TelepatSeedService can run headless in the background.
 * Supports transparent one-way migration of legacy plaintext base64 entries stored before v0.1.30.
 */
object KeystoreSecretBox {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "telepat_identity_master_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val IV_LEN = 12
    const val CIPHERTEXT_PREFIX = "enc:v1:"

    private val b64Enc = Base64.getUrlEncoder().withoutPadding()
    private val b64Dec = Base64.getUrlDecoder()

    fun encrypt(plaintext: String): String = encryptWithKey(plaintext, getOrCreateMasterKey())

    /**
     * Decrypts a stored secret. Returns (plaintext, needsMigration) where needsMigration is true
     * if the value was stored as legacy plaintext and should be re-encrypted immediately.
     */
    fun decrypt(stored: String): Pair<String, Boolean> {
        if (!stored.startsWith(CIPHERTEXT_PREFIX)) {
            return stored to true
        }
        return decryptWithKey(stored, getOrCreateMasterKey()) to false
    }

    internal fun encryptWithKey(plaintext: String, key: SecretKey): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "unexpected GCM IV length ${iv.size}" }
        val ct = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val blob = ByteArray(iv.size + ct.size)
        iv.copyInto(blob, 0)
        ct.copyInto(blob, iv.size)
        return CIPHERTEXT_PREFIX + b64Enc.encodeToString(blob)
    }

    internal fun decryptWithKey(stored: String, key: SecretKey): String {
        require(stored.startsWith(CIPHERTEXT_PREFIX)) { "missing ciphertext prefix" }
        val blob = b64Dec.decode(stored.removePrefix(CIPHERTEXT_PREFIX))
        require(blob.size > IV_LEN) { "corrupted ciphertext blob" }
        val iv = blob.copyOfRange(0, IV_LEN)
        val ct = blob.copyOfRange(IV_LEN, blob.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        val plain = cipher.doFinal(ct)
        return String(plain, Charsets.UTF_8)
    }

    @Synchronized
    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        gen.init(spec)
        return gen.generateKey()
    }
}
