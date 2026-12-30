package app.telepat.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import javax.crypto.KeyGenerator

class KeystoreSecretBoxTest {

    private fun testKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun encryptDecryptRoundtripAndFreshIv() {
        val key = testKey()
        val secret = "dGVzdC1lZDI1NTE5LXByaXZhdGUta2V5LXNlZWQtMTIzNDU2"
        val enc1 = KeystoreSecretBox.encryptWithKey(secret, key)
        val enc2 = KeystoreSecretBox.encryptWithKey(secret, key)

        assertTrue(enc1.startsWith(KeystoreSecretBox.CIPHERTEXT_PREFIX))
        assertNotEquals("fresh IV must produce distinct ciphertexts", enc1, enc2)
        assertEquals(secret, KeystoreSecretBox.decryptWithKey(enc1, key))
        assertEquals(secret, KeystoreSecretBox.decryptWithKey(enc2, key))
    }

    @Test
    fun tamperedCiphertextFailsAuthentication() {
        val key = testKey()
        val enc = KeystoreSecretBox.encryptWithKey("sensitive-key", key)
        val tampered = enc.dropLast(2) + if (enc.endsWith("AA")) "BB" else "AA"
        try {
            KeystoreSecretBox.decryptWithKey(tampered, key)
            fail("expected AEAD authentication failure on tampered ciphertext")
        } catch (_: Exception) {
            // Expected
        }
    }

    @Test
    fun legacyPlaintextTriggersMigrationFlag() {
        val legacy = "legacy_unencrypted_base64_secret"
        val (plain, needsMigration) = KeystoreSecretBox.decrypt(legacy)
        assertEquals(legacy, plain)
        assertTrue(needsMigration)
    }
}
