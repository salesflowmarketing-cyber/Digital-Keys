package app.digitalkeys.biometric

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-bound wrapping of the vault master key.
 *
 * The vault passphrase (or, once the Python side derives it, the master key)
 * is wrapped by an AES-256 key that lives inside the Android Keystore
 * (StrongBox where available). That wrapping key can only be USED after a
 * fresh biometric authentication, and its material never leaves secure
 * hardware. This replaces the reference implementation's env-var passphrase
 * — the known weakness your own docstring flags as "NOT the final product".
 *
 * Correct usage (the CryptoObject binding is the whole point):
 *
 *   val cipher = KeystoreVaultKey.decryptCipher(key, wrappedBlob)
 *   prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
 *   // onAuthenticationSucceeded -> authenticationResult.cryptoObject.cipher
 *   val masterKey = KeystoreVaultKey.unwrap(authenticatedCipher, wrappedBlob)
 *
 * Re-initialising the cipher after authentication would invalidate the
 * binding, so [unwrap] deliberately does NOT re-init: it finalises with the
 * exact cipher the prompt authenticated.
 */
object KeystoreVaultKey {

    private const val ALIAS = "dk_master_wrap_key"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_BYTES = 12

    enum class AuthMode {
        BIOMETRIC_STRONG_ONLY,
        BIOMETRIC_OR_DEVICE_CREDENTIAL,
    }

    /** True if the device has a dedicated secure element (StrongBox/Knox Vault). */
    fun hasStrongBox(context: Context): Boolean =
        context.packageManager.hasSystemFeature("android.hardware.strongbox_keystore")

    /** True if a Class-3 biometric is enrolled and usable. */
    fun hasUsableBiometric(context: Context): Boolean {
        val bm = context.getSystemService(BiometricManager::class.java) ?: return false
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun keyStore(): KeyStore =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun existingKey(): SecretKey? =
        (keyStore().getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey

    /**
     * Generate the wrapping key if absent, else return the existing one.
     * Idempotent: safe to call on every launch.
     */
    fun getOrCreateKey(context: Context, mode: AuthMode, preferStrongBox: Boolean = true): SecretKey {
        existingKey()?.let { return it }

        val authenticators = when (mode) {
            AuthMode.BIOMETRIC_STRONG_ONLY ->
                BiometricManager.Authenticators.BIOMETRIC_STRONG
            AuthMode.BIOMETRIC_OR_DEVICE_CREDENTIAL ->
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
        }

        val builder = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            // 0 = authenticate on EVERY use. No unlock window.
            .setUserAuthenticationParameters(0, authenticators)
            // Enrolling a new biometric destroys this key.
            .setInvalidatedByBiometricEnrollment(true)

        if (preferStrongBox && hasStrongBox(context)) {
            runCatching { builder.setIsStrongBoxBacked(true) }
        }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(builder.build())
        return generator.generateKey()
    }

    /**
     * Build an ENCRYPT cipher for a key that requires authentication on every
     * use. init() succeeds and picks an IV; doFinal() throws
     * UserNotAuthenticatedException until the prompt has authenticated this
     * exact cipher — so the wrap has to go through a BiometricPrompt too.
     */
    fun encryptCipher(key: SecretKey): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }

    /**
     * Finish wrapping with a cipher the prompt HAS authenticated.
     * Returns [iv(12) || ciphertext], storable as one blob.
     */
    fun wrap(authenticatedCipher: Cipher, vaultKey: ByteArray): ByteArray =
        authenticatedCipher.iv + authenticatedCipher.doFinal(vaultKey)

    /**
     * Build a DECRYPT cipher pre-pointed at [blob]'s IV, ready to hand to a
     * BiometricPrompt as its CryptoObject. Do NOT call doFinal on this
     * instance before authentication succeeds.
     */
    fun decryptCipher(key: SecretKey, blob: ByteArray): Cipher {
        require(blob.size > GCM_IV_BYTES) { "wrapped blob too short" }
        val iv = blob.copyOfRange(0, GCM_IV_BYTES)
        return Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        }
    }

    /**
     * Finish unwrapping with a cipher the prompt HAS authenticated.
     * Only call from inside the success callback, with that same cipher and
     * the same blob it was initialised for.
     */
    fun unwrap(authenticatedCipher: Cipher, blob: ByteArray): ByteArray {
        val ct = blob.copyOfRange(GCM_IV_BYTES, blob.size)
        return authenticatedCipher.doFinal(ct)
    }

    /** True if a wrapping key exists and has not been invalidated. */
    fun isKeyUsable(): Boolean = try {
        existingKey() != null
    } catch (e: Exception) {
        // KeyPermanentlyInvalidatedException lands here: key exists in name
        // but is dead (e.g. a new fingerprint was enrolled).
        false
    }

    /** Permanently destroy the wrapping key (re-lock / rotate). */
    fun deleteKey() {
        runCatching {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
        }
    }

    fun encode(blob: ByteArray): String = Base64.getEncoder().encodeToString(blob)
    fun decode(text: String): ByteArray = Base64.getDecoder().decode(text)
}
