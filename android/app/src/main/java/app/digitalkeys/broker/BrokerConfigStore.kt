package app.digitalkeys.broker

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import app.digitalkeys.biometric.KeystoreVaultKey

/**
 * Local settings that must never be readable by the agent sandbox or any
 * other app: the broker base URL, the control token, and the wrapped vault
 * passphrase.
 *
 * Stored with EncryptedSharedPreferences (AES-256-GCM under an Android
 * Keystore master key), in the app's private dir.
 *
 * The vault passphrase itself is NEVER stored here. At setup the user types
 * it once; it is wrapped by [KeystoreVaultKey] and only the wrapped blob is
 * kept. It is unwrapped solely inside a biometric-authenticated callback
 * in ApproveActivity.
 */
class BrokerConfigStore(context: Context) {

    private val appContext: Context = context.applicationContext

    private val prefs: SharedPreferences by lazy {
        val masterKey = MasterKey.Builder(appContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        EncryptedSharedPreferences.create(
            appContext,
            FILE,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    var brokerUrl: String
        get() = prefs.getString(KEY_BROKER_URL, DEFAULT_BROKER_URL) ?: DEFAULT_BROKER_URL
        set(value) = prefs.edit().putString(KEY_BROKER_URL, value).apply()

    /** Bearer token for the broker's TCP control transport. Null = not set up. */
    var controlToken: String?
        get() = prefs.getString(KEY_CONTROL_TOKEN, null)
        set(value) = prefs.edit().putString(KEY_CONTROL_TOKEN, value).apply()

    /** Base64 wrapped passphrase (Keystore-wrapped). Null until setup. */
    var wrappedPassphrase: String?
        get() = prefs.getString(KEY_WRAPPED_PASSPHRASE, null)
        set(value) = prefs.edit().putString(KEY_WRAPPED_PASSPHRASE, value).apply()

    fun hasWrappedPassphrase(): Boolean = wrappedPassphrase != null

    /** Wipe all local secrets and destroy the wrapping key. */
    fun clearAll() {
        prefs.edit().clear().apply()
        KeystoreVaultKey.deleteKey()
    }

    companion object {
        private const val FILE = "dk_broker_config"
        private const val KEY_BROKER_URL = "broker_url"
        private const val KEY_CONTROL_TOKEN = "control_token"
        private const val KEY_WRAPPED_PASSPHRASE = "wrapped_passphrase"
        const val DEFAULT_BROKER_URL = "http://127.0.0.1:8788"
    }
}
