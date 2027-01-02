package app.digitalkeys.autofill

import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.digitalkeys.biometric.KeystoreVaultKey
import app.digitalkeys.broker.BrokerBridge
import app.digitalkeys.broker.BrokerConfigStore

/**
 * The per-use approval gate — the whole product, per docs/ANDROID_PLAN.md.
 *
 * Shows WHO is asking (package), WHICH record, and the ORIGIN before any
 * secret moves; demands a fresh biometric; returns an authenticated
 * Dataset via AutofillManager.EXTRA_AUTHENTICATION_RESULT.
 *
 * The passphrase is never stored. At setup it is wrapped by the Keystore
 * key; here it is unwrapped ONLY inside the biometric success callback,
 * using the very cipher the prompt authenticated, then dropped.
 *
 * Broker placement: this app talks to the broker over TCP control transport
 * (`dk serve --control-transport tcp`). The control token lives in
 * EncryptedSharedPreferences. See README "Broker placement".
 */
class ApproveActivity : FragmentActivity() {

    companion object {
        const val EXTRA_RECORD_ID = "dk.record_id"
        const val EXTRA_RECORD_LABEL = "dk.record_label"
        const val EXTRA_REQUESTING_PACKAGE = "dk.requesting_package"
        const val EXTRA_PROVIDER_BASE_URL = "dk.provider_base_url"
        const val EXTRA_ORIGIN = "dk.origin"
        const val EXTRA_IS_APPROVED_ORIGIN = "dk.origin_approved"
        const val EXTRA_PASSWORD_FIELD_IDS = "dk.password_field_ids"
        const val EXTRA_USERNAME_FIELD_IDS = "dk.username_field_ids"
    }

    private lateinit var store: BrokerConfigStore
    private lateinit var bridge: BrokerBridge
    private var recordId: String = ""
    private var origin: String = ""
    private var originApproved: Boolean = false
    private var passwordFieldIds: List<AutofillId> = emptyList()
    private var usernameFieldIds: List<AutofillId> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = BrokerConfigStore(this)
        bridge = BrokerBridge(store.brokerUrl, store.controlToken)

        recordId = intent.getStringExtra(EXTRA_RECORD_ID).orEmpty()
        origin = intent.getStringExtra(EXTRA_ORIGIN).orEmpty()
        originApproved = intent.getBooleanExtra(EXTRA_IS_APPROVED_ORIGIN, false)
        @Suppress("DEPRECATION")
        passwordFieldIds = intent.getParcelableArrayListExtra<AutofillId>(EXTRA_PASSWORD_FIELD_IDS).orEmpty()
        @Suppress("DEPRECATION")
        usernameFieldIds = intent.getParcelableArrayListExtra<AutofillId>(EXTRA_USERNAME_FIELD_IDS).orEmpty()

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 48)
        }
        root.addView(TextView(this).apply {
            text = "Digital Keys — approve one use"
            textSize = 20f
        })
        root.addView(TextView(this).apply {
            text = buildString {
                appendLine("App: ${intent.getStringExtra(EXTRA_REQUESTING_PACKAGE).orEmpty()}")
                appendLine("Record: ${intent.getStringExtra(EXTRA_RECORD_LABEL).orEmpty()}")
                appendLine("Origin: $origin")
                appendLine("Fields: ${buildString {
                    if (usernameFieldIds.isNotEmpty()) append("username ")
                    if (passwordFieldIds.isNotEmpty()) append("password")
                }.trim()}")
                if (!originApproved) {
                    appendLine()
                    appendLine("⚠ This origin is NOT on this record's allowlist.")
                    appendLine("Approving will add it. A look-alike package name is")
                    appendLine("how phishing clones get trusted — check carefully.")
                }
                appendLine()
                append("The secret is revealed once, for this origin only. "
                    + "Nothing stays unlocked afterwards.")
            }
            textSize = 16f
        })
        root.addView(Button(this).apply {
            text = if (originApproved) "Unlock with fingerprint" else "Approve origin + unlock"
            setOnClickListener { promptBiometric() }
        })
        root.addView(Button(this).apply {
            text = "Deny"
            setOnClickListener { deny() }
        })
        setContentView(ScrollView(this).apply { addView(root) })

        if (recordId.isEmpty()) deny()
    }

    private fun promptBiometric() {
        val wrappedText = store.wrappedPassphrase
        if (wrappedText.isNullOrEmpty()) {
            // No wrapped passphrase yet: setup has not run on this device.
            // Fail closed rather than guessing.
            deny()
            return
        }
        val blob = KeystoreVaultKey.decode(wrappedText)
        val key = KeystoreVaultKey.existingKey() ?: run { deny(); return }
        val cipher = KeystoreVaultKey.decryptCipher(key, blob)

        val prompt = BiometricPrompt(
            this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authed = result.cryptoObject?.cipher
                    if (authed == null) { deny(); return }
                    val passphraseBytes = KeystoreVaultKey.unwrap(authed, blob)
                    val passphrase = String(passphraseBytes, Charsets.UTF_8)
                    passphraseBytes.fill(0)
                    reveal(passphrase)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    deny()
                }

                override fun onAuthenticationFailed() {
                    // Wrong finger: stay on screen; the user may retry or deny.
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Digital Keys for one use")
            .setSubtitle("Record: ${intent.getStringExtra(EXTRA_RECORD_LABEL).orEmpty()}")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            // A negative button is mandatory when device credential is not allowed.
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun reveal(passphrase: String) {
        Thread {
            val res = bridge.reveal(
                recordId = recordId,
                passphrase = passphrase,
                origin = origin,
                approveNewOrigin = !originApproved,
            )
            runOnUiThread {
                when (res) {
                    is BrokerBridge.Result.Ok -> {
                        val secret = res.json?.optString("secret").orEmpty()
                        val username = res.json?.optString("username").orEmpty()
                        if (secret.isEmpty()) deny() else fulfill(secret, username)
                    }
                    else -> deny()
                }
            }
        }.start()
    }

    /**
     * Build the authenticated Dataset the framework expects and return it in
     * EXTRA_AUTHENTICATION_RESULT. Only the approved fields are populated,
     * each with exactly the value type that field needs.
     */
    private fun fulfill(secret: String, username: String) {
        val dataset = Dataset.Builder()
        // Per-field-kind filling: password fields get the secret, username
        // fields get the username. The field lists arrived split by kind
        // from the service, so there is no guessing here.
        for (id in usernameFieldIds) {
            if (username.isNotEmpty()) dataset.setValue(id, AutofillValue.forText(username))
        }
        for (id in passwordFieldIds) {
            dataset.setValue(id, AutofillValue.forText(secret))
        }
        val data = Intent().apply {
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build())
            // Ephemeral: do not cache this Dataset in the autofill session.
            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
        }
        setResult(RESULT_OK, data)
        finish()
    }

    private fun deny() {
        setResult(RESULT_CANCELED)
        finish()
    }
}
