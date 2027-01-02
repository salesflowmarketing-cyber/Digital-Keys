package app.digitalkeys

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import app.digitalkeys.biometric.KeystoreVaultKey
import app.digitalkeys.broker.BrokerBridge
import app.digitalkeys.broker.BrokerConfigStore

/**
 * Setup + status screen.
 *
 * Responsibilities (only these — the vault itself is owned by the Python
 * broker):
 *   1. Point at the broker (default http://127.0.0.1:8788 — the control port).
 *   2. Store the control token the operator minted with `dk token show`.
 *   3. Wrap the vault passphrase under the Keystore key (one-time setup,
 *      requires a biometric so the wrap is bound to a real finger).
 *   4. Emergency stop.
 *   5. Jump to the system autofill picker so the user can select this app.
 *
 * The passphrase is never stored in plaintext anywhere. Setup wraps it;
 * reveals unwrap it inside a biometric callback and drop it.
 */
class MainActivity : FragmentActivity() {

    private lateinit var store: BrokerConfigStore
    private lateinit var status: TextView
    private lateinit var urlField: EditText
    private lateinit var tokenField: EditText
    private lateinit var passphraseField: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = BrokerConfigStore(this)

        // A stray BACK used to finish this activity ~2 s after launch: some
        // other component's bring-to-front nudge delivered a BACK keypress
        // the user never made, and with the default back behaviour that
        // exited the setup screen mid-type (focus, typed text and the whole
        // flow lost). A setup screen has nowhere to navigate "back" to, so
        // swallow BACK here — leaving via Home/Recents still works. This is
        // deliberately NOT a double-back-to-exit: a second stray BACK would
        // still exit, which is exactly the failure we are fixing.
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                // Intentionally ignored: stay on the setup screen.
            }
        })

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
        }
        root.addView(TextView(this).apply {
            text = "Digital Keys"
            textSize = 24f
        })
        status = TextView(this).apply { textSize = 14f }
        root.addView(status)

        root.addView(TextView(this).apply { text = "\nBroker URL — the control port printed by `dk connect`" })
        urlField = EditText(this).apply { setText(store.brokerUrl); hint = "http://127.0.0.1:8788" }
        root.addView(urlField)

        root.addView(TextView(this).apply { text = "\nControl token — also printed by `dk connect`" })
        tokenField = EditText(this).apply { hint = "paste control token" }
        root.addView(tokenField)

        root.addView(TextView(this).apply { text = "\nVault passphrase (setup only — wrapped, never stored plain)" })
        passphraseField = EditText(this).apply {
            hint = "type passphrase once to wrap it"
            inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        root.addView(passphraseField)

        root.addView(Button(this).apply {
            text = "Save settings"
            setOnClickListener { saveSettings() }
        })
        root.addView(Button(this).apply {
            text = "Wrap passphrase with fingerprint"
            setOnClickListener { wrapPassphrase() }
        })
        root.addView(Button(this).apply {
            text = "Check broker"
            setOnClickListener { checkBroker() }
        })
        root.addView(Button(this).apply {
            text = "Choose as autofill service"
            setOnClickListener { openAutofillPicker() }
        })
        root.addView(Button(this).apply {
            text = "EMERGENCY STOP — revoke all grants"
            setOnClickListener { emergencyStop() }
        })

        setContentView(ScrollView(this).apply { addView(root) })
        refreshStatus()
    }

    private fun refreshStatus() {
        val hasWrap = store.hasWrappedPassphrase()
        val strongBox = KeystoreVaultKey.hasStrongBox(this)
        val bio = KeystoreVaultKey.hasUsableBiometric(this)
        status.text = buildString {
            appendLine("StrongBox secure element: ${if (strongBox) "yes" else "no (TEE fallback)"}")
            appendLine("Fingerprint enrolled: ${if (bio) "yes" else "NO"}")
            appendLine("Passphrase wrapped: ${if (hasWrap) "yes" else "no — run setup"}")
            appendLine("Control token: ${if (store.controlToken.isNullOrEmpty()) "not set" else "set"}")
            appendLine()
            append("Broker must run OUTSIDE the agent sandbox (Termux or laptop).")
        }
    }

    private fun saveSettings() {
        store.brokerUrl = urlField.text.toString().trim().ifEmpty { BrokerConfigStore.DEFAULT_BROKER_URL }
        store.controlToken = tokenField.text.toString().trim().ifEmpty { null }
        Toast.makeText(this, "Saved", Toast.LENGTH_SHORT).show()
        refreshStatus()
    }

    private fun wrapPassphrase() {
        val pass = passphraseField.text.toString()
        if (pass.isEmpty()) { toast("Type the passphrase first"); return }
        if (!KeystoreVaultKey.hasUsableBiometric(this)) {
            toast("No fingerprint enrolled — add one in Settings first")
            return
        }
        val key = try {
            KeystoreVaultKey.getOrCreateKey(this, KeystoreVaultKey.AuthMode.BIOMETRIC_STRONG_ONLY)
        } catch (e: Exception) {
            toast("Keystore key failed: ${e.javaClass.simpleName} ${e.message ?: ""}")
            return
        }
        // Auth-per-use keys cannot encrypt without a fresh authentication:
        // init() works, doFinal() throws UserNotAuthenticatedException. So the
        // wrap goes through the same prompt as the reveal.
        val cipher = try {
            KeystoreVaultKey.encryptCipher(key)
        } catch (e: Exception) {
            toast("Cipher init failed: ${e.javaClass.simpleName} ${e.message ?: ""}")
            return
        }

        val prompt = BiometricPrompt(
            this, ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authed = result.cryptoObject?.cipher
                    if (authed == null) { toast("No cipher after authentication"); return }
                    try {
                        val wrapped = KeystoreVaultKey.wrap(authed, pass.toByteArray(Charsets.UTF_8))
                        store.wrappedPassphrase = KeystoreVaultKey.encode(wrapped)
                        passphraseField.setText("")
                        toast("Passphrase wrapped. It is now fingerprint-gated.")
                    } catch (e: Exception) {
                        toast("Wrap failed: ${e.javaClass.simpleName} ${e.message ?: ""}")
                    }
                    refreshStatus()
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    toast("Biometric error: $errString")
                }

                override fun onAuthenticationFailed() {
                    // Wrong finger: the prompt stays up for another try.
                }
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Protect the vault passphrase")
            .setSubtitle("Fingerprint to wrap it under the Keystore key")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_LONG).show()

    private fun checkBroker() {
        Thread {
            val bridge = BrokerBridge(store.brokerUrl, store.controlToken)
            val health = bridge.health()
            val msg = when (health) {
                is BrokerBridge.Result.Ok -> {
                    // Reachable. Now prove the token too: an audit read is a
                    // control route, so 401 here means the token is missing
                    // or stale — the usual reason a fill silently fails.
                    when (val auth = bridge.audit(1)) {
                        is BrokerBridge.Result.Ok -> "Broker OK — control token accepted"
                        is BrokerBridge.Result.Err ->
                            if (auth.status == 401) "Broker OK — control token missing or wrong (401)"
                            else "Broker OK — audit call failed (${auth.status}): ${auth.message}"
                        is BrokerBridge.Result.Unreachable -> "Broker OK — then unreachable: ${auth.why}"
                    }
                }
                is BrokerBridge.Result.Err -> "Broker error ${health.status}: ${health.message}"
                is BrokerBridge.Result.Unreachable -> "Broker unreachable: ${health.why}"
            }
            runOnUiThread { Toast.makeText(this, msg, Toast.LENGTH_LONG).show() }
        }.start()
    }

    private fun emergencyStop() {
        Thread {
            val bridge = BrokerBridge(store.brokerUrl, store.controlToken)
            val res = bridge.emergencyStop()
            runOnUiThread {
                val msg = when (res) {
                    is BrokerBridge.Result.Ok -> "All grants revoked: ${res.json?.optInt("revoked")}"
                    is BrokerBridge.Result.Err -> "Stop failed (${res.status}): ${res.message}"
                    is BrokerBridge.Result.Unreachable -> "Broker unreachable: ${res.why}"
                }
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
        }.start()
    }

    private fun openAutofillPicker() {
        // Android 8.0+ autofill picker. Wrapped defensively: on some OEM
        // builds the intent may not resolve.
        try {
            startActivity(
                Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
                    .setData(android.net.Uri.parse("package:$packageName"))
            )
        } catch (e: Exception) {
            Toast.makeText(
                this,
                "Open Settings → Passwords & autofill and pick Digital Keys",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}
