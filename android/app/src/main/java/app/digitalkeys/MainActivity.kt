package app.digitalkeys

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import app.digitalkeys.biometric.KeystoreVaultKey
import app.digitalkeys.broker.BrokerBridge
import app.digitalkeys.broker.BrokerConfigStore

/**
 * Setup + status screen.
 *
 * Responsibilities (only these — the vault itself is owned by the Python
 * broker):
 *   1. Point at the broker (default http://127.0.0.1:8787).
 *   2. Store the control token the operator minted with `dk token show`.
 *   3. Wrap the vault passphrase under the Keystore key (one-time setup,
 *      requires a biometric so the wrap is bound to a real finger).
 *   4. Emergency stop.
 *   5. Jump to the system autofill picker so the user can select this app.
 *
 * The passphrase is never stored in plaintext anywhere. Setup wraps it;
 * reveals unwrap it inside a biometric callback and drop it.
 */
class MainActivity : Activity() {

    private lateinit var store: BrokerConfigStore
    private lateinit var status: TextView
    private lateinit var urlField: EditText
    private lateinit var tokenField: EditText
    private lateinit var passphraseField: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = BrokerConfigStore(this)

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

        root.addView(TextView(this).apply { text = "\nBroker URL (loopback default)" })
        urlField = EditText(this).apply { setText(store.brokerUrl); hint = "http://127.0.0.1:8787" }
        root.addView(urlField)

        root.addView(TextView(this).apply { text = "\nControl token (from `dk token show`)" })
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
        if (pass.isEmpty()) {
            Toast.makeText(this, "Type the passphrase first", Toast.LENGTH_LONG).show()
            return
        }
        if (!KeystoreVaultKey.hasUsableBiometric(this)) {
            Toast.makeText(this, "No fingerprint enrolled — add one in Settings first", Toast.LENGTH_LONG).show()
            return
        }
        try {
            val key = KeystoreVaultKey.getOrCreateKey(this, KeystoreVaultKey.AuthMode.BIOMETRIC_STRONG_ONLY)
            val wrapped = KeystoreVaultKey.wrap(key, pass.toByteArray(Charsets.UTF_8))
            store.wrappedPassphrase = KeystoreVaultKey.encode(wrapped)
            passphraseField.setText("")
            Toast.makeText(this, "Passphrase wrapped. It is now fingerprint-gated.", Toast.LENGTH_LONG).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Wrap failed: ${e.message}", Toast.LENGTH_LONG).show()
        }
        refreshStatus()
    }

    private fun checkBroker() {
        Thread {
            val bridge = BrokerBridge(store.brokerUrl, store.controlToken)
            val res = bridge.health()
            runOnUiThread {
                val msg = when (res) {
                    is BrokerBridge.Result.Ok -> "Broker OK: ${res.json}"
                    is BrokerBridge.Result.Err -> "Broker error ${res.status}: ${res.message}"
                    is BrokerBridge.Result.Unreachable -> "Broker unreachable: ${res.why}"
                }
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show()
            }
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
