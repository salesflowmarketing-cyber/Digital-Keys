package app.digitalkeys.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveRequest
import android.service.autofill.SaveCallback
import android.app.assist.AssistStructure
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import app.digitalkeys.broker.BrokerBridge
import app.digitalkeys.broker.BrokerConfigStore
import org.json.JSONObject

/**
 * System-wide autofill entry point.
 *
 * This is how Digital Keys behaves like Google Password Manager / Samsung
 * Pass: it does NOT write into the system, and the system does not hold its
 * secrets. It registers as the user's chosen autofill provider, and Android
 * asks it whenever a credential field appears.
 *
 * STRICT RULE (docs/ANDROID_PLAN.md step 3): onFillRequest returns LABELS
 * ONLY. No secret is ever placed in a FillResponse. The plaintext exists
 * only after ApproveActivity's biometric passes, and only for the approved
 * fields.
 *
 * The authentication hand-off follows the framework contract exactly:
 *   - each Dataset carries presentation-only (null) values plus an
 *     authentication IntentSender pointing at ApproveActivity;
 *   - ApproveActivity returns an Intent whose
 *     AutofillManager.EXTRA_AUTHENTICATION_RESULT extra is a fully
 *     populated Dataset with the real values.
 * The framework then applies that Dataset. Our code never sees the
 * target app's later handling of the value.
 */
class VaultAutofillService : AutofillService() {

    private lateinit var store: BrokerConfigStore

    override fun onCreate() {
        super.onCreate()
        store = BrokerConfigStore(this)
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        try {
            val contexts = request.fillContexts ?: emptyList()
            if (contexts.isEmpty()) { callback.onSuccess(null); return }

            val structure = contexts.first().structure
            val requestingPackage = structure.activityComponent.packageName

            val fields = findCredentialFields(structure)
            if (fields.isEmpty()) { callback.onSuccess(null); return }

            // The broker call is blocking HTTP and onFillRequest runs on the
            // main thread, where Android forbids sockets. Do the round trip
            // on a worker and hand the response back through the callback.
            Thread {
                val response = try {
                    // Labels only: ask the broker what exists. No secrets requested.
                    val bridge = BrokerBridge(store.brokerUrl, store.controlToken)
                    when (val res = bridge.providers()) {
                        is BrokerBridge.Result.Ok -> {
                            val records = extractRecordHints(res.json)
                            if (records.isEmpty()) null
                            else buildResponse(records, fields, requestingPackage)
                        }
                        else -> null
                    }
                } catch (e: Exception) {
                    null
                }
                callback.onSuccess(response)
            }.start()
        } catch (e: Exception) {
            // Never surface an exception to the autofill framework: a crashed
            // provider can wedge the system picker (docs/ANDROID_PLAN.md).
            callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        // Saving a credential from an autofill prompt would be a silent
        // write. New credentials enter through `dk add`, deliberately.
        callback.onFailure("Digital Keys does not save credentials from autofill prompts")
    }

    // ------------------------------------------------------------------
    // Response construction
    // ------------------------------------------------------------------

    private data class RecordHint(
        val id: String,
        val label: String,
        val username: String,
        val origins: List<String> = emptyList(),
    )

    private data class Field(
        val id: AutofillId,
        val isPassword: Boolean,
        val isUsername: Boolean,
        val webDomain: String? = null,
    )

    private fun findCredentialFields(structure: AssistStructure): List<Field> {
        val out = mutableListOf<Field>()
        for (i in 0 until structure.windowNodeCount) {
            val window = structure.getWindowNodeAt(i)
            collect(window.rootViewNode, out)
        }
        return out
    }

    private fun collect(node: AssistStructure.ViewNode, out: MutableList<Field>) {
        val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
        val id = node.autofillId
        if (id != null && node.autofillType == android.view.View.AUTOFILL_TYPE_TEXT) {
            // ViewNode has no isPassword(); the input type carries it.
            val variation = node.inputType and android.text.InputType.TYPE_MASK_VARIATION
            val isPassword =
                variation == android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                    variation == android.text.InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                    variation == android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD ||
                    hints.any { it.contains("password") || it.contains("pin") }
            val isUsername = hints.any {
                it.contains("username") || it.contains("emailaddress") || it.contains("newusername")
            }
            if (isPassword || isUsername) out.add(Field(id, isPassword, isUsername, node.webDomain))
        }
        for (i in 0 until node.childCount) collect(node.getChildAt(i), out)
    }

    /**
     * Labels-only response. Each Dataset:
     *   - presents the record label,
     *   - sets a NULL value per field (no secret, no username yet),
     *   - carries the authentication IntentSender -> ApproveActivity.
     *
     * The framework shows the label; tapping it launches ApproveActivity.
     */
    private fun buildResponse(
        records: List<RecordHint>,
        fields: List<Field>,
        requestingPackage: String,
    ): FillResponse {
        // A browser field belongs to a SITE, not to Chrome: the package name
        // is the same for every site, so trusting it once would trust them
        // all. When the structure carries a web domain, that is the origin.
        val webDomain = fields.firstNotNullOfOrNull { it.webDomain }
        val origin = if (webDomain != null) "web:$webDomain" else "app:$requestingPackage"

        val response = FillResponse.Builder()
        for (record in records) {
            val dataset = Dataset.Builder()
            for (field in fields) {
                val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "${record.label} — tap to unlock")
                }
                dataset.setValue(field.id, null, presentation)
            }
            val intent = Intent(this, ApproveActivity::class.java).apply {
                putExtra(ApproveActivity.EXTRA_RECORD_ID, record.id)
                putExtra(ApproveActivity.EXTRA_RECORD_LABEL, record.label)
                putExtra(ApproveActivity.EXTRA_REQUESTING_PACKAGE, requestingPackage)
                putExtra(ApproveActivity.EXTRA_ORIGIN, origin)
                // Tell the gate whether this origin is already on the record's
                // allowlist. Without this the screen warned on every fill and
                // the warning stopped meaning anything.
                putExtra(ApproveActivity.EXTRA_IS_APPROVED_ORIGIN, record.origins.contains(origin))
                // Hand the activity the exact AutofillIds, split by kind, so it
                // can build the authenticated Dataset for THESE fields and no
                // others — password fields get the secret, username fields the
                // username, never a guess.
                putParcelableArrayListExtra(
                    ApproveActivity.EXTRA_PASSWORD_FIELD_IDS,
                    ArrayList(fields.filter { it.isPassword }.map { it.id })
                )
                putParcelableArrayListExtra(
                    ApproveActivity.EXTRA_USERNAME_FIELD_IDS,
                    ArrayList(fields.filter { it.isUsername }.map { it.id })
                )
            }
            val pi = PendingIntent.getActivity(
                this, record.id.hashCode(), intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            dataset.setAuthentication(pi.intentSender)
            response.addDataset(dataset.build())
        }
        return response.build()
    }

    /**
     * Broker /v1/providers is deliberately metadata-only: provider ids,
     * labels, base URLs, and record *counts*. Convert record entries to
     * label hints. If a future broker build includes `records` metadata,
     * this picks labels up; with counts only it falls back to provider labels.
     */
    private fun extractRecordHints(json: JSONObject?): List<RecordHint> {
        if (json == null) return emptyList()
        val providers = json.optJSONArray("providers") ?: return emptyList()
        val out = mutableListOf<RecordHint>()
        for (i in 0 until providers.length()) {
            val p = providers.optJSONObject(i) ?: continue
            val pid = p.optString("id")
            val plabel = p.optString("label", pid)
            val recs = p.optJSONArray("records")
            if (recs != null && recs.length() > 0) {
                for (j in 0 until recs.length()) {
                    val r = recs.optJSONObject(j) ?: continue
                    val id = r.optString("id")
                    if (id.isNotEmpty()) {
                        val origins = r.optJSONArray("origins")
                        val originList = ArrayList<String>()
                        if (origins != null) {
                            for (k in 0 until origins.length()) {
                                originList.add(origins.optString(k))
                            }
                        }
                        out.add(
                            RecordHint(
                                id = id,
                                label = r.optString("label", plabel),
                                username = r.optString("username"),
                                origins = originList,
                            )
                        )
                    }
                }
            } else {
                // No per-record metadata exposed: offer the provider itself as
                // a hint with an empty id, which ApproveActivity will refuse
                // (fail closed) until a record-level listing exists.
                val count = p.optInt("record_count", 0)
                if (count > 0 && pid.isNotEmpty()) {
                    out.add(RecordHint(id = "", label = plabel, username = ""))
                }
            }
        }
        return out
    }
}
