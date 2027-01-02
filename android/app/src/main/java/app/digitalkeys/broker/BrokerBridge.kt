package app.digitalkeys.broker

import org.json.JSONObject
import java.io.BufferedReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Client for the Digital Keys Python broker.
 *
 * Transport: plain HTTP to loopback — `http://127.0.0.1:<port>` — for BOTH
 * the agent routes and (when the broker is started with
 * `--control-transport tcp`) the control routes. Loopback connections on
 * Android do NOT require the INTERNET permission, so the manifest declares
 * none: this app physically cannot reach off-device except, if the broker
 * is on the LAN, via the one host the operator configured.
 *
 * Two credential layers, kept separate on purpose:
 *   - Control token (bearer): proves "this is the operator's process".
 *     Set by `dk token`, rotated with `dk token rotate`.
 *   - Vault passphrase: proves "the vault should open now". Wrapped here
 *     only in memory, unwrapped from the Keystore inside a biometric callback.
 *
 * An agent never sees either: agents talk to the broker's AGENT routes with
 * a short-lived capability token, which is a third, unrelated secret.
 */
class BrokerBridge(
    private val baseUrl: String = "http://127.0.0.1:8787",
    private val controlToken: String? = null,
) {

    sealed class Result {
        data class Ok(val status: Int, val json: JSONObject?) : Result()
        data class Err(val status: Int, val message: String) : Result()
        data class Unreachable(val why: String) : Result()
    }

    // ---- Agent routes (no control credential) --------------------------

    fun health(): Result = call("GET", "/v1/health")

    /**
     * Record metadata for the Autofill picker. On the control listener this
     * route is token-gated (same payload the agent listener serves, plus the
     * per-record allowlist), so the control credential goes with it.
     */
    fun providers(): Result = call("GET", "/v1/providers", control = true)

    /**
     * Brokered request. [path] MUST be relative — the broker refuses
     * absolute URLs, and that refusal is the security model.
     */
    fun request(
        token: String,
        providerId: String,
        method: String,
        path: String,
        query: String = "",
        body: JSONObject? = null,
    ): Result {
        val payload = JSONObject()
            .put("token", token)
            .put("provider_id", providerId)
            .put("method", method.uppercase())
            .put("path", path)
            .put("query", query)
            .put("headers", JSONObject())
            .put("body", body ?: JSONObject())
        return call("POST", "/v1/request", payload)
    }

    // ---- Control routes (operator credential required) -----------------

    /**
     * Reveal ONE record's plaintext for Autofill.
     *
     * Fenced server-side by three independent checks:
     *   1. Control channel + bearer token (this call)
     *   2. The vault passphrase (second factor, over the vault itself)
     *   3. The per-record origin allowlist
     * Every outcome, including refusals, is audited with no secret logged.
     *
     * @param approveNewOrigin true ONLY after the human confirmed the origin
     *                         in the approval UI. Appends it to the allowlist.
     */
    fun reveal(
        recordId: String,
        passphrase: String,
        origin: String,
        approveNewOrigin: Boolean = false,
    ): Result {
        val payload = JSONObject()
            .put("record_id", recordId)
            .put("passphrase", passphrase)
            .put("origin", origin)
            .put("approve_new_origin", approveNewOrigin)
        return call("POST", "/v1/reveal", payload, control = true)
    }

    /** Mint a capability. Human-only. */
    fun grant(recordId: String, passphrase: String, providerId: String? = null, ttlSeconds: Int = 300): Result {
        val payload = JSONObject()
            .put("record_id", recordId)
            .put("passphrase", passphrase)
            .put("ttl", ttlSeconds)
            .put("single_use", true)
        providerId?.let { payload.put("provider_id", it) }
        return call("POST", "/v1/grant", payload, control = true)
    }

    fun audit(limit: Int = 100): Result =
        call("GET", "/v1/audit?limit=${URLEncoder.encode(limit.toString(), "UTF-8")}", control = true)

    fun emergencyStop(): Result = call("POST", "/v1/emergency-stop", JSONObject(), control = true)

    // ---- transport -----------------------------------------------------

    private fun call(
        method: String,
        path: String,
        body: JSONObject? = null,
        control: Boolean = false,
    ): Result {
        val conn = try {
            (URL(baseUrl + path).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 10_000
                readTimeout = 180_000
                setRequestProperty("Accept", "application/json")
                if (body != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                }
                if (control) {
                    val tok = controlToken
                    if (tok.isNullOrEmpty()) {
                        // Fail closed: never let a control call go out unauthenticated.
                        throw IllegalStateException("control token not configured")
                    }
                    setRequestProperty("Authorization", "Bearer $tok")
                }
            }
        } catch (e: IllegalStateException) {
            return Result.Err(0, e.message ?: "not configured")
        } catch (e: Exception) {
            return Result.Unreachable(e.message ?: e.javaClass.simpleName)
        }
        return try {
            if (body != null) {
                conn.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
            }
            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.bufferedReader()?.use(BufferedReader::readText) ?: ""
            val json = runCatching { JSONObject(text) }.getOrNull()
            if (status in 200..299) Result.Ok(status, json)
            else Result.Err(status, json?.optString("error") ?: text.take(300))
        } catch (e: Exception) {
            Result.Unreachable(e.message ?: e.javaClass.simpleName)
        } finally {
            conn.disconnect()
        }
    }
}
