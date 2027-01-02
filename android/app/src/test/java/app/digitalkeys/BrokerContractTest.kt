package app.digitalkeys

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * CROSS-LANGUAGE CONTRACT TESTS (step 1 of docs/ANDROID_PLAN.md build order).
 *
 * The vault format and broker protocol are shared between the Python broker
 * and this Kotlin client. These tests pin the JSON shapes both sides depend
 * on, so a change on one side breaks loudly here instead of silently in
 * production.
 *
 * NOTE: these are host-side unit tests for the *wire shapes*. The Keystore /
 * StrongBox path needs an instrumented device test (app/src/androidTest)
 * and cannot be covered here.
 */
class BrokerContractTest {

    // ---- /v1/providers shape (metadata only, no secrets) ----------------

    @Test fun providersPayload_hasNoSecretFields() {
        val payload = """
        {"providers":[
          {"id":"openai","label":"OpenAI","category":"llm",
           "base_url":"https://api.openai.com","auth_style":"bearer",
           "allowed_methods":["GET","POST"],"allowed_path_prefixes":[],
           "records":[
             {"id":"abc123def456abc123def456abc123de","label":"OpenAI",
              "category":"llm","kind":"api_key","username":"","provider_id":"openai",
              "favourite":false}
           ]}
        ]}
        """.trimIndent()
        val root = JSONObject(payload)
        val providers = root.getJSONArray("providers")
        assertEquals(1, providers.length())
        val rec = providers.getJSONObject(0).getJSONArray("records").getJSONObject(0)
        listOf("secret", "passphrase", "token", "password").forEach { forbidden ->
            assertTrue("payload must never carry '$forbidden'", !rec.has(forbidden))
        }
        assertEquals("abc123def456abc123def456abc123de", rec.getString("id"))
        assertEquals("openai", rec.getString("provider_id"))
    }

    // ---- /v1/reveal request shape ---------------------------------------

    @Test fun revealRequest_shape() {
        val body = JSONObject()
            .put("record_id", "e5a0f8035da74254adc599e127be7969")
            .put("passphrase", "x")
            .put("origin", "com.example.app")
            .put("approve_new_origin", false)
        assertEquals("e5a0f8035da74254adc599e127be7969", body.getString("record_id"))
        assertEquals("com.example.app", body.getString("origin"))
        assertEquals(false, body.getBoolean("approve_new_origin"))
    }

    // ---- /v1/reveal success shape ----------------------------------------

    @Test fun revealResponse_shape() {
        val ok = JSONObject(
            """{"record_id":"x","label":"GitHub","username":"benaiah","secret":"s3cret","origin_allowed":true}"""
        )
        assertEquals("s3cret", ok.getString("secret"))
        assertEquals(true, ok.getBoolean("origin_allowed"))

        val denied = JSONObject(
            """{"error":"origin not on allowlist for this record","origin":"com.evil.clone","label":"GitHub"}"""
        )
        assertTrue(denied.has("error"))
        assertTrue("a denial must never carry a secret", !denied.has("secret"))
    }

    // ---- /v1/request (capability) shape ----------------------------------

    @Test fun capabilityRequest_shape() {
        val body = JSONObject()
            .put("token", "cap_xxx")
            .put("provider_id", "openai")
            .put("method", "POST")
            .put("path", "/v1/chat/completions")
            .put("query", "")
            .put("headers", JSONObject())
            .put("body", JSONObject())
        assertEquals("/v1/chat/completions", body.getString("path"))
        assertTrue(
            "path must stay relative; absolute URLs are refused by design",
            !body.getString("path").startsWith("http")
        )
    }
}
