package com.rakomi.reactnative.dpop

import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID

/**
 * Builds and signs an RFC 9449 DPoP proof with the key under an alias. The
 * header (`typ`, the pinned `alg` ES256, the public-only `jwk`), `jti` and
 * `iat` are set here; the caller gives only the request binding and the
 * optional `nonce` and `ath`.
 */
internal object DpopProof {
    private val lock = Any()

    fun create(alias: String, htm: String, htu: String, nonce: String?, ath: String?): String = synchronized(lock) {
        val point = DpopKeystore.publicCoordinates(alias)
        val jwk = JSONObject()
            .put("kty", "EC")
            .put("crv", "P-256")
            .put("x", point.getValue("x"))
            .put("y", point.getValue("y"))
        val header = JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").put("jwk", jwk)
        val payload = JSONObject()
            .put("htm", htm)
            .put("htu", htu)
            .put("iat", System.currentTimeMillis() / 1000)
            .put("jti", UUID.randomUUID().toString())
        if (nonce != null) payload.put("nonce", nonce)
        if (ath != null) payload.put("ath", ath)
        val signingInput = encode(header) + "." + encode(payload)
        val signature = DpopKeystore.sign(alias, signingInput.toByteArray(Charsets.US_ASCII))
        "$signingInput.${DpopKeystore.base64UrlNoPad(signature)}"
    }

    /** RFC 7638 thumbprint of the public key under [alias] (created when there is none). */
    fun thumbprint(alias: String): String = synchronized(lock) {
        val point = DpopKeystore.publicCoordinates(alias)
        val canonical = """{"crv":"P-256","kty":"EC","x":"${point.getValue("x")}","y":"${point.getValue("y")}"}"""
        DpopKeystore.base64UrlNoPad(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8)))
    }

    fun delete(alias: String) = synchronized(lock) { DpopKeystore.destroy(alias) }

    private fun encode(json: JSONObject): String = DpopKeystore.base64UrlNoPad(json.toString().toByteArray(Charsets.UTF_8))
}
