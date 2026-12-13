package com.cartercole.kith

import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.delay
import org.json.JSONObject
import uniffi.kith_mobile.HandoffToApprove
import uniffi.kith_mobile.JoinToSign
import uniffi.kith_mobile.checkHandoff
import uniffi.kith_mobile.checkJoin
import uniffi.kith_mobile.checkJoined
import uniffi.kith_mobile.deviceKeyId
import uniffi.kith_mobile.fingerprint
import uniffi.kith_mobile.joinRequestBody
import uniffi.kith_mobile.startSession

/**
 * The app's flows. Each runs off the main thread (the Rust core blocks while the
 * fingerprint prompt is up) and does what `kith device join` and `kith login` do on a
 * computer, with the protocol in the Rust core and the key in the key store.
 */
class Kith(private val activity: FragmentActivity, private val store: Store) {

    /** Every signature needs a fingerprint, so this key is AAL 3 (spec §1.3.3). */
    private val aal: UByte = 3u

    private fun hub() = Hub(store.hub ?: error("no hub set"))

    // ------------------------------------------------------------ joining (§7.13)

    class Opened(val id: String, val url: String, val code: String, val where: DeviceKey.Where)

    /** Make the key and open a join request for it. */
    fun openJoin(hubUrl: String, name: String): Opened {
        store.forget()
        store.hub = hubUrl.trimEnd('/')
        store.name = name
        val where = DeviceKey.generate()
        val key = deviceKeyId(DeviceKey.publicKeyDer())
        store.key = key
        val r = JSONObject(hub().post("/v1/join", joinRequestBody(key, name, aal)))
        return Opened(r.getString("id"), r.getString("url"), fingerprint(key), where)
    }

    /** Wait until an identity claims the request, then check what the hub built. */
    suspend fun awaitClaim(id: String): JoinToSign {
        val deadline = System.currentTimeMillis() + 15 * 60_000
        while (System.currentTimeMillis() < deadline) {
            val status = hub().get("/v1/join/$id")
            val s = JSONObject(status)
            when (s.optString("state")) {
                "waiting_for_identity" -> delay(1500)
                "failed" -> error(s.optString("error", "the hub couldn't add the device"))
                else -> {
                    val did = s.getString("did")
                    val kel = hub().get("/v1/kel/$did")
                    return checkJoin(status, kel, store.key!!, store.name!!, aal)
                }
            }
        }
        error("the join request expired; start again")
    }

    /** Prove this device holds its key (a fingerprint), then wait for the approval. */
    suspend fun finishJoin(id: String, j: JoinToSign) {
        val signer = BiometricSigner(activity, "Join ${short(j.did())}", "Add this phone as a device of that identity")
        hub().post("/v1/join/$id/pop", j.sign(signer))
        val deadline = System.currentTimeMillis() + 15 * 60_000
        while (System.currentTimeMillis() < deadline) {
            val s = JSONObject(hub().get("/v1/join/$id"))
            when (s.optString("state")) {
                "done" -> {
                    checkJoined(hub().get("/v1/kel/${j.did()}"), j.did(), j.deviceId(), store.key!!)
                    store.did = j.did()
                    store.deviceId = j.deviceId()
                    return
                }
                "failed" -> error(s.optString("error", "the hub couldn't add the device"))
                else -> delay(1500)
            }
        }
        error("timed out waiting for the approval")
    }

    // ------------------------------------------------------------ signing in (§2.2)

    class Token(val aal: Long, val amr: String, val expiresIn: Long)

    /**
     * A session at AAL 3: the device key, behind a fingerprint, certifies a session key,
     * which is exchanged for an access token for [audience] (the hub itself by default).
     */
    fun signIn(audience: String? = null): Token {
        val did = store.did!!
        val kel = hub().get("/v1/kel/$did")
        val signer = BiometricSigner(activity, "Sign in", "Sign in as ${short(did)}")
        val session = startSession(kel, store.deviceId!!, store.key!!, 600, signer)
        val form = session.tokenExchangeForm(hub().base, audience ?: hub().base)
        val r = JSONObject(hub().postForm("/v1/oauth/token", form.map { it.name to it.value }))
        val claims = jwtClaims(r.getString("access_token"))
        return Token(claims.optLong("aal"), claims.optJSONArray("amr")?.join(" ")?.replace("\"", "") ?: "", r.optLong("expires_in"))
    }

    // ------------------------------------------------------------ a computer, by QR code (§7.15)

    /** Read the handoff a scanned code names, and check it is this hub's. */
    fun scanned(url: String): HandoffToApprove =
        checkHandoff(hub().base, url, hub().getJson(url))

    /** Approve it with a fingerprint. The computer then finishes signing in, at AAL 2. */
    fun approve(x: HandoffToApprove) {
        val what = x.clientName() ?: "your account page"
        val signer = BiometricSigner(activity, "Sign in to $what", "On ${x.browser()} at ${x.ip()}")
        hub().post("/v1/handoff/${x.id()}/approve", x.approveBody(store.did!!, store.key!!, signer))
    }

    fun deny(x: HandoffToApprove) {
        hub().post("/v1/handoff/${x.id()}/deny", "{}")
    }

    fun forget() {
        DeviceKey.delete()
        store.forget()
    }

    companion object {
        fun short(did: String) = if (did.length > 24) did.take(16) + "…" + did.takeLast(6) else did

        private fun jwtClaims(jwt: String): JSONObject {
            val part = jwt.split('.')[1]
            return JSONObject(String(android.util.Base64.decode(part, android.util.Base64.URL_SAFE or android.util.Base64.NO_PADDING or android.util.Base64.NO_WRAP)))
        }
    }
}
