package com.cartercole.kith

import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/** The hub's HTTP API, plainly. The Rust core builds and checks bodies; this sends them. */
class Hub(base: String) {
    val base: String = base.trimEnd('/')

    class Error(val status: Int, body: String) : IOException("hub answered $status: $body")

    private fun call(method: String, url: String, body: String?, type: String, accept: String = "application/json"): String {
        require(url.startsWith("https://") || url.startsWith("http://localhost") || url.startsWith("http://10.0.2.2")) {
            "the hub must be https"
        }
        val c = URL(url).openConnection() as HttpURLConnection
        c.requestMethod = method
        c.connectTimeout = 10_000
        c.readTimeout = 15_000
        c.setRequestProperty("Accept", accept)
        if (body != null) {
            c.doOutput = true
            c.setRequestProperty("Content-Type", type)
            c.outputStream.use { it.write(body.toByteArray()) }
        }
        val code = c.responseCode
        val text = (if (code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
        if (code !in 200..299) throw Error(code, text)
        return text
    }

    fun get(path: String): String = call("GET", base + path, null, "")
    fun post(path: String, json: String): String = call("POST", base + path, json, "application/json")
    fun postForm(path: String, fields: List<Pair<String, String>>): String = call(
        "POST", base + path,
        fields.joinToString("&") { (k, v) -> "${enc(k)}=${enc(v)}" },
        "application/x-www-form-urlencoded",
    )

    /** A page the hub also serves as JSON to an app, such as a handoff's (spec §7.16). */
    fun getJson(url: String): String = call("GET", url, null, "")

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")
}
