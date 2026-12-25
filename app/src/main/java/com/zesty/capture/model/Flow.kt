// Kotlin, Android 8+, captured HTTP exchange model + JSON (de)serialisation
package com.zesty.capture.model

import org.json.JSONArray
import org.json.JSONObject

data class Header(val name: String, val value: String)

class Flow(val id: Long, val startedAt: Long) {
    @Volatile var appPackage = ""
    @Volatile var scheme = "http"          // http | https | ws | wss | tunnel
    @Volatile var host = ""
    @Volatile var port = 0
    @Volatile var method = ""
    @Volatile var target = ""              // request-target as sent (path?query)
    @Volatile var httpVersion = ""
    @Volatile var reqHeaders: List<Header> = emptyList()
    @Volatile var reqBodySize = 0L
    @Volatile var reqTruncated = false
    @Volatile var statusCode = 0
    @Volatile var statusText = ""
    @Volatile var resHeaders: List<Header> = emptyList()
    @Volatile var resBodySize = 0L
    @Volatile var resTruncated = false
    @Volatile var tlsProtocol = ""
    @Volatile var tlsCipher = ""
    @Volatile var firstByteAt = 0L
    @Volatile var endedAt = 0L             // 0 = still in progress
    @Volatile var error = ""
    @Volatile var note = ""

    val inProgress get() = endedAt == 0L
    val durationMs get() = if (endedAt == 0L) 0L else endedAt - startedAt

    val url: String
        get() {
            // Some clients send absolute-form request targets (full URL) even through a transparent
            // proxy; that string IS the URL already, so building scheme://host+target on top of it
            // would double it up (e.g. "https://host/https://host/path"). Use it as-is when present.
            if (target.startsWith("http://", true) || target.startsWith("https://", true)) return target
            val defPort = if (scheme == "https" || scheme == "wss") 443 else 80
            val isIpv6 = host.contains(':') && !host.startsWith("[")
            val hostPart = if (isIpv6) "[$host]" else host
            val hp = if (port == defPort || port == 0) hostPart else "$hostPart:$port"
            return "$scheme://$hp$target"
        }

    fun reqHeader(name: String) = reqHeaders.firstOrNull { it.name.equals(name, true) }?.value
    fun resHeader(name: String) = resHeaders.firstOrNull { it.name.equals(name, true) }?.value

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id); put("startedAt", startedAt); put("app", appPackage)
        put("scheme", scheme); put("host", host); put("port", port)
        put("method", method); put("target", target); put("httpVersion", httpVersion)
        put("reqHeaders", hdrs(reqHeaders)); put("reqBodySize", reqBodySize); put("reqTruncated", reqTruncated)
        put("status", statusCode); put("statusText", statusText)
        put("resHeaders", hdrs(resHeaders)); put("resBodySize", resBodySize); put("resTruncated", resTruncated)
        put("tlsProtocol", tlsProtocol); put("tlsCipher", tlsCipher)
        put("firstByteAt", firstByteAt); put("endedAt", endedAt)
        put("error", error); put("note", note)
    }

    companion object {
        private fun hdrs(l: List<Header>) = JSONArray().also { a ->
            l.forEach { a.put(JSONObject().put("n", it.name).put("v", it.value)) }
        }
        private fun parseHdrs(a: JSONArray?): List<Header> {
            if (a == null) return emptyList()
            return (0 until a.length()).map { val o = a.getJSONObject(it); Header(o.optString("n"), o.optString("v")) }
        }

        fun fromJson(o: JSONObject): Flow = Flow(o.getLong("id"), o.optLong("startedAt")).apply {
            appPackage = o.optString("app"); scheme = o.optString("scheme", "http")
            host = o.optString("host"); port = o.optInt("port"); method = o.optString("method")
            target = o.optString("target"); httpVersion = o.optString("httpVersion")
            reqHeaders = parseHdrs(o.optJSONArray("reqHeaders")); reqBodySize = o.optLong("reqBodySize")
            reqTruncated = o.optBoolean("reqTruncated")
            statusCode = o.optInt("status"); statusText = o.optString("statusText")
            resHeaders = parseHdrs(o.optJSONArray("resHeaders")); resBodySize = o.optLong("resBodySize")
            resTruncated = o.optBoolean("resTruncated")
            tlsProtocol = o.optString("tlsProtocol"); tlsCipher = o.optString("tlsCipher")
            firstByteAt = o.optLong("firstByteAt"); endedAt = o.optLong("endedAt")
            error = o.optString("error"); note = o.optString("note")
        }
    }
}

data class SessionMeta(
    val id: String,
    val pkg: String,
    val label: String,
    val startedAt: Long,
    var endedAt: Long,
    var flowCount: Int
) {
    fun toJson() = JSONObject().put("id", id).put("pkg", pkg).put("label", label)
        .put("startedAt", startedAt).put("endedAt", endedAt).put("flowCount", flowCount)

    companion object {
        fun fromJson(o: JSONObject) = SessionMeta(
            o.getString("id"), o.optString("pkg"), o.optString("label"),
            o.optLong("startedAt"), o.optLong("endedAt"), o.optInt("flowCount")
        )
    }
}
