package com.cartertech.kith

import android.content.Context

/** What the app remembers: public data only. The key itself is in the Android key store. */
class Store(context: Context) {
    private val p = context.getSharedPreferences("kith", Context.MODE_PRIVATE)

    var hub: String?
        get() = p.getString("hub", null)
        set(v) = p.edit().putString("hub", v).apply()
    var did: String?
        get() = p.getString("did", null)
        set(v) = p.edit().putString("did", v).apply()
    var deviceId: String?
        get() = p.getString("device_id", null)
        set(v) = p.edit().putString("device_id", v).apply()
    var key: String?
        get() = p.getString("key", null)
        set(v) = p.edit().putString("key", v).apply()
    var name: String?
        get() = p.getString("name", null)
        set(v) = p.edit().putString("name", v).apply()

    val joined: Boolean get() = did != null && deviceId != null && key != null

    fun forget() = p.edit().clear().apply()
}
