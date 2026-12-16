package io.hypha.android.data

import android.content.Context
import io.hypha.android.bridge.AndroidRouteSpec
import io.hypha.android.bridge.AndroidVpnCallback
import io.hypha.android.bridge.HyphaAndroidEngine
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File

object HyphaRepository {
    data class State(
        val identity: JsonObject? = null,
        val status: JsonObject? = null,
        val mesh: JsonObject? = null,
        val busy: Boolean = false,
        val error: String? = null,
    )

    private val mutable = MutableStateFlow(State())
    val state = mutable.asStateFlow()

    @Volatile private var serviceEngine: HyphaAndroidEngine? = null
    private val offlineCallback = object : AndroidVpnCallback {
        override fun rebuildVpn(spec: AndroidRouteSpec): Int = -1
        override fun protectSocket(fd: Int): Boolean = false
        override fun onStateChanged() = Unit
    }

    fun engine(context: Context, callback: AndroidVpnCallback) =
        HyphaAndroidEngine(File(context.filesDir, "hypha").absolutePath, callback)

    fun attach(engine: HyphaAndroidEngine) { serviceEngine = engine }
    fun detach(engine: HyphaAndroidEngine) {
        if (serviceEngine === engine) {
            serviceEngine = null
            mutable.value = mutable.value.copy(status = null, mesh = null, busy = false)
        }
    }

    fun loadIdentity(context: Context) {
        val identity = runCatching { engine(context, offlineCallback).use { parse(it.identity()) } }.getOrNull()
        mutable.value = mutable.value.copy(identity = identity)
    }

    fun preview(context: Context, input: String): JsonObject =
        engine(context, offlineCallback).use { parse(it.previewInvite(input)) }

    fun join(context: Context, input: String, deviceName: String?) {
        check(serviceEngine == null) { "请先关闭 VPN" }
        engine(context, offlineCallback).use { current ->
            val identity = parse(current.joinNetwork(input, deviceName))
            mutable.value = mutable.value.copy(identity = identity, error = null)
        }
    }

    fun snapshot(engine: HyphaAndroidEngine): State {
        if (engine !== serviceEngine) return mutable.value
        val status = control("\"Status\"", "Status", engine)
        val mesh = control("{\"MeshSnapshot\":{\"from\":null}}", "MeshSnapshot", engine)
        return mutable.value.copy(status = status, mesh = mesh, busy = false, error = null).also { mutable.value = it }
    }

    fun control(request: String, field: String? = null, engine: HyphaAndroidEngine? = serviceEngine): JsonObject {
        checkNotNull(engine) { "请先连接 VPN" }
        val response = parse(engine.control(request))
        require("Error" !in response) { response["Error"]?.jsonObject?.string("message") ?: "后台操作失败" }
        return field?.let { response[it]?.jsonObject ?: kotlin.error("后台响应缺少 $it") } ?: response
    }

    fun logs(): String = serviceEngine?.recentLogs(200u) ?: ""
    fun diagnostic(context: Context): String = serviceEngine?.exportDiagnostics()
        ?: engine(context, offlineCallback).use { it.exportDiagnostics() }

    fun forget(context: Context) {
        check(serviceEngine == null) { "请先关闭 VPN" }
        engine(context, offlineCallback).use { it.forgetIdentity() }
        mutable.value = State()
    }

    fun busy(value: Boolean) { mutable.value = mutable.value.copy(busy = value) }
    fun error(value: String?) { mutable.value = mutable.value.copy(error = value, busy = false) }
    fun preferences(context: Context) = context.getSharedPreferences("hypha", Context.MODE_PRIVATE)
    fun exclusions(context: Context): Set<String> = preferences(context).getStringSet("vpn_excluded", emptySet()).orEmpty()
    fun setExclusions(context: Context, packages: Set<String>) = preferences(context).edit().putStringSet("vpn_excluded", packages.toSet()).apply()
    fun parse(text: String) = Json.parseToJsonElement(text).jsonObject
}

fun JsonObject.string(key: String): String? = this[key]?.jsonPrimitive?.contentOrNull
