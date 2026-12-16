package io.hypha.android.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import io.hypha.android.data.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

@Composable
internal fun RoutesScreen(state: HyphaRepository.State) {
    val status = state.status
    val available = (status?.get("exit_nodes") as? JsonArray).orEmpty().mapNotNull { it.jsonPrimitive.contentOrNull }
    val selected = status.text("requested_exit_node")
    val active = status.text("active_exit_node")
    val accept = status.flag("accept_routes")
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    fun change(key: String, body: kotlinx.serialization.json.JsonObject) {
        busy = true
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { HyphaRepository.control(buildJsonObject { put(key, body) }.toString()) }.isSuccess }
            if (!ok) HyphaRepository.error("无法更新路由设置")
            busy = false
        }
    }
    val disabled = status == null || busy
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        PageHeader("路由与出口", badge = active?.let { "出口 $it" } ?: if (selected != null) "等待出口" else "直接上网")
        SectionTitle("全局出口节点")
        Panel {
            val options = listOf<String?>(null) + (available + listOfNotNull(selected)).distinct()
            for ((i, name) in options.withIndex()) {
                if (i > 0) HorizontalDivider()
                val peer = peers(state).firstOrNull { it.name == name }
                val choose = { change("SetExitNode", buildJsonObject { put("target", name?.let(::JsonPrimitive) ?: JsonNull) }) }
                Box(Modifier.clickable(enabled = !disabled && name != selected, onClick = choose)) {
                    SettingsRow(name ?: "直接上网（关闭出口）",
                        if (name == null) "仅 Mesh 网段流量走加密隧道" else listOfNotNull(peer?.ip, peer?.platform, peer?.version?.let { "v$it" }).joinToString(" · ")) {
                        RadioButton(selected = name == selected, enabled = !disabled, onClick = choose)
                    }
                }
            }
        }
        SectionTitle("远端子网路由")
        Panel {
            SettingsRow("接收远端子网", "按对端通告自动更新 VPN 路由") {
                Switch(checked = accept, enabled = !disabled, onCheckedChange = { enabled -> change("SetAcceptRoutes", buildJsonObject { put("enabled", enabled) }) })
            }
            for (route in status?.objects("subnet_routes").orEmpty()) {
                val cidr = route.text("cidr") ?: continue
                val enabled = route.flag("enabled")
                HorizontalDivider()
                SettingsRow(cidr, when { !enabled -> "已手动关闭"; route.flag("local_lan_conflict") -> "与本机局域网重叠"; else -> "经由 ${route.text("gateway_name").orEmpty()} · ${route.text("rtt_ms") ?: "—"} ms" }) {
                    CopyChip(cidr)
                    Switch(checked = enabled, enabled = accept && !disabled, onCheckedChange = { on ->
                        change("SetSubnetRouteEnabled", buildJsonObject { put("cidr", cidr); put("enabled", on) })
                    })
                }
            }
        }
    }
}
