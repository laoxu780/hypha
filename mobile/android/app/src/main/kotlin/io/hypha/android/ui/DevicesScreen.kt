package io.hypha.android.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.hypha.android.data.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

private enum class Filter(val label: String) { All("全部"), Direct("直连"), Relay("中继"), Old("旧版本") }

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
internal fun DevicesScreen(state: HyphaRepository.State, connect: () -> Unit) {
    val status = state.status
    val identity = state.identity
    val direct = peers(state)
    val latest = (direct.map { it.version } + status.text("software_version") + identity.text("version")).mapNotNull(SemVer::parse).maxOrNull()
    var filter by rememberSaveable { mutableStateOf(Filter.All) }
    var selected by rememberSaveable { mutableStateOf<Long?>(null) }
    fun matches(peer: Peer, filter: Filter) = when (filter) {
        Filter.All -> true
        Filter.Direct -> peer.online && peer.direct
        Filter.Relay -> peer.online && !peer.direct
        Filter.Old -> obsolete(peer.version, latest)
    }
    val visible = direct.filter { matches(it, filter) }
    val connected = status != null && !status.flag("paused")
    val exit = status.text("active_exit_node")
    val heroColor = if (exit != null) RelayColor else if (connected) DirectColor else MaterialTheme.colorScheme.onSurfaceVariant
    val ip = status.text("self_ip") ?: identity.text("ip")
    val name = status.text("self_name") ?: identity.text("name")
    val domain = status.text("dns_domain") ?: identity.text("dns_domain")
    LazyColumn(
        modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { PageHeader("Hypha VPN", status.text("network_name") ?: identity.text("network")) }
        item {
            Panel(emphasis = heroColor.copy(alpha = .5f)) {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(when { state.busy -> "正在处理"; !connected -> "已断开"; exit != null -> "全局出口 · $exit"; else -> "已连接" }, color = heroColor, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text(if (connected) "${direct.count { it.online }} 台对端在线" else "开启 VPN 后连接 Mesh", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Switch(checked = connected, enabled = !state.busy, onCheckedChange = { connect() })
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        if (ip != null) CopyChip(ip)
                        if (name != null && domain != null) CopyChip("$name.$domain")
                    }
                    HorizontalDivider()
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("↓ ${humanBytes(state.mesh.number("total_rx_bps"))}/s  ↑ ${humanBytes(state.mesh.number("total_tx_bps"))}/s", style = MaterialTheme.typography.labelSmall, fontFamily = FontFamily.Monospace)
                        Text(status.text("platform") ?: "Android · ${android.os.Build.SUPPORTED_ABIS.firstOrNull().orEmpty().replace("arm64-v8a", "arm64")}", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        item {
            Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                for (entry in Filter.entries) FilterChip(
                    selected = filter == entry, onClick = { filter = entry },
                    label = { Text("${entry.label} ${direct.count { matches(it, entry) }}", color = if (entry == Filter.Old) WarningColor else ColorForFilter(filter == entry)) },
                )
            }
        }
        if (visible.isEmpty()) item { Panel { SettingsRow(if (connected) "没有符合条件的对端" else "连接 VPN 后查看对端") } }
        itemsIndexed(visible, key = { _, peer -> peer.id }) { _, peer ->
            Panel(Modifier.clickable { selected = peer.id }) {
                Column(Modifier.padding(horizontal = 12.dp, vertical = 7.dp)) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
                        Text(peer.name, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        if (peer.relay) Label("Relay", RelayColor)
                        if (peer.exit) Label("Exit", RelayColor)
                        if (peer.subnets > 0) Label("${peer.subnets} 子网", MaterialTheme.colorScheme.primary)
                        val old = obsolete(peer.version, latest)
                        Label(if (peer.version == null) "未上报" else "v${peer.version}${if (old) " · 旧版" else ""}", if (old && peer.version != null) WarningColor else MaterialTheme.colorScheme.onSurfaceVariant)
                        Label(when { !peer.online -> "离线"; peer.direct -> "直连${peer.rtt?.let { " · $it ms" }.orEmpty()}"; else -> "中继${peer.rtt?.let { " · $it ms" }.orEmpty()}" },
                            if (!peer.online) MaterialTheme.colorScheme.onSurfaceVariant else if (peer.direct) DirectColor else RelayColor)
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
                        CopyChip(peer.ip)
                        if (domain != null) CopyChip("${peer.name}.$domain")
                    }
                }
            }
        }
    }
    val peer = direct.firstOrNull { it.id == selected }
    if (peer != null) {
        val scope = rememberCoroutineScope()
        var result by remember(peer.id) { mutableStateOf("") }
        var working by remember(peer.id) { mutableStateOf(false) }
        ModalBottomSheet(onDismissRequest = { selected = null }) {
            Column(Modifier.fillMaxWidth().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(peer.name, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                Panel {
                    SettingsRow("软件版本", peer.version?.let { "v$it" } ?: "未上报")
                    HorizontalDivider()
                    SettingsRow("系统平台", peer.platform ?: "未上报")
                    HorizontalDivider()
                    SettingsRow("累计流量", "下载 ${humanBytes(peer.rx)} · 上传 ${humanBytes(peer.tx)}")
                }
                if (result.isNotEmpty()) Text(result, style = MaterialTheme.typography.bodyMedium)
                Button(enabled = peer.online && !working, onClick = {
                    working = true
                    scope.launch {
                        result = withContext(Dispatchers.IO) {
                            runCatching {
                                val request = buildJsonObject { put("Ping", buildJsonObject { put("target", peer.ip); put("count", 3) }) }
                                val results = HyphaRepository.control(request.toString(), "Ping").objects("results")
                                val rtts = results.mapNotNull { it.text("rtt_ms")?.toDoubleOrNull() }
                                if (rtts.isEmpty()) "3 次探测均未收到回复" else "收到 ${rtts.size}/${results.size} 次回复 · 平均 %.1f ms".format(rtts.average())
                            }.getOrDefault("Ping 探测失败")
                        }
                        working = false
                    }
                }) { Text(if (working) "正在探测" else "Ping 探测") }
            }
        }
    }
}

@Composable private fun ColorForFilter(selected: Boolean) = if (selected) MaterialTheme.colorScheme.onSecondaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
