package io.hypha.android.ui

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import io.hypha.android.BuildConfig
import io.hypha.android.data.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

@OptIn(ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
internal fun SettingsScreen(theme: AppTheme, setTheme: (AppTheme) -> Unit, state: HyphaRepository.State,
    applyExclusions: (Set<String>) -> Unit, forget: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var exclusions by remember { mutableStateOf(HyphaRepository.exclusions(context)) }
    var apps by remember { mutableStateOf<List<Pair<String, String>>?>(null) }
    var draft by remember { mutableStateOf(setOf<String>()) }
    var confirmForget by remember { mutableStateOf(false) }
    var openLogs by rememberSaveable { mutableStateOf(false) }
    var logs by remember { mutableStateOf("") }
    var checking by remember { mutableStateOf(false) }
    var update by remember { mutableStateOf<Pair<String, String>?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    val power = context.getSystemService(PowerManager::class.java)
    if (openLogs) LaunchedEffect(Unit) {
        while (true) {
            logs = withContext(Dispatchers.IO) { HyphaRepository.logs() }
            kotlinx.coroutines.delay(1500)
        }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        PageHeader("设置")
        SectionTitle("外观")
        Panel {
            FlowRow(Modifier.padding(horizontal = 10.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                for (option in AppTheme.entries) FilterChip(selected = option == theme, onClick = { setTheme(option) }, label = { Text(option.label) })
            }
        }
        SectionTitle("网络与保活")
        Panel {
            SettingsRow("分应用绕过 VPN", "已排除 ${exclusions.size} 个应用") {
                TextButton(onClick = {
                    draft = exclusions
                    scope.launch { apps = withContext(Dispatchers.IO) { launchableApps(context) } }
                }) { Text("选择") }
            }
            HorizontalDivider()
            SettingsRow("始终开启的 VPN", "在 Android 系统设置中管理") {
                TextButton(onClick = { openSettings(context, Settings.ACTION_VPN_SETTINGS) }) { Text("系统设置") }
            }
            HorizontalDivider()
            SettingsRow("后台电池优化", if (power.isIgnoringBatteryOptimizations(context.packageName)) "已允许后台运行" else "当前仍受系统电池优化管理") {
                TextButton(onClick = { openSettings(context, Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS) }) { Text("查看") }
            }
        }
        SectionTitle("更新与诊断")
        Panel {
            SettingsRow("检查版本更新", "当前 v${BuildConfig.VERSION_NAME} · 稳定版") {
                TextButton(enabled = !checking, onClick = {
                    checking = true
                    scope.launch {
                        val result = withContext(Dispatchers.IO) { runCatching { latestApk() } }
                        update = result.getOrNull()
                        message = if (update != null) null else if (result.isSuccess) "当前已是最新版本" else "暂时无法检查更新"
                        checking = false
                    }
                }) { Text(if (checking) "检查中" else "检查") }
            }
            HorizontalDivider()
            SettingsRow("运行日志", if (openLogs) "实时刷新" else "默认折叠") {
                TextButton(onClick = { openLogs = !openLogs }) { Text(if (openLogs) "收起" else "展开") }
            }
            if (openLogs) {
                HorizontalDivider()
                Surface(color = MaterialTheme.colorScheme.surfaceVariant) {
                    Text(logs.ifBlank { "暂无日志" }, Modifier.fillMaxWidth().heightIn(max = 180.dp).verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState()).padding(10.dp), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, softWrap = false)
                }
            }
            HorizontalDivider()
            SettingsRow("导出脱敏诊断包", "分享连接与路由摘要") {
                TextButton(onClick = {
                    scope.launch {
                        val report = withContext(Dispatchers.IO) { runCatching { HyphaRepository.diagnostic(context) }.getOrNull() }
                        if (report == null) HyphaRepository.error("无法生成诊断报告") else context.startActivity(Intent.createChooser(
                            Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, report), "分享 Hypha 诊断报告"))
                    }
                }) { Text("分享") }
            }
        }
        message?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
        Panel { SettingsRow("切换或退出当前网络", state.identity.text("network")) {
            TextButton(onClick = { confirmForget = true }) { Text("退出网络", color = MaterialTheme.colorScheme.error) }
        } }
    }
    apps?.let { list ->
        AlertDialog(onDismissRequest = { apps = null }, title = { Text("分应用绕过 VPN") }, text = {
            LazyColumn(Modifier.heightIn(max = 350.dp)) {
                items(list, key = { it.first }) { (id, label) ->
                    val selected = id in draft
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = selected, onCheckedChange = { check -> draft = if (check) draft + id else draft - id })
                        Column { Text(label); Text(id, style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
        }, confirmButton = { TextButton(onClick = { exclusions = draft; applyExclusions(draft); apps = null }) { Text("应用") } },
            dismissButton = { TextButton(onClick = { apps = null }) { Text("取消") } })
    }
    if (confirmForget) AlertDialog(onDismissRequest = { confirmForget = false }, title = { Text("退出当前网络？") },
        text = { Text("设备将断开连接并删除本机网络身份。重新加入时需要新的邀请码。") },
        confirmButton = { TextButton(onClick = { confirmForget = false; forget() }) { Text("确认退出") } },
        dismissButton = { TextButton(onClick = { confirmForget = false }) { Text("取消") } })
    update?.let { (version, url) -> AlertDialog(onDismissRequest = { update = null }, title = { Text("发现 v$version") },
        text = { Text("从 Hypha 的 GitHub Release 下载适用于 Android ARM64 的安装包。") },
        confirmButton = { TextButton(onClick = { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))); update = null }) { Text("打开下载页") } },
        dismissButton = { TextButton(onClick = { update = null }) { Text("稍后") } }) }
}

private fun openSettings(context: Context, action: String) {
    runCatching { context.startActivity(Intent(action)) }.onFailure { HyphaRepository.error("此设备无法打开对应的系统设置") }
}

private fun launchableApps(context: Context): List<Pair<String, String>> {
    val manager: PackageManager = context.packageManager
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    return manager.queryIntentActivities(intent, 0).mapNotNull { item ->
        val id = item.activityInfo.packageName
        (id to item.loadLabel(manager).toString()).takeIf { id != context.packageName }
    }.distinctBy { it.first }.sortedBy { it.second.lowercase() }
}

private fun latestApk(): Pair<String, String>? {
    val local = SemVer.parse(BuildConfig.VERSION_NAME) ?: return null
    val connection = URL("https://api.github.com/repos/laoxu780/hypha/releases/latest").openConnection() as HttpURLConnection
    connection.connectTimeout = 6500
    connection.readTimeout = 6500
    connection.setRequestProperty("Accept", "application/vnd.github+json")
    try {
        val text = connection.inputStream.bufferedReader().use { reader ->
            val bytes = CharArray(262144)
            val length = reader.readBlock(bytes)
            check(length < bytes.size)
            String(bytes, 0, length)
        }
        val release = HyphaRepository.parse(text)
        val version = release.text("tag_name")?.removePrefix("v") ?: return null
        if (SemVer.parse(version)?.let { it > local } != true) return null
        if (release.objects("assets").none { it.text("name") == "hypha-android-arm64.apk" }) return null
        return version to "https://github.com/laoxu780/hypha/releases/tag/v$version"
    } finally { connection.disconnect() }
}

private fun java.io.Reader.readBlock(buffer: CharArray): Int {
    var used = 0
    while (used < buffer.size) {
        val count = read(buffer, used, buffer.size - used)
        if (count < 0) break
        used += count
    }
    return used
}
