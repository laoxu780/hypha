package io.hypha.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import android.app.Activity
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.hypha.android.BuildConfig
import io.hypha.android.data.HyphaRepository

internal enum class Page(val label: String, val icon: String) {
    Devices("设备", "◈"), Routes("路由", "↗"), Settings("设置", "⚙")
}

internal enum class AppTheme(val label: String) { System("跟随系统"), Light("浅色"), Dark("深色") }

internal val DirectColor @Composable get() = if (isDark()) Color(0xFF6EE7B7) else Color(0xFF047857)
internal val RelayColor @Composable get() = if (isDark()) Color(0xFFC4B5FD) else Color(0xFF6D28D9)
internal val WarningColor @Composable get() = if (isDark()) Color(0xFFFCD34D) else Color(0xFFB45309)
private val DarkMode = compositionLocalOf { false }
@Composable private fun isDark() = DarkMode.current

@Composable
internal fun HyphaApp(
    state: HyphaRepository.State,
    onConnect: () -> Unit,
    onJoin: (String) -> Unit,
    onSetExclusions: (Set<String>) -> Unit,
    onForget: () -> Unit,
) {
    val context = LocalContext.current
    val prefs = remember { HyphaRepository.preferences(context) }
    var theme by rememberSaveable {
        mutableStateOf(AppTheme.entries.find { it.name == prefs.getString("theme", null) } ?: AppTheme.System)
    }
    val dark = when (theme) { AppTheme.System -> isSystemInDarkTheme(); AppTheme.Dark -> true; AppTheme.Light -> false }
    val scheme = if (dark) darkColorScheme(
        primary = Color(0xFF5EEAD4), onPrimary = Color(0xFF042F2E), primaryContainer = Color(0xFF134E4A),
        onPrimaryContainer = Color(0xFF99F6E4), background = Color(0xFF0C1118), surface = Color(0xFF171F2A),
        surfaceVariant = Color(0xFF212D3A), outlineVariant = Color(0xFF344152),
        secondaryContainer = Color(0xFF134E4A), onSecondaryContainer = Color(0xFF99F6E4),
    ) else lightColorScheme(
        primary = Color(0xFF0F766E), onPrimary = Color.White, primaryContainer = Color(0xFFCCFBF1),
        onPrimaryContainer = Color(0xFF115E59), background = Color(0xFFF1F5F9), surface = Color.White,
        surfaceVariant = Color(0xFFF1F5F9), outlineVariant = Color(0xFFCBD5E1),
        secondaryContainer = Color(0xFFCCFBF1), onSecondaryContainer = Color(0xFF115E59),
    )
    val view = LocalView.current
    SideEffect {
        (context as? Activity)?.window?.let { window ->
            WindowCompat.getInsetsController(window, view).apply {
                isAppearanceLightStatusBars = !dark
                isAppearanceLightNavigationBars = !dark
            }
        }
    }
    CompositionLocalProvider(DarkMode provides dark) {
        MaterialTheme(colorScheme = scheme) {
            var page by rememberSaveable { mutableStateOf(Page.Devices) }
            if (state.identity == null) {
                Surface(Modifier.fillMaxSize(), color = scheme.background) { OnboardingScreen(state, onJoin) }
                return@MaterialTheme
            }
            Scaffold(
                containerColor = scheme.background,
                bottomBar = {
                    NavigationBar(containerColor = scheme.surface) {
                        for (entry in Page.entries) NavigationBarItem(
                            selected = page == entry, onClick = { page = entry },
                            icon = { Text(entry.icon, style = MaterialTheme.typography.titleLarge) },
                            label = { Text(entry.label) },
                        )
                    }
                },
            ) { padding ->
                Column(Modifier.fillMaxSize().padding(padding)) {
                    state.error?.let { error ->
                        Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp), verticalAlignment = Alignment.CenterVertically) {
                            Text(error, Modifier.weight(1f), color = scheme.error, style = MaterialTheme.typography.bodySmall)
                            TextButton(onClick = { HyphaRepository.error(null) }) { Text("关闭") }
                        }
                    }
                    when (page) {
                        Page.Devices -> DevicesScreen(state, onConnect)
                        Page.Routes -> RoutesScreen(state)
                        Page.Settings -> SettingsScreen(theme, {
                            theme = it
                            prefs.edit().putString("theme", it.name).apply()
                        }, state, onSetExclusions, onForget)
                    }
                }
            }
        }
    }
}

@Composable
internal fun PageHeader(title: String, subtitle: String? = null, badge: String = "v${BuildConfig.VERSION_NAME}") {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        Surface(shape = RoundedCornerShape(10.dp), color = MaterialTheme.colorScheme.primaryContainer) {
            Text("H", Modifier.padding(horizontal = 10.dp, vertical = 6.dp), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Label(badge)
    }
}

@Composable
internal fun Panel(modifier: Modifier = Modifier, emphasis: Color? = null, content: @Composable ColumnScope.() -> Unit) {
    Surface(modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp), border = BorderStroke(1.dp, emphasis ?: MaterialTheme.colorScheme.outlineVariant), color = MaterialTheme.colorScheme.surface) {
        Column(content = content)
    }
}

@Composable
internal fun Label(text: String, color: Color = MaterialTheme.colorScheme.onSurfaceVariant) {
    Surface(shape = RoundedCornerShape(10.dp), color = color.copy(alpha = .10f)) {
        Text(text, Modifier.padding(horizontal = 7.dp, vertical = 3.dp), color = color, style = MaterialTheme.typography.labelSmall, maxLines = 1)
    }
}

@Composable
internal fun CopyChip(text: String) {
    val context = LocalContext.current
    var copied by remember(text) { mutableStateOf(false) }
    LaunchedEffect(copied) { if (copied) { kotlinx.coroutines.delay(1400); copied = false } }
    AssistChip(onClick = { copy(context, text); copied = true }, label = { Text("$text ${if (copied) "✓" else "❐"}", fontFamily = FontFamily.Monospace, maxLines = 1) })
}

internal fun copy(context: Context, text: String) {
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Hypha", text))
}

@Composable
internal fun SectionTitle(text: String) {
    Text(text, Modifier.padding(horizontal = 3.dp), style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
internal fun SettingsRow(title: String, detail: String? = null, trailing: @Composable RowScope.() -> Unit = {}) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 9.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Column(Modifier.weight(1f)) {
            Text(title, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodyMedium)
            if (detail != null) Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        trailing()
    }
}
