package io.hypha.android.ui

import android.Manifest
import android.content.pm.PackageManager
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import io.hypha.android.data.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
internal fun OnboardingScreen(state: HyphaRepository.State, join: (String) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf("") }
    var verified by remember { mutableStateOf<JsonObject?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var manual by remember { mutableStateOf(false) }
    var problem by remember { mutableStateOf<String?>(null) }
    var validating by remember { mutableStateOf(false) }
    fun verify(value: String) {
        if (validating) return
        input = value
        scanning = false
        validating = true
        scope.launch {
            verified = withContext(Dispatchers.IO) { runCatching { HyphaRepository.preview(context, value) }.getOrNull() }
            problem = if (verified == null) "邀请码无效或已过期" else null
            validating = false
        }
    }
    val camera = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (allowed) scanning = true else { problem = "未授权相机，可手动粘贴邀请码"; manual = true }
    }
    Column(Modifier.fillMaxSize().systemBarsPadding().verticalScroll(rememberScrollState()).padding(22.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp, Alignment.CenterVertically)) {
        PageHeader("加入 Hypha 网络", "扫描邀请二维码或粘贴邀请码")
        val invite = verified
        if (invite != null) {
            Panel {
                SettingsRow("邀请码验签通过") { Label("✓ 签名有效", DirectColor) }
                HorizontalDivider(); SettingsRow("目标网络", invite.text("network"))
                HorizontalDivider(); SettingsRow("分配设备名", invite.text("name"))
                HorizontalDivider(); SettingsRow("分配虚拟 IP", invite.text("ip"))
            }
            Button(onClick = { join(input) }, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) { Text(if (state.busy) "正在加入网络" else "授权系统 VPN 并加入网络") }
            OutlinedButton(onClick = { verified = null; input = ""; manual = false }, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) { Text("重新输入邀请码") }
        } else {
            if (scanning) CameraScanner(onResult = ::verify, onError = { scanning = false; manual = true; problem = it })
            if (manual) {
                OutlinedTextField(input, { input = it.take(32768) }, modifier = Modifier.fillMaxWidth(), label = { Text("邀请码") },
                    placeholder = { Text("hypha2_…") }, minLines = 2, maxLines = 3, visualTransformation = PasswordVisualTransformation())
                Button(onClick = { verify(input) }, modifier = Modifier.fillMaxWidth(), enabled = input.isNotBlank() && !validating) { Text(if (validating) "正在验签" else "验证邀请码") }
            }
            if (scanning) OutlinedButton(onClick = { scanning = false }, modifier = Modifier.fillMaxWidth()) { Text("关闭相机") }
            else Button(onClick = {
                problem = null
                if (ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) scanning = true
                else camera.launch(Manifest.permission.CAMERA)
            }, modifier = Modifier.fillMaxWidth(), enabled = !validating) { Text("扫描二维码加入") }
            if (!manual) OutlinedButton(onClick = { manual = true; scanning = false }, modifier = Modifier.fillMaxWidth()) { Text("手动粘贴邀请码") }
        }
        (problem ?: state.error)?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
    }
}

@Composable
private fun CameraScanner(onResult: (String) -> Unit, onError: (String) -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current
    val currentResult by rememberUpdatedState(onResult)
    val currentError by rememberUpdatedState(onError)
    val view = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }
    DisposableEffect(lifecycle, view) {
        val executor = Executors.newSingleThreadExecutor()
        val main = ContextCompat.getMainExecutor(context)
        val future = ProcessCameraProvider.getInstance(context)
        val done = AtomicBoolean(false)
        val disposed = AtomicBoolean(false)
        val reader = MultiFormatReader().apply { setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true)) }
        var provider: ProcessCameraProvider? = null
        var preview: Preview? = null
        var analysis: ImageAnalysis? = null
        future.addListener({
            if (!disposed.get()) {
                try {
                    val camera = future.get()
                    val stream = Preview.Builder().build().also { it.setSurfaceProvider(view.surfaceProvider) }
                    val resolution = ResolutionSelector.Builder().setResolutionStrategy(
                        ResolutionStrategy(Size(1280, 960), ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER)
                    ).build()
                    val scan = ImageAnalysis.Builder().setResolutionSelector(resolution)
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                    scan.setAnalyzer(executor) { frame ->
                        try {
                            if (!done.get()) {
                                val result = decodeQr(frame, reader)
                                if (result != null && done.compareAndSet(false, true)) main.execute { if (!disposed.get()) currentResult(result) }
                            }
                        } finally { frame.close() }
                    }
                    provider = camera; preview = stream; analysis = scan
                    camera.bindToLifecycle(lifecycle, CameraSelector.DEFAULT_BACK_CAMERA, stream, scan)
                } catch (_: Exception) { currentError("相机不可用，请手动粘贴邀请码") }
            }
        }, main)
        onDispose {
            disposed.set(true)
            analysis?.clearAnalyzer()
            val uses = listOfNotNull(preview, analysis).toTypedArray()
            if (uses.isNotEmpty()) provider?.unbind(*uses)
            executor.shutdown()
        }
    }
    Surface(shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth().height(240.dp), color = MaterialTheme.colorScheme.surfaceVariant) {
        Box(contentAlignment = Alignment.Center) {
            AndroidView(factory = { view }, modifier = Modifier.fillMaxSize())
            Surface(modifier = Modifier.size(158.dp), shape = RoundedCornerShape(10.dp), color = androidx.compose.ui.graphics.Color.Transparent,
                border = BorderStroke(2.dp, MaterialTheme.colorScheme.primary)) {}
            Surface(modifier = Modifier.align(Alignment.BottomCenter).padding(10.dp), shape = RoundedCornerShape(8.dp)) {
                Text("将邀请二维码放入框内", Modifier.padding(6.dp), fontWeight = FontWeight.Medium)
            }
        }
    }
}

private fun decodeQr(frame: ImageProxy, reader: MultiFormatReader): String? {
    val y = frame.planes.firstOrNull() ?: return null
    val width = frame.width
    val height = frame.height
    val data = ByteArray(width * height)
    val buffer = y.buffer.duplicate()
    val offset = buffer.position()
    for (row in 0 until height) {
        val rowOffset = offset + row * y.rowStride
        if (rowOffset + (width - 1) * y.pixelStride >= buffer.limit()) return null
        if (y.pixelStride == 1) {
            buffer.position(rowOffset)
            buffer.get(data, row * width, width)
        } else for (column in 0 until width) data[row * width + column] = buffer.get(rowOffset + column * y.pixelStride)
    }
    return decodeLuminance(data, width, height, reader)
}

internal fun decodeLuminance(data: ByteArray, width: Int, height: Int, reader: MultiFormatReader): String? {
    val image = PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
    return try { reader.decodeWithState(BinaryBitmap(HybridBinarizer(image))).text }
    catch (_: com.google.zxing.ReaderException) { null }
    finally { reader.reset() }
}
