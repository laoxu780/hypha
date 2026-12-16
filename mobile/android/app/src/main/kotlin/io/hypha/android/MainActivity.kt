package io.hypha.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.compose.runtime.getValue
import io.hypha.android.data.HyphaRepository
import io.hypha.android.data.string
import io.hypha.android.ui.HyphaApp
import io.hypha.android.vpn.HyphaVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

class MainActivity : ComponentActivity() {
    private var pendingInvite: String? = null
    private val notification = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }
    private val permission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) completeConnection()
        else {
            pendingInvite = null
            HyphaRepository.error("系统 VPN 授权已取消")
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        lifecycleScope.launch(Dispatchers.IO) { HyphaRepository.loadIdentity(this@MainActivity) }
        setContent {
            val state by HyphaRepository.state.collectAsStateWithLifecycle()
            HyphaApp(state, onConnect = {
                val status = state.status
                when {
                    status == null -> authorize(null)
                    status.string("paused") == "true" -> service(HyphaVpnService.RESUME)
                    else -> service(HyphaVpnService.PAUSE)
                }
            }, onJoin = ::authorize, onSetExclusions = { packages ->
                HyphaRepository.setExclusions(this, packages)
                if (HyphaRepository.state.value.status != null) service(HyphaVpnService.REBUILD)
            }, onForget = ::forgetNetwork)
        }
    }

    private fun authorize(invite: String?) {
        pendingInvite = invite
        HyphaRepository.error(null)
        val request = VpnService.prepare(this)
        if (request != null) permission.launch(request) else completeConnection()
    }

    private fun completeConnection() {
        val invite = pendingInvite
        pendingInvite = null
        lifecycleScope.launch {
            if (invite != null) {
                HyphaRepository.busy(true)
                val joined = withContext(Dispatchers.IO) {
                    runCatching { HyphaRepository.join(this@MainActivity, invite, null) }.isSuccess
                }
                if (!joined) {
                    HyphaRepository.error("入网失败，请确认邀请节点在线且可达。")
                    return@launch
                }
            }
            service(HyphaVpnService.START)
            if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notification.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun service(action: String) {
        startForegroundService(Intent(this, HyphaVpnService::class.java).setAction(action))
    }

    private fun forgetNetwork() {
        lifecycleScope.launch {
            if (HyphaRepository.state.value.status != null) {
                service(HyphaVpnService.STOP)
                val stopped = withTimeoutOrNull(5000) { HyphaRepository.state.first { it.status == null } }
                if (stopped == null) {
                    HyphaRepository.error("VPN 尚未完全停止，请稍后重试")
                    return@launch
                }
            }
            withContext(Dispatchers.IO) {
                runCatching { HyphaRepository.forget(this@MainActivity) }.onFailure { HyphaRepository.error("无法删除本机网络身份") }
            }
        }
    }
}
