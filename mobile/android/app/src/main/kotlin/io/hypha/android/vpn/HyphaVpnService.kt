package io.hypha.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.TileService
import androidx.core.app.NotificationCompat
import io.hypha.android.MainActivity
import io.hypha.android.R
import io.hypha.android.bridge.AndroidRouteSpec
import io.hypha.android.bridge.AndroidVpnCallback
import io.hypha.android.bridge.HyphaAndroidEngine
import io.hypha.android.data.HyphaRepository
import io.hypha.android.data.string
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

class HyphaVpnService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val commands = Channel<String>(Channel.UNLIMITED)
    private val changes = Channel<Unit>(Channel.CONFLATED)
    private val stopped = AtomicBoolean(false)
    private val binding = Any()
    private var engine: HyphaAndroidEngine? = null
    private data class Underlay(val network: Network, val links: LinkProperties, val capabilities: NetworkCapabilities)
    private data class Candidate(val links: LinkProperties? = null, val capabilities: NetworkCapabilities? = null)
    private val candidates = mutableMapOf<Network, Candidate>()
    @Volatile private var underlay: Underlay? = null
    private lateinit var connectivity: ConnectivityManager
    private lateinit var notifications: NotificationManager
    private var registered = false

    private val callback = object : AndroidVpnCallback {
        override fun rebuildVpn(spec: AndroidRouteSpec): Int = establishTunnel(spec)
        override fun protectSocket(fd: Int): Boolean = protect(fd)
        override fun onStateChanged() { changes.trySend(Unit) }
    }

    private val networks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = synchronized(binding) {
            candidates.putIfAbsent(network, Candidate())
            Unit
        }

        override fun onLost(network: Network) = synchronized(binding) {
            candidates.remove(network)
            refreshUnderlay()
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = synchronized(binding) {
            val candidate = candidates[network] ?: return@synchronized
            candidates[network] = candidate.copy(capabilities = capabilities)
            refreshUnderlay()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) = synchronized(binding) {
            val candidate = candidates[network] ?: return@synchronized
            candidates[network] = candidate.copy(links = linkProperties)
            refreshUnderlay()
        }
    }

    override fun onCreate() {
        super.onCreate()
        connectivity = getSystemService(ConnectivityManager::class.java)
        notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannel(NotificationChannel(CHANNEL, "Hypha VPN", NotificationManager.IMPORTANCE_LOW))
        scope.launch {
            for (action in commands) {
                try {
                    when (action) {
                        STOP -> { stopEngine(); stopSelf(); scope.cancel(); break }
                        PAUSE, RESUME -> setPaused(action == PAUSE)
                        TOGGLE -> setPaused(HyphaRepository.state.value.status?.string("paused") != "true")
                        COPY_IP -> copyIp()
                        REBUILD -> rebuildExclusions()
                        NETWORK -> engine?.notifyNetworkChanged(upstreamDns())
                        REFRESH -> refreshStatus()
                        else -> startEngine()
                    }
                } catch (_: Exception) {
                    HyphaRepository.error(when (action) {
                        START -> "VPN 启动失败，请检查网络身份和系统 VPN 授权。"
                        REBUILD -> "无法更新分应用绕过设置。"
                        else -> "VPN 操作失败，请查看运行日志。"
                    })
                    if (action == START) stopSelf()
                }
            }
        }
        scope.launch { for (ignored in changes) commands.trySend(REFRESH) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIFICATION, notification())
        commands.trySend(intent?.action ?: START)
        return START_STICKY
    }

    private fun startEngine() {
        if (engine != null) return
        check(prepare(this) == null)
        HyphaRepository.busy(true)
        if (!registered) {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(request, networks)
            registered = true
        }
        val next = HyphaRepository.engine(this, callback)
        try {
            next.start(-1, upstreamDns())
            engine = next
            HyphaRepository.attach(next)
            HyphaRepository.loadIdentity(this)
            refreshStatus()
        } catch (error: Exception) {
            next.close()
            throw error
        }
    }

    private fun setPaused(paused: Boolean) {
        if (engine == null) {
            if (!paused) startEngine()
            return
        }
        HyphaRepository.control("{\"SetPaused\":{\"paused\":$paused}}")
        refreshStatus()
    }

    private fun stopEngine() {
        val previous = engine ?: return
        engine = null
        HyphaRepository.detach(previous)
        try { previous.stop() } finally {
            previous.close()
        }
        TileService.requestListeningState(this, android.content.ComponentName(this, HyphaTileService::class.java))
    }

    private fun refreshStatus() {
        val current = engine ?: return
        val status = HyphaRepository.snapshot(current)
        notifications.notify(NOTIFICATION, notification(status))
        TileService.requestListeningState(this, android.content.ComponentName(this, HyphaTileService::class.java))
    }

    private fun upstreamDns(): List<String> = underlay?.links?.dnsServers?.mapNotNull { it.hostAddress }.orEmpty()

    // Callback data remains usable when activeNetwork points to the VPN itself.
    // The framework calls onCapabilitiesChanged and onLinkPropertiesChanged after onAvailable.
    private fun refreshUnderlay() {
        if (stopped.get()) return
        val previous = underlay
        val next = candidates.mapNotNull { (network, candidate) ->
            val links = candidate.links ?: return@mapNotNull null
            val capabilities = candidate.capabilities ?: return@mapNotNull null
            Underlay(network, links, capabilities)
        }.maxWithOrNull(compareBy<Underlay> {
            it.capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        }.thenBy {
            when {
                it.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 3
                it.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 2
                it.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                else -> 0
            }
        }.thenBy { it.network == previous?.network })
        underlay = next
        if (next?.network != previous?.network) {
            setUnderlyingNetworks(next?.let { arrayOf(it.network) })
        }
        if (next?.network != previous?.network || next?.links != previous?.links) {
            commands.trySend(NETWORK)
        }
    }

    private fun establishTunnel(spec: AndroidRouteSpec): Int = synchronized(binding) {
        if (stopped.get()) return@synchronized -1
        val builder = Builder().setSession("Hypha VPN").setMtu(spec.mtu.toInt())
            .addAddress(spec.virtualIp, spec.prefixLen.toInt())
            .addDnsServer(spec.dnsServer)
            .addSearchDomain(spec.dnsSearchDomain)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        builder.setUnderlyingNetworks(underlay?.let { arrayOf(it.network) })
        for ((ip, prefix) in routeEntries(spec)) builder.addRoute(ip, prefix)
        for (name in bypassPackages(packageName, HyphaRepository.exclusions(this))) {
            try { builder.addDisallowedApplication(name) } catch (error: PackageManager.NameNotFoundException) {
                if (name == packageName) throw error
            }
        }
        val tunnel = builder.establish() ?: return@synchronized -1
        tunnel.detachFd()
    }

    private fun rebuildExclusions() {
        // Reapply the active interface using the same mesh engine and Noise sessions.
        engine?.rebuildRoutes()
    }

    private fun copyIp() {
        val ip = HyphaRepository.state.value.status?.string("self_ip") ?: return
        getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Hypha IP", ip))
    }

    private fun notification(state: HyphaRepository.State = HyphaRepository.state.value): Notification {
        val status = state.status
        val ip = status?.string("self_ip") ?: "正在连接"
        val paused = status?.string("paused") == "true"
        val traffic = state.mesh?.let { "  ↓ ${rate(it.string("total_rx_bps"))}  ↑ ${rate(it.string("total_tx_bps"))}" }.orEmpty()
        val pending = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        fun service(action: String, id: Int) = PendingIntent.getForegroundService(this, id, Intent(this, HyphaVpnService::class.java).setAction(action), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_hypha_monochrome).setContentTitle(if (paused) "Hypha · 已暂停" else "Hypha VPN")
            .setContentText(ip + traffic).setContentIntent(pending).setOngoing(true).setOnlyAlertOnce(true)
            .addAction(0, if (paused) "恢复" else "暂停", service(if (paused) RESUME else PAUSE, 1))
            .addAction(0, "复制本机 IP", service(COPY_IP, 2)).build()
    }

    override fun onRevoke() { commands.trySend(STOP) }
    override fun onDestroy() {
        stopped.set(true)
        if (registered) connectivity.unregisterNetworkCallback(networks)
        changes.close()
        commands.trySend(STOP)
        commands.close()
        super.onDestroy()
    }

    companion object {
        const val START = "io.hypha.android.START"
        const val STOP = "io.hypha.android.STOP"
        const val PAUSE = "io.hypha.android.PAUSE"
        const val RESUME = "io.hypha.android.RESUME"
        const val TOGGLE = "io.hypha.android.TOGGLE"
        const val REBUILD = "io.hypha.android.REBUILD"
        private const val COPY_IP = "copy_ip"
        private const val REFRESH = "refresh"
        private const val NETWORK = "network"
        private const val CHANNEL = "hypha-vpn"
        private const val NOTIFICATION = 100
        private fun rate(value: String?): String {
            val bytes = value?.toLongOrNull() ?: 0L
            return if (bytes < 1024) "$bytes B/s" else "${bytes / 1024} KiB/s"
        }
    }
}
