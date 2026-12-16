package io.hypha.android.vpn

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import io.hypha.android.MainActivity
import io.hypha.android.R
import io.hypha.android.data.HyphaRepository
import io.hypha.android.data.string
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import java.io.File

class HyphaTileService : TileService() {
    override fun onStartListening() {
        val status = HyphaRepository.state.value.status
        val active = status != null && status.string("paused") != "true"
        qsTile?.apply {
            state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            label = "Hypha VPN"
            icon = Icon.createWithResource(this@HyphaTileService, R.drawable.ic_hypha_monochrome)
            if (Build.VERSION.SDK_INT >= 29) {
                val online = status?.get("peers")?.jsonArray?.count { it.jsonObject.string("next_hop") != null } ?: 0
                subtitle = if (active) "${status?.string("network_name")} · $online 在线" else if (status != null) "已暂停" else "未连接"
            }
            updateTile()
        }
    }

    override fun onClick() {
        val status = HyphaRepository.state.value.status
        if (VpnService.prepare(this) != null || (status == null && !File(filesDir, "hypha/node.toml").isFile)) {
            val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= 34) startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
            else @Suppress("DEPRECATION") startActivityAndCollapse(intent)
        } else {
            val action = if (status == null) HyphaVpnService.START else HyphaVpnService.TOGGLE
            startForegroundService(Intent(this, HyphaVpnService::class.java).setAction(action))
        }
    }
}
