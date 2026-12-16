package io.hypha.android.data

import kotlinx.serialization.json.*

internal data class Peer(
    val id: Long, val name: String, val ip: String, val version: String?, val platform: String?,
    val direct: Boolean, val online: Boolean, val relay: Boolean, val exit: Boolean, val subnets: Int,
    val rtt: String?, val rx: Long?, val tx: Long?,
)

internal fun JsonObject.objects(key: String): List<JsonObject> = (this[key] as? JsonArray).orEmpty().mapNotNull { it as? JsonObject }
internal fun JsonObject?.text(key: String): String? = this?.get(key)?.let { (it as? JsonPrimitive)?.contentOrNull }
internal fun JsonObject?.flag(key: String): Boolean = text(key) == "true"
internal fun JsonObject?.number(key: String): Long? = text(key)?.toLongOrNull()

internal fun peers(state: HyphaRepository.State): List<Peer> {
    val status = state.status ?: return emptyList()
    val nodes = state.mesh?.objects("nodes").orEmpty().associateBy { it.number("id") }
    return status.objects("peers").mapNotNull { peer ->
        val id = peer.number("node_id") ?: return@mapNotNull null
        val node = nodes[id]
        val ip = peer.text("virtual_ip") ?: return@mapNotNull null
        val online = !status.flag("paused") && (node?.flag("online") ?: (peer.text("next_hop") != null || peer.flag("session_established")))
        Peer(id, peer.text("name") ?: ip, ip, node.text("software_version") ?: peer.text("software_version"),
            node.text("platform") ?: peer.text("platform"), peer.text("direct_addr") != null, online,
            peer.flag("is_relay"), peer.flag("is_exit_node"),
            (node?.get("advertised_routes") as? JsonArray).orEmpty().count { it.jsonPrimitive.content != "0.0.0.0/0" },
            peer.text("rtt_ms"), node.number("rx_bytes"), node.number("tx_bytes"))
    }
}

internal data class SemVer(private val core: List<ULong>, private val pre: List<String>) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int {
        for (i in core.indices) core[i].compareTo(other.core[i]).takeIf { it != 0 }?.let { return it }
        if (pre.isEmpty() || other.pre.isEmpty()) return pre.isEmpty().compareTo(other.pre.isEmpty())
        for ((left, right) in pre.zip(other.pre)) {
            if (left == right) continue
            val a = left.all { it in '0'..'9' }; val b = right.all { it in '0'..'9' }
            return when {
                a && b -> if (left.length == right.length) left.compareTo(right) else left.length.compareTo(right.length)
                a != b -> if (a) -1 else 1
                else -> left.compareTo(right)
            }
        }
        return pre.size.compareTo(other.pre.size)
    }
    companion object {
        private val version = Regex("(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?(?:\\+[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*)?")
        fun parse(value: String?): SemVer? {
            val match = value?.let(version::matchEntire) ?: return null
            val core = (1..3).map { match.groupValues[it].toULongOrNull() ?: return null }
            val pre = match.groups[4]?.value?.split('.').orEmpty()
            if (pre.any { it.length > 1 && it.first() == '0' && it.all { c -> c in '0'..'9' } }) return null
            return SemVer(core, pre)
        }
    }
}

internal fun obsolete(version: String?, latest: SemVer?): Boolean =
    version == null || (latest != null && SemVer.parse(version)?.let { it < latest } == true)

internal fun humanBytes(value: Long?): String {
    if (value == null) return "—"
    if (value < 1024) return "$value B"
    var magnitude = value.toDouble()
    for (unit in listOf("KiB", "MiB", "GiB", "TiB")) {
        magnitude /= 1024
        if (magnitude < 1024 || unit == "TiB") return "%.1f %s".format(magnitude, unit)
    }
    return "—"
}
