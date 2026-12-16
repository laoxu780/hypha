package io.hypha.android.vpn

import io.hypha.android.bridge.AndroidRouteSpec

internal fun routeEntries(spec: AndroidRouteSpec): List<Pair<String, Int>> = buildList {
    add(networkAddress(spec.virtualIp, spec.prefixLen.toInt()) to spec.prefixLen.toInt())
    add(spec.dnsServer to 32)
    for (cidr in spec.routes) {
        val parts = cidr.split('/', limit = 2)
        add(parts[0] to parts[1].toInt())
    }
}.distinct()

internal fun bypassPackages(ownPackage: String, configured: Set<String>): Set<String> =
    configured + ownPackage

private fun networkAddress(ip: String, prefix: Int): String {
    val octets = ip.split('.').map { it.toUInt() }
    require(octets.size == 4 && octets.all { it <= 255u } && prefix in 0..32)
    val raw = octets.fold(0u) { value, octet -> (value shl 8) or octet }
    val network = if (prefix == 0) 0u else raw and (UInt.MAX_VALUE shl (32 - prefix))
    return (3 downTo 0).joinToString(".") { ((network shr (8 * it)) and 255u).toString() }
}
