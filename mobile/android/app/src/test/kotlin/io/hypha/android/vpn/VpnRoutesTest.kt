package io.hypha.android.vpn

import io.hypha.android.bridge.AndroidRouteSpec
import org.junit.Assert.assertEquals
import org.junit.Test

class VpnRoutesTest {
    @Test fun keepsMeshAndDnsRoutesAndAddsExitOnlyWhenRequested() {
        val initial = AndroidRouteSpec("10.66.0.7", 24u, 1280u, "100.100.100.100", "hypha", emptyList(), false)
        assertEquals(listOf("10.66.0.0" to 24, "100.100.100.100" to 32), routeEntries(initial))
        assertEquals(listOf("10.66.0.0" to 24, "100.100.100.100" to 32, "0.0.0.0" to 0),
            routeEntries(initial.copy(routes = listOf("0.0.0.0/0"), exitActive = true)))
    }

    @Test fun theDaemonAlwaysBypassesItsOwnVpn() {
        assertEquals(setOf("io.hypha.android", "example.mobile"), bypassPackages("io.hypha.android", setOf("example.mobile")))
    }
}
