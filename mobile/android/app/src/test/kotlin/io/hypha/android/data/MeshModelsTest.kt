package io.hypha.android.data

import org.junit.Assert.*
import org.junit.Test

class MeshModelsTest {
    @Test fun comparesPrereleasesAndLegacyNodesBySemVer() {
        val local = SemVer.parse("0.2.3-rc.2")!!
        val remote = SemVer.parse("0.2.3-rc.10+build")!!
        assertTrue(local < remote)
        assertTrue(remote < SemVer.parse("0.2.3")!!)
        assertEquals(0, SemVer.parse("0.2.3+a")!!.compareTo(SemVer.parse("0.2.3+b")!!))
        assertNull(SemVer.parse("0.2.3-01"))
        assertTrue(obsolete(null, remote))
        assertTrue(obsolete("0.2.3-rc.2", remote))
        assertFalse(obsolete("0.2.3-rc.10", remote))
    }
}
