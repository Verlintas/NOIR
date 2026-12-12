package app.noir.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ExposureTest {

    private fun app(perms: List<String>, endpoints: List<String>) = AppEntry(
        pkg = "com.example",
        uid = "1",
        isSystem = false,
        debuggable = false,
        installer = null,
        permissions = perms,
        endpoints = endpoints,
        score = 0
    )

    @Test
    fun `permissions map to data categories`() {
        val types = Exposure.dataTypes(
            listOf("ACCESS_FINE_LOCATION", "READ_CONTACTS", "RECORD_AUDIO", "QUERY_ALL_PACKAGES")
        )
        assertEquals(
            setOf(DataType.LOCATION, DataType.CONTACTS, DataType.MIC, DataType.APPS),
            types
        )
    }

    @Test
    fun `capability alone is not a leak`() {
        val entry = app(listOf("ACCESS_FINE_LOCATION"), listOf("https://api.example.com/config"))
        assertTrue(entry.leaks.isEmpty())
    }

    @Test
    fun `declared data types and upload hosts stay separate`() {
        val entry = app(
            listOf("ACCESS_FINE_LOCATION", "READ_CONTACTS"),
            listOf("https://a.example.com/upload", "https://b.example.com/collect")
        )
        // No static analysis can prove which data type reaches which host.
        assertTrue(entry.leaks.isEmpty())
        assertEquals(setOf(DataType.LOCATION, DataType.CONTACTS), entry.dataTypes)
        assertEquals(listOf("a.example.com", "b.example.com"), Exposure.uploadHosts(entry))
    }

    @Test
    fun `tracker hosts count as upload endpoints even on api paths`() {
        val entry = app(listOf("READ_SMS"), listOf("https://track.example.com/v1/config"))
        assertEquals(1, entry.uploadEndpoints.size)
        assertEquals(listOf("track.example.com"), Exposure.uploadHosts(entry))
    }

    @Test
    fun `host extraction strips scheme path and port`() {
        assertEquals(
            "tracking.example.com",
            Exposure.hostOf("https://tracking.example.com:8443/collect?x=1")
        )
    }

    @Test
    fun `host extraction strips userinfo and query strings`() {
        assertEquals(
            "tracker.example",
            Exposure.hostOf("https://user:pass@tracker.example/upload")
        )
        assertEquals(
            "good.example",
            Exposure.hostOf("https://good.example?next=https://tracker.example/report")
        )
    }
}
