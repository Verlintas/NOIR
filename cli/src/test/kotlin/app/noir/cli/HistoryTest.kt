/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.Device
import app.noir.core.ReportMeta
import com.google.gson.JsonParser
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class HistoryTest {

    private lateinit var home: File

    @BeforeTest
    fun setUp() {
        home = Files.createTempDirectory("noir-history-test").toFile()
        System.setProperty("noir.home", home.path)
    }

    @AfterTest
    fun tearDown() {
        System.clearProperty("noir.home")
        home.deleteRecursively()
    }

    private fun app(
        pkg: String,
        score: Int,
        permissions: List<String> = listOf("INTERNET"),
        endpoints: List<String> = emptyList()
    ) = AppEntry(
        pkg = pkg,
        uid = "10001",
        isSystem = false,
        debuggable = false,
        installer = null,
        permissions = permissions,
        endpoints = endpoints,
        score = score
    )

    private fun scan(generatedAt: String, apps: List<AppEntry>) {
        recordHistory(
            Device("PLK110", "device", "OnePlus 13", "dodge"),
            apps,
            ReportMeta(tool = "NOIR test", android = "15", generatedAt = generatedAt)
        )
    }

    @Test
    fun `records metrics and returns newest first`() {
        scan("2026-12-01T10:00:00Z", listOf(app("com.example.a", 12)))
        scan(
            "2026-12-02T10:00:00Z",
            listOf(
                app("com.example.a", 12),
                app(
                    "com.example.b",
                    28,
                    permissions = listOf("INTERNET", "READ_SMS"),
                    endpoints = listOf("https://track.example.com/report")
                )
            )
        )

        val entries = loadHistory()
        assertEquals(2, entries.size)
        assertEquals("2026-12-02T10:00:00Z", entries[0].generatedAt)
        assertEquals(2, entries[0].apps)
        assertEquals(1, entries[0].high)
        assertEquals(1, entries[0].uploads)
        assertEquals(40, entries[0].score)
        assertEquals(12, entries[1].score)
    }

    @Test
    fun `renders what changed since the previous scan`() {
        scan("2026-12-01T10:00:00Z", listOf(app("com.example.a", 12)))
        scan(
            "2026-12-02T10:00:00Z",
            listOf(
                app(
                    "com.example.a",
                    18,
                    permissions = listOf("INTERNET", "READ_SMS"),
                    endpoints = listOf("https://track.example.com/report")
                ),
                app("com.example.new", 9)
            )
        )

        val text = renderHistory(loadHistory())
        assertTrue(text.contains("NOIR history"))
        assertTrue(text.contains("since previous"))
        assertTrue(text.contains("+ permission READ_SMS"))
        assertTrue(text.contains("+ endpoint https://track.example.com/report"))
        assertTrue(text.contains("new upload hosts"))
        assertTrue(text.contains("com.example.new"))
    }

    @Test
    fun `json output is machine readable and empty history is valid`() {
        scan("2026-12-01T10:00:00Z", listOf(app("com.example.a", 12)))
        scan("2026-12-02T10:00:00Z", listOf(app("com.example.a", 18)))

        val root = JsonParser.parseString(renderHistoryJson(loadHistory())).asJsonObject
        assertEquals(2, root.getAsJsonArray("scans").size())
        assertTrue(root.get("since").isJsonObject)
        assertEquals(0, JsonParser.parseString(renderHistoryJson(emptyList())).asJsonObject
            .getAsJsonArray("scans").size())
    }

    @Test
    fun `filters by serial and clears snapshots`() {
        scan("2026-12-01T10:00:00Z", listOf(app("com.example.a", 12)))
        assertEquals(1, loadHistory("PLK110").size)
        assertEquals(0, loadHistory("OTHER").size)
        assertEquals(1, clearHistory())
        assertTrue(loadHistory().isEmpty())
    }
}
