/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.Category
import app.noir.core.Device
import app.noir.core.ReportMeta
import com.google.gson.JsonParser
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class CiTest {

    private val device = Device("PLK110", "device", "OnePlus 13", "dodge")
    private val meta = ReportMeta(tool = "NOIR 0.5.0", host = "macOS", android = "15")

    private fun app(
        pkg: String,
        score: Int,
        permissions: List<String> = listOf("INTERNET"),
        endpoints: List<String> = emptyList()
    ) = AppEntry(
        pkg = pkg,
        uid = "10001",
        isSystem = false,
        debuggable = true,
        installer = null,
        permissions = permissions,
        endpoints = endpoints,
        score = score,
        category = Category.TELEMETRY
    )

    @Test
    fun `sarif carries one result per app with a severity`() {
        val root = JsonParser.parseString(
            sarifReport(
                device,
                listOf(
                    app("com.example.high", 30, endpoints = listOf("https://track.example.com/report")),
                    app("com.example.low", 4)
                ),
                meta
            )
        ).asJsonObject

        assertEquals("2.1.0", root.get("version").asString)
        val run = root.getAsJsonArray("runs").single().asJsonObject
        val results = run.getAsJsonArray("results")
        assertEquals(2, results.size())
        assertEquals("error", results[0].asJsonObject.get("level").asString)
        assertEquals("note", results[1].asJsonObject.get("level").asString)
        assertEquals(
            "noir/leak-risk",
            results[0].asJsonObject.get("ruleId").asString
        )
        assertTrue(
            results[0].asJsonObject
                .getAsJsonArray("locations").single().asJsonObject
                .getAsJsonObject("physicalLocation")
                .getAsJsonObject("artifactLocation")
                .get("uri").asString
                .contains("com.example.high")
        )
    }

    @Test
    fun `junit fails only apps at or above the gate`() {
        val apps = listOf(
            app("com.example.high", 30, endpoints = listOf("https://track.example.com/report?a=1&b=2")),
            app("com.example.low", 4)
        )
        val gated = junitReport(device, apps, meta, failOnScore = 20)
        assertTrue(gated.contains("tests=\"2\" failures=\"1\""))
        assertTrue(gated.contains("score 30 is at or above 20"))
        assertTrue(gated.contains("&amp;b=2"))

        val open = junitReport(device, apps, meta)
        assertTrue(open.contains("tests=\"2\" failures=\"0\""))
    }
}
