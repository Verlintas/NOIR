/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.Category
import app.noir.core.Rules
import com.google.gson.JsonParser
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class SimulateTest {

    private fun app(
        pkg: String = "com.example.a",
        permissions: List<String> = listOf("READ_SMS", "CAMERA", "QUERY_ALL_PACKAGES"),
        endpoints: List<String> = listOf(
            "https://track.example.com/collect",
            "https://push.example.com/register"
        )
    ): AppEntry {
        val score = Rules.score(permissions, endpoints, isSystem = false, debuggable = false)
        return AppEntry(
            pkg = pkg,
            uid = "10001",
            isSystem = false,
            debuggable = false,
            installer = null,
            permissions = permissions,
            endpoints = endpoints,
            score = score,
            category = Category.TELEMETRY
        )
    }

    @Test
    fun `separates tracker reduction from functional hosts`() {
        val entry = app()
        val sim = simulate(listOf(entry), top = 15)

        val simulated = sim.apps.single()
        assertEquals(entry.score, simulated.app.score)
        assertEquals(0, simulated.afterBoth)
        assertEquals(entry.score, simulated.reduction)
        assertEquals(listOf("track.example.com"), simulated.trackerHosts)
        assertEquals(listOf("push.example.com"), simulated.functionalHosts)
        assertTrue(simulated.consequences.contains("短信验证码"))
        assertTrue(simulated.consequences.contains("拍照/扫码"))
        assertEquals(3, sim.revocations)
        assertEquals(listOf("track.example.com"), sim.trackerHosts)
        assertEquals(listOf("push.example.com"), sim.functionalHosts)
    }

    @Test
    fun `top limits what is shown but not what is scanned`() {
        val sim = simulate(
            listOf(
                app("com.example.a", listOf("READ_SMS"), emptyList()),
                app("com.example.b", listOf("CAMERA"), emptyList())
            ),
            top = 1
        )
        assertEquals(2, sim.scanned)
        assertEquals(1, sim.apps.size)
    }

    @Test
    fun `min score filters the simulation`() {
        val sim = simulate(
            listOf(
                app("com.example.low", listOf("READ_SMS"), emptyList()),
                app("com.example.high", listOf("READ_SMS", "CAMERA"), emptyList())
            ),
            top = null,
            minScore = 2
        )
        assertEquals(1, sim.scanned)
        assertEquals("com.example.high", sim.apps.single().app.pkg)
    }

    @Test
    fun `text and json render the same reduction`() {
        val sim = simulate(listOf(app()), top = 15)
        val text = renderSimulation("report.json", sim)
        assertTrue(text.contains("NOIR plan --simulate"))
        assertTrue(text.contains("track.example.com"))
        assertTrue(text.contains("push.example.com"))
        assertTrue(text.contains("may break"))

        val root = JsonParser.parseString(renderSimulationJson("report.json", sim)).asJsonObject
        assertEquals(sim.totalBefore, root.get("totalBefore").asInt)
        assertEquals(sim.totalAfter, root.get("totalAfter").asInt)
        assertEquals(sim.reduction, root.get("reduction").asInt)
        assertEquals(1, root.getAsJsonArray("apps").size())
    }
}
