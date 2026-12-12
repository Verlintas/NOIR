/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import com.google.gson.JsonParser
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PolicyTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = Files.createTempDirectory("noir-policy-test").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun app(
        pkg: String,
        score: Int,
        permissions: List<String> = listOf("INTERNET"),
        endpoints: List<String> = emptyList()
    ) = ReportApp(
        pkg = pkg,
        score = score,
        category = "遥测/统计",
        permissions = permissions,
        endpoints = endpoints,
        categoryKey = "TELEMETRY"
    )

    private fun snapshot(apps: Map<String, ReportApp>) = ReportSnapshot(
        path = "report.json",
        device = "OnePlus 13 (PLK110)",
        tool = "NOIR test",
        generated = "2026-12-12T00:00:00Z",
        apps = apps
    )

    @Test
    fun `a fresh policy accepts the same report`() {
        val report = snapshot(
            mapOf(
                "com.example.a" to app(
                    "com.example.a",
                    18,
                    listOf("INTERNET", "READ_CONTACTS"),
                    listOf("https://track.example.com/v1")
                )
            )
        )
        val policy = buildPolicy(report, PolicyRules())
        assertEquals(1, policy.apps.size)
        assertEquals("TELEMETRY", policy.apps.getValue("com.example.a").category)

        val diff = checkPolicy(policy, report)
        assertTrue(diff.ok)
        assertTrue(diff.violations.isEmpty())
    }

    @Test
    fun `new permission endpoint and score are violations`() {
        val baseline = snapshot(
            mapOf(
                "com.example.a" to app(
                    "com.example.a",
                    12,
                    listOf("INTERNET"),
                    listOf("https://api.example.com/v1")
                )
            )
        )
        val policy = buildPolicy(baseline, PolicyRules())
        val current = snapshot(
            mapOf(
                "com.example.a" to app(
                    "com.example.a",
                    26,
                    listOf("INTERNET", "READ_SMS"),
                    listOf("https://api.example.com/v1", "https://track.example.com/collect")
                )
            )
        )

        val diff = checkPolicy(policy, current)
        assertFalse(diff.ok)
        assertEquals(
            setOf("permission", "endpoint", "score"),
            diff.violations.map { it.kind }.toSet()
        )
        assertEquals(1, diff.changed.size)
        assertEquals(listOf("READ_SMS"), diff.changed.single().addedPermissions)
        assertTrue(diff.changed.single().newUploadHosts.contains("track.example.com"))
    }

    @Test
    fun `new app is a violation only at or above the threshold`() {
        val baseline = snapshot(mapOf("com.example.a" to app("com.example.a", 12)))
        val policy = buildPolicy(baseline, PolicyRules(newAppScore = 20))

        val below = checkPolicy(
            policy,
            snapshot(
                mapOf(
                    "com.example.a" to app("com.example.a", 12),
                    "com.example.low" to app("com.example.low", 10)
                )
            )
        )
        assertTrue(below.ok)
        assertEquals(listOf("com.example.low"), below.added.map { it.pkg })

        val above = checkPolicy(
            policy,
            snapshot(
                mapOf(
                    "com.example.a" to app("com.example.a", 12),
                    "com.example.high" to app("com.example.high", 30)
                )
            )
        )
        assertFalse(above.ok)
        assertEquals("new-app", above.violations.single().kind)
    }

    @Test
    fun `forbidden permissions and hosts fail even when unchanged`() {
        val report = snapshot(
            mapOf(
                "com.example.a" to app(
                    "com.example.a",
                    18,
                    listOf("INTERNET", "READ_SMS"),
                    listOf("https://ads.doubleclick.net/collect")
                )
            )
        )
        val policy = buildPolicy(
            report,
            PolicyRules(
                forbidPermissions = listOf("READ_SMS"),
                forbidHosts = listOf("*.doubleclick.net")
            )
        )
        val diff = checkPolicy(policy, report)
        assertFalse(diff.ok)
        assertEquals(
            setOf("forbidden-permission", "forbidden-host"),
            diff.violations.map { it.kind }.toSet()
        )
    }

    @Test
    fun `max score and removed apps are reported`() {
        val policy = buildPolicy(
            snapshot(mapOf("com.example.a" to app("com.example.a", 12))),
            PolicyRules(maxScore = 40)
        )
        val diff = checkPolicy(
            policy,
            snapshot(mapOf("com.example.b" to app("com.example.b", 55)))
        )
        assertFalse(diff.ok)
        assertEquals(listOf("com.example.a"), diff.removed)
        assertTrue(diff.violations.any { it.kind == "max-score" })
        assertTrue(diff.violations.any { it.kind == "new-app" })
    }

    @Test
    fun `policy file round trips`() {
        val policy = buildPolicy(
            snapshot(
                mapOf(
                    "com.example.a" to app(
                        "com.example.a",
                        12,
                        listOf("INTERNET"),
                        listOf("https://api.example.com/v1")
                    )
                )
            ),
            PolicyRules(
                forbidPermissions = listOf("READ_SMS"),
                forbidHosts = listOf("*.ads.example")
            )
        )
        val file = File(dir, POLICY_FILE)
        writePolicy(file, policy)

        val loaded = readPolicy(file)
        assertEquals(policy.apps, loaded.apps)
        assertEquals(policy.rules, loaded.rules)
        assertEquals(policy.generatedAt, loaded.generatedAt)
    }

    @Test
    fun `json output is machine readable`() {
        val policy = buildPolicy(
            snapshot(mapOf("com.example.a" to app("com.example.a", 12))),
            PolicyRules()
        )
        val diff = checkPolicy(policy, snapshot(mapOf("com.example.a" to app("com.example.a", 30))))
        val root = JsonParser.parseString(
            renderPolicyCheckJson("noir.policy.json", "report.json", diff)
        ).asJsonObject
        assertFalse(root.get("ok").asBoolean)
        assertEquals(1, root.getAsJsonArray("violations").size())
        assertEquals(1, root.getAsJsonArray("changed").size())
    }

    @Test
    fun `host matching handles exact and wildcard suffixes`() {
        assertTrue(hostMatches("example.com", "example.com"))
        assertTrue(hostMatches("*.example.com", "ads.example.com"))
        assertTrue(hostMatches(".example.com", "example.com"))
        assertTrue(hostMatches("https://example.com/path", "example.com"))
        assertFalse(hostMatches("example.com", "notexample.com"))
        assertFalse(hostMatches("", "example.com"))
    }
}
