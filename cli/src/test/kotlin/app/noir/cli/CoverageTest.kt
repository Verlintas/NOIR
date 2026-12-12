/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.Device
import app.noir.core.ReportMeta
import app.noir.core.adb.Adb
import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

class CoverageTest {

    @Test
    fun `coverage names every skip reason and failed package`() {
        val result = ScanResult(
            device = Device("PLK110", "device", "OnePlus 13", "dodge"),
            apps = emptyList(),
            outDir = File("/tmp"),
            android = "10",
            installed = 361,
            paths = emptyMap(),
            meta = ReportMeta(tool = "NOIR test", generatedAt = "2026-12-12T00:00:00Z"),
            adb = Adb("adb"),
            candidates = 226,
            skippedNoInternet = 80,
            skippedNoSensitive = 40,
            skippedNoPath = 10,
            skippedIgnored = 5,
            skippedOnly = 0,
            skippedSystem = 0,
            failedPackages = setOf("com.example.fail"),
            skippedPackages = mapOf("no APK path" to listOf("com.example.nopath")),
            unparsedPackages = setOf("com.example.unparsed")
        )

        val text = coverageText(result)
        assertTrue(text.contains("packages on device: 361"))
        assertTrue(text.contains("candidates (INTERNET + sensitive + APK path): 226"))
        assertTrue(text.contains("no APK path: 10"))
        assertTrue(text.contains("ignored by rules: 5"))
        assertTrue(text.contains("com.example.fail"))
        assertTrue(text.contains("com.example.nopath"))
        assertTrue(text.contains("com.example.unparsed"))
    }
}
