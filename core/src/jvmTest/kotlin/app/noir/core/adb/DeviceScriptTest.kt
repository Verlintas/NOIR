/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core.adb

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DeviceScriptTest {

    @Test
    fun `streams dex without a scratch file`() {
        val script = DeviceScan.deviceScript(limit = 1_000)
        assertTrue(script.contains("unzip -p"))
        assertTrue(script.contains("strings"))
        assertTrue(script.contains("LIMIT=1000"))
        assertTrue(script.contains("awk -v limit="))
        assertFalse(script.contains("TMP="), "the 100+ MB scratch file must be gone")
    }

    @Test
    fun `distinguishes resource only apks from unreadable ones`() {
        val script = DeviceScan.deviceScript(limit = 1_000)
        assertTrue(script.contains("unzip -l"))
        assertTrue(script.contains("UNREADABLE"))
        assertTrue(script.contains("classes[0-9]*\\.dex"))
    }
}
