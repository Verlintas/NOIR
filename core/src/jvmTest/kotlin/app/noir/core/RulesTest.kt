/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RulesTest {

    @Test
    fun `upload detection ignores query strings`() {
        assertTrue(Rules.isUpload("https://tracker.example.com/stats"))
        assertTrue(Rules.isUpload("https://tracker.example.com/logs"))
        assertTrue(Rules.isUpload("https://tracker.example.com/tracking"))
        assertTrue(Rules.isUpload("https://tracker.example.com/analytics"))
        assertFalse(Rules.isUpload("https://cdn.example.com/page?next=https://tracker.example/report"))
    }

    @Test
    fun `coarse location and legacy storage are sensitive`() {
        assertTrue("ACCESS_COARSE_LOCATION" in Rules.SENSITIVE)
        assertTrue("READ_EXTERNAL_STORAGE" in Rules.SENSITIVE)
        assertTrue("READ_MEDIA_AUDIO" in Rules.SENSITIVE)
    }

    @Test
    fun `websocket and coap are command channels`() {
        assertTrue(Rules.isCommand("wss://ws.example.com/socket"))
        assertTrue(Rules.isCommand("coaps://coap.example.com/rd"))
        assertTrue(Rules.isCommand("https://api.example.com/command/run"))
        assertFalse(Rules.isCommand("https://api.example.com/config"))
    }

    @Test
    fun `breakdown sums to the score`() {
        val permissions = listOf("INTERNET", "READ_SMS", "QUERY_ALL_PACKAGES")
        val endpoints = listOf("https://track.example.com/collect", "wss://ws.example.com/socket")
        val score = Rules.score(permissions, endpoints, isSystem = true, debuggable = true)
        val parts = Rules.breakdown(permissions, endpoints, isSystem = true, debuggable = true)
        assertEquals(score, parts.values.sum())
        assertEquals(2, parts["query_all_packages"])
        assertEquals(2, parts["command_endpoints"])
        assertEquals(3, parts["upload_endpoints"])
    }
}
