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

class UrlsTest {

    @Test
    fun `drops templates loopback private ips and documentation hosts`() {
        val input = listOf(
            "https://api.example.com/v1",
            "http://localhost:8080/x",
            "http://127.0.0.1:1738",
            "http://192.168.9.104:8080/",
            "https://%s/*",
            "https://play.google.com/store/apps/details?id=%s",
            "http://schemas.android.com/apk/lib/com.google.android.gms.plus",
            "https://github.com/grpc/grpc-java/issues/1767",
            "http://mathematicsmargin-top:eventually",
            "http://Descriptionrelatively",
            "http://s;text-align:centerfont-weight:",
            "http://www.w3.org/shortcut"
        )
        assertEquals(listOf("https://api.example.com/v1"), Urls.sanitize(input))
    }

    @Test
    fun `keeps real carrier and SDK endpoints`() {
        assertFalse(Urls.isNoise("http://zzhc.vnet.cn/"))
        assertFalse(Urls.isNoise("https://msg.umengcloud.com/register"))
        assertFalse(Urls.isNoise("https://log.tpns.tencent.com/report"))
        assertTrue(Urls.isNoise("http://10.1.2.3/config"))
        assertTrue(Urls.isNoise("https://assets.internal/x"))
    }
}
