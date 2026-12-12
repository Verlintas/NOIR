/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core.apk

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ApkScanTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = Files.createTempDirectory("noir-apkscan-test").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun apk(name: String, entries: Map<String, ByteArray>): File {
        val file = File(dir, name)
        ZipOutputStream(file.outputStream()).use { zip ->
            entries.forEach { (entryName, bytes) ->
                val entry = ZipEntry(entryName)
                entry.size = bytes.size.toLong()
                zip.putNextEntry(entry)
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    @Test
    fun `resource only apk has no urls and is not a failure`() {
        val file = apk(
            "resources.apk",
            mapOf("res/layout/main.xml" to "<TextView/>".toByteArray())
        )
        assertEquals(emptyList(), ApkScan.urls(file))
    }

    @Test
    fun `caps urls at the requested limit`() {
        val body = (1..5).joinToString("\n") { "https://tracker$it.example.com/p?id=$it" }
        val file = apk("classes.apk", mapOf("classes.dex" to body.toByteArray()))
        val urls = ApkScan.urls(file, limit = 3)
        assertEquals(3, urls.size)
        assertTrue(urls.all { it.startsWith("https://tracker") })
    }

    @Test
    fun `scans resources and native libraries`() {
        val file = apk(
            "rich.apk",
            mapOf(
                "resources.arsc" to "http://zzhc.vnet.cn/".toByteArray(),
                "assets/config.json" to "{\"api\":\"https://assets.example.com/v1\"}".toByteArray(),
                "lib/arm64-v8a/libnative.so" to "https://native.example.com/collect".toByteArray()
            )
        )
        val urls = ApkScan.urls(file).toSet()
        assertTrue(urls.contains("http://zzhc.vnet.cn/"))
        assertTrue(urls.contains("https://assets.example.com/v1"))
        assertTrue(urls.contains("https://native.example.com/collect"))
    }

    @Test
    fun `extracts websocket and coap schemes`() {
        val body = "wss://ws.example.com/socket\ncoaps://coap.example.com/rd"
        val file = apk("schemes.apk", mapOf("classes.dex" to body.toByteArray()))
        val urls = ApkScan.urls(file).toSet()
        assertTrue(urls.contains("wss://ws.example.com/socket"))
        assertTrue(urls.contains("coaps://coap.example.com/rd"))
    }

    @Test
    fun `default limit matches the device side`() {
        assertEquals(1_000, ApkScan.URL_LIMIT)
    }
}
