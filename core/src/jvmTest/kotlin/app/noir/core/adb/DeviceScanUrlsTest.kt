/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core.adb

import app.noir.core.platform.Platform
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class DeviceScanUrlsTest {

    @Test
    fun `scans multiple apks across workers and keeps resource-only apks clean`() {
        if (Platform.isWindows) return
        val root = Files.createTempDirectory("noir-urls-test").toFile()
        try {
            val fakeRoot = File(root, "fake").apply { mkdirs() }
            val a = apk(root, "a.apk", listOf("https://a.example.com/1", "https://a.example.com/2"))
            val b = apk(root, "b.apk", listOf("https://b.example.com/1"))
            val res = apk(root, "resources.apk", emptyList())
            val adb = File(root, "adb").apply {
                writeText(fakeAdb(fakeRoot.absolutePath))
                setExecutable(true)
            }

            val progress = AtomicInteger(0)
            val scan = DeviceScan.urls(
                Adb(adb.absolutePath),
                "serial",
                listOf(
                    PackagePath("com.example.a", a.absolutePath),
                    PackagePath("com.example.b", b.absolutePath),
                    PackagePath("com.example.res", res.absolutePath)
                ),
                File(root, "work")
            ) { done, _ -> progress.set(done) }

            assertEquals(
                setOf("https://a.example.com/1", "https://a.example.com/2"),
                scan.urls.getValue("com.example.a").toSet()
            )
            assertEquals(setOf("https://b.example.com/1"), scan.urls.getValue("com.example.b").toSet())
            assertEquals(emptyList(), scan.urls.getValue("com.example.res"))
            assertTrue(scan.failed.isEmpty(), "unexpected failures: ${scan.failed}")
            assertEquals(3, progress.get())
        } finally {
            root.deleteRecursively()
        }
    }

    private fun apk(dir: File, name: String, urls: List<String>): File {
        val file = File(dir, name)
        ZipOutputStream(file.outputStream()).use { zip ->
            if (urls.isEmpty()) {
                val entry = ZipEntry("res/xml/foo.xml")
                val bytes = "<x/>".toByteArray()
                entry.size = bytes.size.toLong()
                zip.putNextEntry(entry)
                zip.write(bytes)
                zip.closeEntry()
            } else {
                val bytes = urls.joinToString("\n").toByteArray()
                val entry = ZipEntry("classes.dex")
                entry.size = bytes.size.toLong()
                zip.putNextEntry(entry)
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return file
    }

    /**
     * A tiny adb stand-in: maps `/data/local/tmp/` to a local directory and
     * runs shell commands on the host. `pm path` is intentionally absent, so
     * the script falls back to the path in the target list.
     */
    private fun fakeAdb(fakeRoot: String): String = """
        #!/bin/sh
        OP="${'$'}3"
        shift 3
        case "${'$'}OP" in
          shell)
            CMD="${'$'}1"
            case "${'$'}CMD" in
              *pkill*) exit 0 ;;
            esac
            MAPPED=${'$'}(printf '%s' "${'$'}CMD" | sed "s#/data/local/tmp/#$fakeRoot/#g")
            sh -c "${'$'}MAPPED"
            ;;
          push)
            SRC="${'$'}1"; DST="${'$'}2"; DST="${'$'}{DST#/data/local/tmp/}"
            mkdir -p "$fakeRoot/${'$'}(dirname "${'$'}DST")"
            cp "${'$'}SRC" "$fakeRoot/${'$'}DST"
            ;;
          pull)
            SRC="${'$'}1"; DST="${'$'}2"; SRC="${'$'}{SRC#/data/local/tmp/}"
            cp "$fakeRoot/${'$'}SRC" "${'$'}DST"
            ;;
        esac
    """.trimIndent() + "\n"
}
