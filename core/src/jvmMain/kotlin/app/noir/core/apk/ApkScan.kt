/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core.apk

import java.io.File
import java.util.zip.ZipFile

/** Static string extraction from an APK, without unpacking it to disk. */
object ApkScan {

    /**
     * One URL cap for both paths. The device-side script and the host pull
     * fallback must agree, otherwise the same APK reports different results
     * depending on whether `unzip`/`strings` exist on the phone.
     */
    const val URL_LIMIT = 1_000

    /** Longest printable run treated as a candidate URL. */
    private const val MAX_STRING = 2_048

    private val URL = Regex(
        "(?:https?|wss?|coaps?|ftp)://[A-Za-z0-9._~:/?#@!&()*+,;=%-]{4,$MAX_STRING}"
    )

    private val SCHEME_START = setOf('h', 'w', 'c', 'f')

    /**
     * Not just `classes*.dex`: URLs also live in `resources.arsc` (compiled
     * `strings.xml`), `assets/`, `res/raw/` and native libraries. The 0.7.0
     * report missed `http://zzhc.vnet.cn/` because it was only in resources.
     */
    private fun interesting(name: String): Boolean =
        (name.startsWith("classes") && name.endsWith(".dex")) ||
            name == "resources.arsc" ||
            name.startsWith("assets/") ||
            name.startsWith("res/raw/") ||
            (name.startsWith("lib/") && name.endsWith(".so"))

    fun urls(apk: File, limit: Int = URL_LIMIT): List<String> {
        val out = LinkedHashSet<String>()
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements() && out.size < limit) {
                val entry = entries.nextElement()
                if (entry.isDirectory || !interesting(entry.name)) continue
                if (entry.size <= 0 || entry.size > 64L * 1024 * 1024) continue
                try {
                    val bytes = zip.getInputStream(entry).use { it.readBytes() }
                    scan(bytes, out, limit)
                } catch (_: Exception) {
                    // Keep URLs already extracted from earlier entries.
                }
            }
        }
        return out.toList()
    }

    private fun scan(bytes: ByteArray, out: MutableSet<String>, limit: Int) {
        var i = 0
        val n = bytes.size
        while (i < n - 8 && out.size < limit) {
            val c = bytes[i].toInt() and 0xFF
            if (c.toChar() in SCHEME_START) {
                var j = i
                while (j < n && j - i < MAX_STRING + 8) {
                    val b = bytes[j].toInt() and 0xFF
                    if (b <= 32 || b >= 127) break
                    j++
                }
                if (j - i > 8) {
                    val s = String(bytes, i, j - i, Charsets.US_ASCII)
                    if (s.contains("://")) {
                        URL.find(s)?.value?.let { out.add(it) }
                    }
                }
                i = if (j > i) j else i + 1
            } else {
                i++
            }
        }
    }
}
