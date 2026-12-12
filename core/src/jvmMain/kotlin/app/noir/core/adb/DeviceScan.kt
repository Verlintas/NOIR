/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core.adb

import app.noir.core.apk.ApkScan
import app.noir.core.apk.ManifestAnalyzer
import app.noir.core.apk.ManifestFacts
import java.io.File
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

data class PackagePath(val pkg: String, val path: String)

/** Successful URL scans plus packages whose extraction failed and must not be cached. */
data class UrlScan(
    val urls: Map<String, List<String>>,
    val failed: Set<String> = emptySet()
)

/**
 * Collects URL strings from every installed APK.
 *
 * The fast path runs entirely on the device (unzip + strings), so only a few KB
 * cross the USB link. Progress is streamed per package: the shell script prints
 * one marker after each APK, which lets the CLI redraw its bar for every app
 * instead of every batch.
 *
 * Large devices are split across a few `adb shell` workers. Each worker reads
 * its own target list, so no scratch file is written on the phone: the dex is
 * decompressed once and streamed through `strings | grep | awk`. This keeps a
 * 166 MB APK from turning into a 155 MB write + read on `/data/local/tmp`.
 *
 * If the device's `unzip` cannot read an APK at all, the script reports it and
 * the host pulls that file and parses it locally.
 */
object DeviceScan {

    private const val FALLBACK = "F "
    private const val RESULT = "R "
    private const val PROGRESS = "P "

    /** Device-side scans per run. Four keeps adbd and the phone CPU busy without starving the UI. */
    private const val WORKERS = 4

    /** Pull fallback concurrency; USB handles a few parallel pulls well. */
    private const val PULL_WORKERS = 3

    private val SAFE_PACKAGE = Regex("^[A-Za-z0-9_.]+$")

    fun packagePaths(adb: Adb, serial: String): Map<String, String> {
        // `pm list packages -f` is the fast path. Some OEM builds return no
        // paths or reject -f entirely; fall back to names + `pm path <pkg>`.
        val combined = LinkedHashMap<String, String>()
        listOf("pm list packages -f", "cmd package list packages -f").forEach { command ->
            if (combined.isNotEmpty()) return@forEach
            combined.putAll(parsePackagePaths(adb.shell(serial, command, timeoutSec = 120).output))
        }
        if (combined.isNotEmpty()) return combined

        val names = LinkedHashSet<String>()
        listOf("pm list packages", "cmd package list packages", "pm list packages --user 0").forEach { command ->
            if (names.isNotEmpty()) return@forEach
            names += adb.shell(serial, command, timeoutSec = 120).output
                .lineSequence()
                .map { it.trim().removePrefix("package:").trim() }
                .filter { SAFE_PACKAGE.matches(it) }
        }
        if (names.isEmpty()) return combined

        // OEM builds that reject `pm list packages -f` still answer `pm path`.
        // Resolve a few at a time: hundreds of sequential shell round-trips are
        // the difference between seconds and minutes on a real device.
        val pool = Executors.newFixedThreadPool(minOf(WORKERS, names.size))
        try {
            val futures = names.map { pkg ->
                pool.submit<Pair<String, String>?> {
                    val path = adb.shell(serial, "pm path $pkg", timeoutSec = 30).output
                        .lineSequence()
                        .map { it.trim() }
                        .firstOrNull { it.startsWith("package:") }
                        ?.removePrefix("package:")
                        ?.trim()
                        ?.takeIf { it.isNotEmpty() }
                    if (path == null) null else pkg to path
                }
            }
            futures.forEach { future ->
                runCatching { future.get() }.getOrNull()?.let { (pkg, path) ->
                    synchronized(combined) { combined[pkg] = path }
                }
            }
        } finally {
            pool.shutdownNow()
        }
        return combined
    }

    /** Package names installed for the current user; filters stale dumpsys entries. */
    fun packageNames(adb: Adb, serial: String): Set<String> =
        adb.shell(serial, "pm list packages", timeoutSec = 120).output
            .lineSequence()
            .map { it.trim().removePrefix("package:").trim() }
            .filter { SAFE_PACKAGE.matches(it) }
            .toSet()

    internal fun parsePackagePaths(output: String): Map<String, String> {
        val map = LinkedHashMap<String, String>()
        output.lineSequence().forEach { line ->
            if (!line.startsWith("package:")) return@forEach
            val body = line.removePrefix("package:")
            val idx = body.lastIndexOf('=')
            if (idx <= 0) return@forEach
            val path = body.substring(0, idx).trim()
            val pkg = body.substring(idx + 1).trim()
            if (pkg.isNotEmpty() && path.isNotEmpty()) map[pkg] = path
        }
        return map
    }

    /**
     * Reads `AndroidManifest.xml` from the installed APKs without pulling them.
     * The full `dumpsys package` omits `requested permissions` for most
     * packages, and per-package dumpsys is extremely slow on older devices.
     * The manifest is small, so this is a handful of KB per app.
     */
    fun manifests(
        adb: Adb,
        serial: String,
        paths: Map<String, String>,
        onProgress: (Int, Int) -> Unit = { _, _ -> }
    ): Map<String, ManifestFacts> {
        if (paths.isEmpty()) return emptyMap()
        if (adb.shell(serial, "command -v base64", timeoutSec = 10).output.isBlank()) {
            return emptyMap()
        }
        val result = ConcurrentHashMap<String, ManifestFacts>()
        val done = AtomicInteger(0)
        val total = paths.size
        val progressLock = Any()
        val pool = Executors.newFixedThreadPool(minOf(6, total))
        try {
            val futures = paths.entries.map { (pkg, path) ->
                pool.submit {
                    try {
                        val quoted = path.replace("'", "'\\''")
                        val out = adb.shell(
                            serial,
                            "unzip -p '$quoted' AndroidManifest.xml 2>/dev/null | base64",
                            timeoutSec = 30
                        )
                        if (out.ok && out.output.isNotBlank()) {
                            val bytes = Base64.getMimeDecoder().decode(out.output.trim())
                            ManifestAnalyzer.analyzeBytes(bytes)?.let { result[pkg] = it }
                        }
                    } catch (_: Exception) {
                        // A missing or unreadable manifest is not fatal.
                    } finally {
                        synchronized(progressLock) { onProgress(done.incrementAndGet(), total) }
                    }
                }
            }
            futures.forEach { runCatching { it.get() } }
        } finally {
            pool.shutdownNow()
        }
        return result
    }

    fun hasDeviceTools(adb: Adb, serial: String): Boolean {
        val out = adb.shell(serial, "command -v unzip; command -v strings; command -v awk", timeoutSec = 30).output
        return out.contains("unzip") && out.contains("strings") && out.contains("awk")
    }

    fun urls(
        adb: Adb,
        serial: String,
        targets: List<PackagePath>,
        workDir: File,
        onProgress: (Int, Int) -> Unit = { _, _ -> }
    ): UrlScan {
        if (targets.isEmpty()) return UrlScan(emptyMap())
        workDir.mkdirs()

        // A killed console or Ctrl+C can leave the previous device-side script
        // (and its adb child) running. Reap it before starting, otherwise the
        // new scan competes with an orphan for CPU and leaves temp files behind.
        runCatching {
            adb.shell(
                serial,
                "pkill -f '/data/local/tmp/noir-' 2>/dev/null; " +
                    "rm -rf /data/local/tmp/noir-* 2>/dev/null; true",
                timeoutSec = 15
            )
        }

        if (!hasDeviceTools(adb, serial)) {
            return urlsByPulling(adb, serial, targets, workDir, onProgress)
        }

        val result = ConcurrentHashMap<String, List<String>>()
        val processed = ConcurrentHashMap.newKeySet<String>()
        val failed = ConcurrentHashMap.newKeySet<String>()
        val pendingFallback = ConcurrentLinkedQueue<String>()
        val done = AtomicInteger(0)
        val total = targets.size
        val progressLock = Any()

        // Keep remote paths unique: two scans on the same device must not
        // overwrite each other's script or target lists.
        val remoteId = "noir-${System.nanoTime()}"
        val remoteDir = "/data/local/tmp/$remoteId"
        val remoteScript = "$remoteDir/scan.sh"
        fun cleanRemote() {
            runCatching { adb.shell(serial, "rm -rf $remoteDir", timeoutSec = 15) }
        }

        val script = File(workDir, "scan.sh").apply {
            writeText(deviceScript(ApkScan.URL_LIMIT))
        }
        adb.shell(serial, "mkdir -p $remoteDir", timeoutSec = 15)
        val pushedScript = adb.push(serial, script, remoteScript)
        if (!pushedScript.ok) {
            println("  ! could not push the device-side scanner; pulling APKs instead")
            cleanRemote()
            return urlsByPulling(adb, serial, targets, workDir, onProgress)
        }

        val shutdownHook = Thread {
            runCatching { adb.killAll() }
            cleanRemote()
        }
        Runtime.getRuntime().addShutdownHook(shutdownHook)
        try {
            // Split the target list across a few adb shells. Each worker reads
            // its own slice sequentially, so progress still streams per APK.
            val workers = minOf(WORKERS, targets.size)
            val chunks = List(workers) { ArrayList<PackagePath>() }
            targets.forEachIndexed { index, target -> chunks[index % workers].add(target) }

            val results = arrayOfNulls<ExecResult>(workers)
            val threads = chunks.mapIndexed { index, chunk ->
                val localList = File(workDir, "targets-$index.txt")
                localList.writeText(chunk.joinToString("\n", postfix = "\n") { "${it.pkg} ${it.path}" })
                val remoteList = "$remoteDir/targets-$index.txt"
                val pushedList = adb.push(serial, localList, remoteList)
                if (!pushedList.ok) {
                    results[index] = ExecResult(-1, "could not push target list")
                    null
                } else {
                    Thread {
                        results[index] = runCatching {
                            adb.execStreaming(
                                listOf("-s", serial, "shell", "sh $remoteScript $remoteList"),
                                timeoutSec = 1_800
                            ) { line ->
                                when {
                                    line.startsWith(RESULT) -> {
                                        val body = line.removePrefix(RESULT)
                                        val pkg = body.substringBefore('|')
                                        val found = body.substringAfter('|', "")
                                            .split(' ')
                                            .filter { it.isNotBlank() }
                                            .distinct()
                                            .take(ApkScan.URL_LIMIT)
                                        if (pkg.isNotEmpty()) {
                                            processed += pkg
                                            result[pkg] = found
                                        }
                                    }
                                    line.startsWith(FALLBACK) ->
                                        pendingFallback.add(line.removePrefix(FALLBACK).trim())
                                    line.startsWith(PROGRESS) -> {
                                        val pkg = line.removePrefix(PROGRESS).trim()
                                        if (pkg.isNotEmpty()) processed += pkg
                                        synchronized(progressLock) {
                                            onProgress(done.incrementAndGet(), total)
                                        }
                                    }
                                }
                            }
                        }.getOrElse { ExecResult(-1, it.message ?: "device-side worker failed") }
                    }.apply {
                        isDaemon = true
                        start()
                    }
                }
            }
            threads.filterNotNull().forEach { it.join() }

            if (done.get() == 0 && targets.isNotEmpty()) {
                // The script never ran. Fall back to pulling everything rather
                // than returning a plausible-looking empty report.
                println("  ! device-side scan produced no progress; pulling ${targets.size} APKs instead")
                cleanRemote()
                return urlsByPulling(adb, serial, targets, workDir, onProgress)
            }

            val unfinished = results.count { it != null && (it.code != 0 || it.timedOut) }
            if (unfinished > 0) {
                println("  ! $unfinished device-side worker(s) did not finish cleanly; results may be partial")
            }

            if (pendingFallback.isNotEmpty()) {
                println("  ! ${pendingFallback.size} APK(s) could not be read by the device's unzip; pulling instead")
                val fallbackTargets = targets.filter { it.pkg in pendingFallback }
                val pulled = urlsByPulling(adb, serial, fallbackTargets, workDir) { index, count ->
                    print("\r  pulling $index/$count")
                    System.out.flush()
                }
                result.putAll(pulled.urls)
                failed.addAll(pulled.failed)
                println()
            }

            // A package that reached its P marker but produced no R line is a
            // successful "no endpoints" result. Missing progress means failure.
            targets.forEach { target ->
                when {
                    target.pkg in failed -> Unit
                    result.containsKey(target.pkg) -> Unit
                    target.pkg in processed -> result[target.pkg] = emptyList()
                    else -> failed += target.pkg
                }
            }
            return UrlScan(result, failed)
        } finally {
            runCatching { Runtime.getRuntime().removeShutdownHook(shutdownHook) }
            cleanRemote()
        }
    }

    /**
     * Device-side scanner. It deliberately writes no dex scratch file: the
     * previous version concatenated every `classes*.dex` into one 100+ MB file,
     * then read it back through `strings`, which dominated scan time.
     *
     * `awk` stops at the URL cap, so the decompressor is killed by SIGPIPE
     * instead of sorting every string in a large APK. `unzip -l` is read first
     * so a resource-only APK (no `classes*.dex`) is a clean "no URLs" rather
     * than a failed pull.
     */
    internal fun deviceScript(limit: Int): String = """
        #!/system/bin/sh
        LIST="${'$'}1"
        # Closing the console or killing adb should not leave this shell
        # spinning on the phone. The host also reaps stale scripts on start.
        trap 'exit 130' INT TERM HUP
        while read p f; do
          LIMIT=$limit
          APKS=${'$'}(pm path "${'$'}p" 2>/dev/null | sed 's/^package://')
          [ -z "${'$'}APKS" ] && APKS="${'$'}f"
          FOUND=""
          UNREADABLE=0
          for apk in ${'$'}APKS; do
            # Reading the central directory is cheap and distinguishes a real
            # unzip failure from a resource-only APK with no classes*.dex.
            if ! unzip -l "${'$'}apk" >/dev/null 2>&1; then
              UNREADABLE=1
              break
            fi
            # Scan dex, compiled resources (resources.arsc), assets, raw
            # resources and native libraries. 0.7.0 only looked at dex and
            # missed a carrier URL that lived in resources.arsc.
            ENTRIES=${'$'}(unzip -l "${'$'}apk" 2>/dev/null | sed -n \
              -e 's/.* \(classes[0-9]*\.dex\)[[:space:]]*${'$'}/\1/p' \
              -e 's/.* \(resources\.arsc\)[[:space:]]*${'$'}/\1/p' \
              -e 's/.* \(assets\/.*\)[[:space:]]*${'$'}/\1/p' \
              -e 's/.* \(res\/raw\/.*\)[[:space:]]*${'$'}/\1/p' \
              -e 's/.* \(lib\/.*\.so\)[[:space:]]*${'$'}/\1/p')
            [ -z "${'$'}ENTRIES" ] && continue
            # Stream one entry at a time: concatenating entries with `unzip -p`
            # can merge the last string of one file with the first of the next.
            for entry in ${'$'}ENTRIES; do
              [ "${'$'}LIMIT" -le 0 ] && break
              URLS=${'$'}(unzip -p "${'$'}apk" "${'$'}entry" 2>/dev/null \
                | head -c 67108864 \
                | strings \
                | grep -oE '(https?|wss?|coaps?|ftp)://[A-Za-z0-9._~:/?#@!&()*+,;=%-]+' \
                | awk -v limit=${'$'}LIMIT '!seen[${'$'}0]++ { print; if (++n >= limit) exit }' \
                | tr '\n' ' ')
              if [ -n "${'$'}URLS" ]; then
                FOUND="${'$'}FOUND ${'$'}URLS"
                COUNT=${'$'}(printf '%s\n' "${'$'}URLS" | wc -w)
                LIMIT=${'$'}((LIMIT - COUNT))
              fi
            done
          done
          if [ "${'$'}UNREADABLE" -ne 0 ]; then
            echo "F ${'$'}p"
          else
            echo "R ${'$'}p|${'$'}FOUND"
          fi
          echo "P ${'$'}p"
        done < "${'$'}LIST"
        echo "#DONE"
    """.trimIndent()

    private fun urlsByPulling(
        adb: Adb,
        serial: String,
        targets: List<PackagePath>,
        workDir: File,
        onProgress: (Int, Int) -> Unit = { _, _ -> }
    ): UrlScan {
        if (targets.isEmpty()) return UrlScan(emptyMap())
        val result = ConcurrentHashMap<String, List<String>>()
        val failed = ConcurrentHashMap.newKeySet<String>()
        val apkDir = File(workDir, "apks").apply { mkdirs() }
        val done = AtomicInteger(0)
        val progressLock = Any()
        val pool = Executors.newFixedThreadPool(minOf(PULL_WORKERS, targets.size))
        try {
            val futures = targets.map { target ->
                pool.submit {
                    try {
                        val paths = adb.shell(serial, "pm path ${target.pkg}", timeoutSec = 30).output
                            .lineSequence()
                            .filter { it.startsWith("package:") }
                            .map { it.removePrefix("package:").trim() }
                            .filter { it.isNotEmpty() }
                            .toList()
                            .ifEmpty { listOf(target.path) }

                        val found = LinkedHashSet<String>()
                        var complete = true
                        paths.forEachIndexed { split, path ->
                            val local = File(apkDir, "${target.pkg}-$split.apk")
                            try {
                                local.delete()
                                val pulled = adb.pull(serial, path, local)
                                if (!pulled.ok || !local.isFile) {
                                    complete = false
                                } else {
                                    val urls = runCatching { ApkScan.urls(local) }
                                    if (urls.isSuccess) {
                                        found += urls.getOrDefault(emptyList())
                                    } else {
                                        complete = false
                                    }
                                }
                            } finally {
                                // A timed-out pull leaves a partial APK behind.
                                local.delete()
                            }
                        }
                        if (complete) result[target.pkg] = found.toList() else failed += target.pkg
                    } catch (_: Exception) {
                        failed += target.pkg
                    } finally {
                        synchronized(progressLock) {
                            onProgress(done.incrementAndGet(), targets.size)
                        }
                    }
                }
            }
            futures.forEach { runCatching { it.get() } }
        } finally {
            pool.shutdownNow()
        }
        return UrlScan(result, failed)
    }
}
