/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.Device
import app.noir.core.Exposure
import app.noir.core.ReportMeta
import app.noir.core.Rules
import app.noir.core.localized
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/** Apps at or above this score count as "high" in the history table. */
internal const val HISTORY_HIGH_SCORE = 20

/** How many snapshots to keep per device. */
private const val HISTORY_KEEP = 50

internal data class HistoryEntry(
    val file: File,
    val generatedAt: String,
    val serial: String,
    val model: String,
    val android: String,
    val snapshot: ReportSnapshot
) {
    val apps: Int get() = snapshot.apps.size
    val high: Int get() = snapshot.apps.values.count { it.score >= HISTORY_HIGH_SCORE }
    val endpoints: Int get() = snapshot.apps.values.sumOf { it.endpoints.size }
    val uploads: Int get() =
        snapshot.apps.values.sumOf { app -> app.endpoints.count { Rules.isUpload(it) } }
    val commands: Int get() =
        snapshot.apps.values.sumOf { app -> app.endpoints.count { Rules.isCommand(it) } }
    val score: Int get() = snapshot.apps.values.sumOf { it.score }
}

internal fun historyDir(): File = File(noirHome(), "history")

/** Supports `-Dnoir.home` and `NOIR_HOME` for portable installs and tests. */
internal fun noirHome(): File {
    System.getProperty("noir.home")?.takeIf { it.isNotBlank() }?.let { return File(it) }
    System.getenv("NOIR_HOME")?.takeIf { it.isNotBlank() }?.let { return File(it) }
    return File(System.getProperty("user.home"), ".noir")
}

private fun safeName(value: String): String =
    value.map { if (it.isLetterOrDigit() || it in "._-") it else '_' }.joinToString("")

private fun deviceKey(serial: String): String = safeName(serial.ifBlank { "unknown" })

private fun JsonObject.string(key: String, fallback: String = ""): String =
    get(key)?.takeIf { !it.isJsonNull }?.asString ?: fallback

/**
 * Saves one compact snapshot per scan. History is best-effort: a read-only home
 * directory or a failed write must never fail the scan itself.
 */
internal fun recordHistory(device: Device, apps: List<AppEntry>, meta: ReportMeta) {
    if (apps.isEmpty()) return
    try {
        val dir = historyDir()
        if (!dir.exists() && !dir.mkdirs()) return
        val stamp = meta.generatedAt.takeIf { it.isNotBlank() } ?: OffsetDateTime.now().toString()
        val epoch = runCatching { Instant.parse(stamp).toEpochMilli() }
            .getOrElse { System.currentTimeMillis() }
        val key = deviceKey(device.serial)
        val file = File(dir, "%013d-%s.json.gz".format(epoch, key))

        val root = JsonObject().apply {
            addProperty("generatedAt", stamp)
            addProperty("tool", meta.tool)
            addProperty("android", meta.android)
            addProperty("sdk", meta.sdk)
            add("device", JsonObject().apply {
                addProperty("serial", device.serial)
                addProperty("model", device.model)
                addProperty("product", device.product)
            })
            add("apps", JsonArray().apply {
                apps.forEach { app ->
                    add(JsonObject().apply {
                        addProperty("package", app.pkg)
                        addProperty("score", app.score)
                        addProperty("category", app.category.localized(LANG))
                        addProperty("categoryKey", app.category.name)
                        addProperty("system", app.isSystem)
                        add("permissions", JsonArray().apply { app.permissions.forEach { add(it) } })
                        add("endpoints", JsonArray().apply { app.endpoints.forEach { add(it) } })
                    })
                }
            })
        }

        GZIPOutputStream(file.outputStream()).use { out ->
            out.write(root.toString().toByteArray(Charsets.UTF_8))
        }
        pruneHistory(dir, key)
    } catch (_: Exception) {
        // History is optional; never break a scan because of it.
    }
}

private fun pruneHistory(dir: File, key: String) {
    val stale = dir.listFiles { file ->
        file.isFile && file.name.endsWith("-$key.json.gz")
    }.orEmpty().sortedByDescending { it.name }.drop(HISTORY_KEEP)
    stale.forEach { it.delete() }
}

internal fun loadHistory(serial: String? = null): List<HistoryEntry> {
    val dir = historyDir()
    if (!dir.isDirectory) return emptyList()
    return dir.listFiles { file -> file.isFile && file.name.endsWith(".json.gz") }
        .orEmpty()
        .mapNotNull { file -> runCatching { readHistoryEntry(file) }.getOrNull() }
        .filter { entry ->
            serial == null || entry.serial.equals(serial, ignoreCase = true) ||
                entry.serial.contains(serial, ignoreCase = true)
        }
        .sortedByDescending { it.generatedAt }
}

private fun readHistoryEntry(file: File): HistoryEntry {
    val text = GZIPInputStream(file.inputStream()).bufferedReader().use { it.readText() }
    val root = JsonParser.parseString(text).asJsonObject
    val device = root.get("device")?.takeIf { it.isJsonObject }?.asJsonObject ?: JsonObject()
    val serial = device.string("serial")
    val model = device.string("model")
    val appsJson = root.get("apps") as? JsonArray ?: JsonArray()
    val apps = appsJson.map { element ->
        val app = element.asJsonObject
        val pkg = app.string("package")
        require(pkg.isNotBlank()) { "history entry has no package" }
        ReportApp(
            pkg = pkg,
            score = app.get("score")?.asInt ?: 0,
            category = app.string("category", "—"),
            permissions = app.strings("permissions").sorted(),
            endpoints = app.strings("endpoints").sorted(),
            categoryKey = app.string("categoryKey").ifBlank { null }
        )
    }.associateBy { it.pkg }

    val label = when {
        model.isNotBlank() && serial.isNotBlank() -> "$model ($serial)"
        model.isNotBlank() -> model
        serial.isNotBlank() -> serial
        else -> "unknown device"
    }
    val snapshot = ReportSnapshot(
        path = file.path,
        device = label,
        tool = root.string("tool", "unknown"),
        generated = root.string("generatedAt"),
        apps = apps
    )
    return HistoryEntry(
        file = file,
        generatedAt = snapshot.generated,
        serial = serial,
        model = model,
        android = root.string("android"),
        snapshot = snapshot
    )
}

private fun JsonObject.strings(key: String): List<String> {
    val value = get(key) ?: return emptyList()
    if (!value.isJsonArray) return emptyList()
    return value.asJsonArray.mapNotNull { element ->
        if (element.isJsonPrimitive) element.asString else null
    }
}

internal fun clearHistory(serial: String? = null): Int {
    val dir = historyDir()
    if (!dir.isDirectory) return 0
    val files = dir.listFiles { file -> file.isFile && file.name.endsWith(".json.gz") }
        .orEmpty()
        .filter { serial == null || it.name.contains(deviceKey(serial)) }
    files.forEach { it.delete() }
    return files.size
}

private val WHEN = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm")

private fun formatWhen(value: String): String =
    runCatching {
        OffsetDateTime.parse(value)
            .atZoneSameInstant(ZoneId.systemDefault())
            .format(WHEN)
    }.getOrElse { value.ifBlank { "unknown" } }

private fun signed(value: Int): String = if (value > 0) "+$value" else value.toString()

/** Newest first. Shows the table plus a compact "since previous scan" summary. */
internal fun renderHistory(entries: List<HistoryEntry>): String = buildString {
    appendLine("NOIR history — ${entries.size} scan(s)")
    appendLine()
    appendLine(
        "%-17s %6s %5s %10s %8s %7s  %s".format(
            "when", "apps", "high", "endpoints", "uploads", "score", "delta"
        )
    )
    entries.forEachIndexed { index, entry ->
        val previous = entries.getOrNull(index + 1)
        val delta = previous?.let { entry.score - it.score }
        appendLine(
            "%-17s %6d %5d %10d %8d %7d  %s".format(
                formatWhen(entry.generatedAt),
                entry.apps,
                entry.high,
                entry.endpoints,
                entry.uploads,
                entry.score,
                delta?.let(::signed) ?: "—"
            )
        )
    }

    val latest = entries.getOrNull(0)
    val previous = entries.getOrNull(1)
    if (latest != null && previous != null) {
        val diff = diffReports(previous.snapshot, latest.snapshot)
        appendLine()
        appendLine("since previous (${formatWhen(previous.generatedAt)} -> ${formatWhen(latest.generatedAt)}):")
        appendLine("  regression: ${if (diff.regressions) "yes" else "no"}")
        appendLine("  apps: ${previous.apps} -> ${latest.apps} (${signed(latest.apps - previous.apps)})")
        if (diff.added.isNotEmpty()) {
            appendLine("  [+] added (${diff.added.size})")
            diff.added.take(10).forEach { appendLine("      + ${it.pkg}  score ${it.score}") }
            if (diff.added.size > 10) appendLine("      … ${diff.added.size - 10} more")
        }
        if (diff.removed.isNotEmpty()) {
            appendLine("  [-] removed (${diff.removed.size})")
            diff.removed.take(10).forEach { appendLine("      - ${it.pkg}  score ${it.score}") }
            if (diff.removed.size > 10) appendLine("      … ${diff.removed.size - 10} more")
        }
        if (diff.changed.isNotEmpty()) {
            appendLine("  [~] changed (${diff.changed.size})")
            diff.changed.take(10).forEach { change ->
                appendLine(
                    "      ~ ${change.pkg}  ${change.old.score} -> ${change.new.score} " +
                        "(${signed(change.scoreDelta)})"
                )
                change.addedPermissions.forEach { appendLine("          + permission $it") }
                change.addedEndpoints.take(8).forEach { appendLine("          + endpoint $it") }
                if (change.addedEndpoints.size > 8) {
                    appendLine("          … ${change.addedEndpoints.size - 8} new endpoints")
                }
            }
            if (diff.changed.size > 10) appendLine("      … ${diff.changed.size - 10} more")
        }

        val newUploadHosts = diff.changed
            .flatMap { it.addedEndpoints }
            .filter { Rules.isUpload(it) }
            .mapNotNull { Exposure.hostOf(it) }
            .distinct()
        if (newUploadHosts.isNotEmpty()) {
            appendLine("  new upload hosts (${newUploadHosts.size})")
            appendLine("      " + newUploadHosts.take(12).joinToString(", "))
            if (newUploadHosts.size > 12) appendLine("      … ${newUploadHosts.size - 12} more")
        }
        if (!diff.regressions) appendLine("  no new permissions or upload endpoints")
    }
}

internal fun renderHistoryJson(entries: List<HistoryEntry>): String {
    val root = JsonObject()
    root.add("scans", JsonArray().apply {
        entries.forEach { entry ->
            add(JsonObject().apply {
                addProperty("generatedAt", entry.generatedAt)
                addProperty("device", entry.snapshot.device)
                addProperty("serial", entry.serial)
                addProperty("model", entry.model)
                addProperty("android", entry.android)
                addProperty("apps", entry.apps)
                addProperty("high", entry.high)
                addProperty("endpoints", entry.endpoints)
                addProperty("uploads", entry.uploads)
                addProperty("commands", entry.commands)
                addProperty("score", entry.score)
            })
        }
    })
    if (entries.size >= 2) {
        val diff = diffReports(entries[1].snapshot, entries[0].snapshot)
        root.add("since", JsonParser.parseString(renderDiffJson(diff)))
    }
    return GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root)
}
