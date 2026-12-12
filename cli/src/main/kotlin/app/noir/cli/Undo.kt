/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.adb.Adb
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject

internal data class RollbackCommand(
    val serial: String?,
    val command: String,
    val source: String
)

internal data class UndoResult(
    val command: RollbackCommand,
    val ok: Boolean,
    val code: Int,
    val output: String
)

private val GSON = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

private val ROLLBACK_COMMAND = Regex("^adb(?: -s (\\S+))? shell (.+)$")

/**
 * Reads the `adb ... shell ...` lines written by `applyCommands` and `block`.
 * Comments and blank lines are ignored; a `--serial` override replaces the
 * serial in the file so a renamed USB device can still be restored.
 */
internal fun parseRollback(
    lines: Sequence<String>,
    source: String,
    serialOverride: String? = null
): List<RollbackCommand> {
    val out = ArrayList<RollbackCommand>()
    lines.forEach { raw ->
        val line = raw.trim()
        if (line.isEmpty() || line.startsWith("#")) return@forEach
        val match = ROLLBACK_COMMAND.find(line) ?: return@forEach
        val serial = serialOverride ?: match.groupValues[1].ifBlank { null }
        val command = match.groupValues[2].trim()
        if (command.isEmpty()) return@forEach
        out += RollbackCommand(serial, command, source)
    }
    return out.distinctBy { it.serial to it.command }
}

internal fun undoRollback(
    adb: Adb,
    commands: List<RollbackCommand>,
    defaultSerial: String? = null
): List<UndoResult> = commands.map { command ->
    val serial = command.serial ?: defaultSerial
    if (serial == null) {
        UndoResult(command, false, -1, "no device serial; pass --serial")
    } else {
        // `pm install-existing` can touch a large APK; appops is quick.
        val timeout = if (command.command.startsWith("pm ")) 120L else 30L
        val result = adb.shell(serial, command.command, timeoutSec = timeout)
        UndoResult(command, result.ok, result.code, result.output.trim())
    }
}

internal fun renderUndoPlan(reportPath: String, commands: List<RollbackCommand>): String = buildString {
    appendLine("NOIR undo")
    appendLine("  report   $reportPath")
    appendLine("  commands ${commands.size}")
    appendLine("  mode     dry-run")
    appendLine()
    commands.forEach { command ->
        appendLine("  adb -s ${command.serial ?: "(current device)"} shell ${command.command}")
        appendLine("      from ${command.source}")
    }
}

internal fun renderUndoPlanJson(reportPath: String, commands: List<RollbackCommand>): String {
    val root = JsonObject().apply {
        addProperty("report", reportPath)
        addProperty("applied", false)
        add("commands", JsonArray().apply {
            commands.forEach { command ->
                add(JsonObject().apply {
                    addProperty("serial", command.serial)
                    addProperty("command", command.command)
                    addProperty("source", command.source)
                })
            }
        })
    }
    return GSON.toJson(root)
}

internal fun renderUndo(reportPath: String, results: List<UndoResult>): String = buildString {
    val failed = results.count { !it.ok }
    appendLine("NOIR undo")
    appendLine("  report   $reportPath")
    appendLine("  result   ${if (failed == 0) "OK" else "$failed failed"}")
    appendLine()
    results.forEach { result ->
        appendLine("  ${if (result.ok) "ok    " else "failed"}  adb shell ${result.command.command}")
        if (!result.ok && result.output.isNotBlank()) {
            result.output.lineSequence().take(4).forEach { appendLine("          $it") }
        }
    }
    appendLine()
    appendLine("  restored ${results.size - failed}/${results.size} command(s)")
}

internal fun renderUndoJson(reportPath: String, results: List<UndoResult>): String {
    val root = JsonObject().apply {
        addProperty("report", reportPath)
        addProperty("applied", true)
        addProperty("ok", results.all { it.ok })
        add("commands", JsonArray().apply {
            results.forEach { result ->
                add(JsonObject().apply {
                    addProperty("serial", result.command.serial)
                    addProperty("command", result.command.command)
                    addProperty("source", result.command.source)
                    addProperty("ok", result.ok)
                    addProperty("code", result.code)
                    addProperty("output", result.output)
                })
            }
        })
    }
    return GSON.toJson(root)
}
