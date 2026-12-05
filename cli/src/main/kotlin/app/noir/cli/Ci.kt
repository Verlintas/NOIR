/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.Device
import app.noir.core.Lang
import app.noir.core.ReportMeta
import app.noir.core.localized
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject

/** Stable, path-safe segment for a SARIF artifact URI. */
private fun sarifSegment(value: String): String =
    value.map { if (it.isLetterOrDigit() || it in "._-") it else '_' }.joinToString("")

private fun sarifLevel(score: Int): String = when {
    score >= 24 -> "error"
    score >= 12 -> "warning"
    else -> "note"
}

/**
 * SARIF 2.1.0 output for GitHub code scanning and other SARIF viewers.
 *
 * One result per reported app. The location is a synthetic artifact path
 * (`noir/<device>/<package>.apk`) because the device scan has no source file to
 * point at; APK audits can still anchor the alert to the audited package.
 */
internal fun sarifReport(device: Device, apps: List<AppEntry>, meta: ReportMeta): String {
    fun rule(id: String, name: String, description: String, level: String): JsonObject =
        JsonObject().apply {
            addProperty("id", id)
            addProperty("name", name)
            add("shortDescription", JsonObject().apply { addProperty("text", description) })
            add("fullDescription", JsonObject().apply { addProperty("text", description) })
            addProperty("helpUri", "https://github.com/Verlintas/NOIR#readme")
            add("defaultConfiguration", JsonObject().apply { addProperty("level", level) })
            add("properties", JsonObject().apply {
                add("tags", JsonArray().apply { add("privacy") })
            })
        }

    val driver = JsonObject().apply {
        addProperty("name", "NOIR")
        addProperty("informationUri", "https://github.com/Verlintas/NOIR")
        addProperty("version", meta.tool.removePrefix("NOIR ").ifBlank { "unknown" })
        add("rules", JsonArray().apply {
            add(
                rule(
                    "noir/leak-risk",
                    "High leak score",
                    "The app combines sensitive permissions with upload or command endpoints.",
                    "warning"
                )
            )
        })
    }

    val results = JsonArray()
    apps.forEach { app ->
        val level = sarifLevel(app.score)
        val uploads = app.uploadEndpoints.size
        val commands = app.commandEndpoints.size
        val message = buildString {
            append(app.pkg)
            append(" — score ").append(app.score)
            append(" (").append(app.category.localized(Lang.EN)).append(")")
            append(", ").append(app.permissions.size).append(" sensitive permission(s)")
            append(", ").append(uploads).append(" upload host(s)")
            if (commands > 0) append(", ").append(commands).append(" command endpoint(s)")
            if (app.debuggable) append(", debuggable")
        }
        results.add(JsonObject().apply {
            addProperty("ruleId", "noir/leak-risk")
            addProperty("level", level)
            add("message", JsonObject().apply { addProperty("text", message) })
            add("locations", JsonArray().apply {
                add(JsonObject().apply {
                    add("physicalLocation", JsonObject().apply {
                        add("artifactLocation", JsonObject().apply {
                            addProperty(
                                "uri",
                                "noir/${sarifSegment(device.serial.ifBlank { "offline" })}/" +
                                    "${sarifSegment(app.pkg)}.apk"
                            )
                        })
                    })
                    add("logicalLocations", JsonArray().apply {
                        add(JsonObject().apply {
                            addProperty("name", app.pkg)
                            addProperty("kind", "package")
                        })
                    })
                })
            })
            add("partialFingerprints", JsonObject().apply {
                addProperty("noirPackage/v1", app.pkg)
            })
            add("properties", JsonObject().apply {
                addProperty("package", app.pkg)
                addProperty("score", app.score)
                addProperty("category", app.category.name)
                addProperty("vendor", app.vendor ?: "")
                addProperty("permissions", app.permissions.size)
                addProperty("uploads", uploads)
                addProperty("commands", commands)
                addProperty("system", app.isSystem)
                addProperty("debuggable", app.debuggable)
            })
        })
    }

    val run = JsonObject().apply {
        add("tool", JsonObject().apply { add("driver", driver) })
        add("automationDetails", JsonObject().apply {
            addProperty("id", "noir/scan")
        })
        add("results", results)
    }
    val root = JsonObject().apply {
        addProperty("\$schema", "https://json.schemastore.org/sarif-2.1.0.json")
        addProperty("version", "2.1.0")
        add("runs", JsonArray().apply { add(run) })
    }
    return GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root)
}

private fun xmlEscape(value: String): String = buildString(value.length + 16) {
    value.forEach { ch ->
        when (ch) {
            '&' -> append("&amp;")
            '<' -> append("&lt;")
            '>' -> append("&gt;")
            '"' -> append("&quot;")
            '\'' -> append("&apos;")
            else -> append(ch)
        }
    }
}

/**
 * JUnit XML so a scan can be published as tests in Jenkins / GitLab / Buildkite.
 * Each app becomes one test case; `failOnScore` decides which ones fail.
 */
internal fun junitReport(
    device: Device,
    apps: List<AppEntry>,
    meta: ReportMeta,
    failOnScore: Int? = null
): String = buildString {
    val failures = failOnScore?.let { threshold -> apps.count { it.score >= threshold } } ?: 0
    appendLine("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
    append("<testsuite name=\"NOIR\" tests=\"").append(apps.size)
        .append("\" failures=\"").append(failures)
        .append("\" errors=\"0\" skipped=\"0\"")
        .append(" timestamp=\"").append(xmlEscape(meta.generatedAt.take(19))).append("\"")
        .append(" hostname=\"").append(xmlEscape(meta.host)).append("\">")
    appendLine()
    appendLine("  <properties>")
    appendLine("    <property name=\"noir.device\" value=\"${xmlEscape(device.serial)}\"/>")
    appendLine("    <property name=\"noir.model\" value=\"${xmlEscape(device.model)}\"/>")
    appendLine("    <property name=\"noir.android\" value=\"${xmlEscape(meta.android)}\"/>")
    appendLine("    <property name=\"noir.apps\" value=\"${apps.size}\"/>")
    if (failOnScore != null) {
        appendLine("    <property name=\"noir.failOnScore\" value=\"$failOnScore\"/>")
    }
    appendLine("  </properties>")
    apps.forEach { app ->
        append("  <testcase classname=\"noir.").append(xmlEscape(app.pkg))
            .append("\" name=\"").append(xmlEscape(app.pkg)).append("\" time=\"0\"")
        val failed = failOnScore != null && app.score >= failOnScore
        if (!failed) {
            appendLine(">")
        } else {
            appendLine(">")
            append("    <failure message=\"score ").append(app.score)
                .append(" is at or above ").append(failOnScore).append("\">")
            append(xmlEscape(
                "${app.pkg} score ${app.score}; " +
                    "${app.permissions.size} sensitive permission(s), " +
                    "${app.uploadEndpoints.size} upload host(s)"
            ))
            appendLine("</failure>")
        }
        append("    <system-out>")
        append(xmlEscape(
            buildString {
                append("category=").append(app.category.localized(Lang.EN))
                append(" score=").append(app.score)
                append(" permissions=").append(app.permissions.joinToString(","))
                if (app.uploadEndpoints.isNotEmpty()) {
                    append(" uploads=").append(app.uploadEndpoints.take(20).joinToString(","))
                }
            }
        ))
        appendLine("</system-out>")
        appendLine("  </testcase>")
    }
    appendLine("</testsuite>")
}
