/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.AppEntry
import app.noir.core.DomainClass
import app.noir.core.Domains
import app.noir.core.Exposure
import app.noir.core.Rules
import app.noir.core.localized
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject

internal data class SimulatedApp(
    val app: AppEntry,
    val afterRevoke: Int,
    val afterBlock: Int,
    val afterBoth: Int,
    val trackerHosts: List<String>,
    val functionalHosts: List<String>,
    val reviewHosts: List<String>,
    val consequences: List<String>
) {
    val reduction: Int get() = app.score - afterBoth
    val revokeReduction: Int get() = app.score - afterRevoke

    /** Marginal reduction after revoking permissions first; the two add up. */
    val blockReduction: Int get() = afterRevoke - afterBoth
}

internal data class Simulation(
    val apps: List<SimulatedApp>,
    val scanned: Int,
    val totalBefore: Int,
    val totalAfter: Int,
    val revocations: Int,
    val trackerHosts: List<String>,
    val functionalHosts: List<String>,
    val reviewHosts: List<String>
) {
    val reduction: Int get() = totalBefore - totalAfter
}

/**
 * Answers "what would actually change?" before anything is applied. Revoking
 * every sensitive permission and blocking every tracker host is the best case;
 * keeping functional hosts is what stops the simulation from promising a clean
 * phone that no longer receives push or logs in.
 */
internal fun simulate(apps: List<AppEntry>, top: Int? = 15, minScore: Int = 0): Simulation {
    val scoped = apps.filter { it.score >= minScore }.sortedByDescending { it.score }
    val shown = if (top == null) scoped else scoped.take(top)

    val simulated = shown.map { app ->
        val hosts = app.endpoints
            .mapNotNull { Exposure.hostOf(it) }
            .distinct()
            .filter { !Domains.isIgnored(it) && !Domains.isTestHost(it) }
        val trackers = hosts.filter { Domains.classify(it) == DomainClass.TRACKER }.sorted()
        val functional = hosts.filter { Domains.classify(it) == DomainClass.FUNCTIONAL }.sorted()
        val review = hosts.filter { Domains.classify(it) == DomainClass.REVIEW }.sorted()
        val trackerSet = trackers.toSet()
        val keptEndpoints = app.endpoints.filter { url ->
            val host = Exposure.hostOf(url)
            host == null || host !in trackerSet
        }

        SimulatedApp(
            app = app,
            afterRevoke = Rules.score(emptyList(), app.endpoints, app.isSystem, app.debuggable),
            afterBlock = Rules.score(app.permissions, keptEndpoints, app.isSystem, app.debuggable),
            afterBoth = Rules.score(emptyList(), keptEndpoints, app.isSystem, app.debuggable),
            trackerHosts = trackers,
            functionalHosts = functional,
            reviewHosts = review,
            consequences = consequences(app.permissions)
        )
    }

    return Simulation(
        apps = simulated,
        scanned = scoped.size,
        totalBefore = simulated.sumOf { it.app.score },
        totalAfter = simulated.sumOf { it.afterBoth },
        revocations = simulated.sumOf { it.app.permissions.size },
        trackerHosts = simulated.flatMap { it.trackerHosts }.distinct().sorted(),
        functionalHosts = simulated.flatMap { it.functionalHosts }.distinct().sorted(),
        reviewHosts = simulated.flatMap { it.reviewHosts }.distinct().sorted()
    )
}

private val CONSEQUENCES = linkedMapOf(
    "READ_SMS" to "短信验证码",
    "RECEIVE_SMS" to "短信接收",
    "SEND_SMS" to "发送短信",
    "READ_CONTACTS" to "联系人同步/好友推荐",
    "WRITE_CONTACTS" to "联系人写入",
    "READ_CALL_LOG" to "通话记录",
    "CALL_PHONE" to "拨号",
    "ACCESS_FINE_LOCATION" to "定位/附近/地图",
    "ACCESS_COARSE_LOCATION" to "粗略定位",
    "ACCESS_BACKGROUND_LOCATION" to "后台定位",
    "RECORD_AUDIO" to "语音输入/录音",
    "CAMERA" to "拍照/扫码",
    "READ_PHONE_STATE" to "设备标识/电话状态",
    "READ_PRIVILEGED_PHONE_STATE" to "设备标识",
    "READ_EXTERNAL_STORAGE" to "文件访问",
    "WRITE_EXTERNAL_STORAGE" to "文件写入",
    "MANAGE_EXTERNAL_STORAGE" to "全部文件访问",
    "QUERY_ALL_PACKAGES" to "应用列表/检测",
    "PACKAGE_USAGE_STATS" to "使用统计",
    "FOREGROUND_SERVICE_MEDIA_PROJECTION" to "录屏",
    "SYSTEM_ALERT_WINDOW" to "悬浮窗",
    "REQUEST_INSTALL_PACKAGES" to "应用内安装",
    "POST_NOTIFICATIONS" to "通知",
    "READ_MEDIA_IMAGES" to "相册图片",
    "READ_MEDIA_VIDEO" to "相册视频",
    "READ_MEDIA_AUDIO" to "音频文件",
    "BODY_SENSORS" to "传感器",
    "ACTIVITY_RECOGNITION" to "运动识别",
    "READ_CALENDAR" to "日历",
    "BLUETOOTH_CONNECT" to "蓝牙",
    "BLUETOOTH_SCAN" to "蓝牙扫描"
)

internal fun consequences(permissions: List<String>): List<String> =
    permissions.mapNotNull { CONSEQUENCES[it] }.distinct()

private fun signed(value: Int): String = if (value > 0) "+$value" else value.toString()

internal fun renderSimulation(reportPath: String, sim: Simulation): String = buildString {
    appendLine("NOIR plan --simulate")
    appendLine("  report   $reportPath")
    appendLine("  apps     ${sim.scanned} (showing ${sim.apps.size})")
    val percent = if (sim.totalBefore == 0) 0 else sim.reduction * 100 / sim.totalBefore
    appendLine(
        "  score    ${sim.totalBefore} -> ${sim.totalAfter} " +
            "(${signed(-sim.reduction)}, -$percent%)"
    )
    appendLine("  estimate revoke first, then block trackers; the deltas add up")
    appendLine()

    sim.apps.forEach { simulated ->
        val app = simulated.app
        appendLine(
            "${app.pkg}  score ${app.score} -> ${simulated.afterBoth} " +
                "(${signed(-simulated.reduction)})  [${app.category.localized(LANG)}]"
        )
        if (app.permissions.isNotEmpty()) {
            appendLine(
                "  revoke  ${app.permissions.joinToString()}  " +
                    "(${signed(-simulated.revokeReduction)})"
            )
        }
        if (simulated.trackerHosts.isNotEmpty()) {
            appendLine(
                "  block   ${simulated.trackerHosts.joinToString()}  " +
                    "(${signed(-simulated.blockReduction)})"
            )
        }
        if (simulated.functionalHosts.isNotEmpty()) {
            appendLine("  keep    ${simulated.functionalHosts.joinToString()}")
        }
        if (simulated.reviewHosts.isNotEmpty()) {
            appendLine("  review  ${simulated.reviewHosts.joinToString()}")
        }
        if (simulated.consequences.isNotEmpty()) {
            appendLine("  may break: ${simulated.consequences.joinToString(", ")}")
        }
        if (app.permissions.isEmpty() && simulated.trackerHosts.isEmpty()) {
            appendLine("  already minimal: no sensitive permission or tracker host")
        }
        appendLine()
    }

    appendLine("summary:")
    appendLine(
        "  revoke   ${sim.revocations} permission(s) across " +
            "${sim.apps.count { it.app.permissions.isNotEmpty() }} app(s)"
    )
    appendLine("  block    ${sim.trackerHosts.size} tracker host(s)")
    appendLine("  keep     ${sim.functionalHosts.size} functional host(s)")
    appendLine("  review   ${sim.reviewHosts.size} unclassified host(s)")
    if (sim.reduction == 0) {
        appendLine("  no safe reduction: every point comes from functional behavior")
    }
}

internal fun renderSimulationJson(reportPath: String, sim: Simulation): String {
    val root = JsonObject().apply {
        addProperty("report", reportPath)
        addProperty("scanned", sim.scanned)
        addProperty("shown", sim.apps.size)
        addProperty("totalBefore", sim.totalBefore)
        addProperty("totalAfter", sim.totalAfter)
        addProperty("reduction", sim.reduction)
        addProperty("revocations", sim.revocations)
        add("trackerHosts", JsonArray().apply { sim.trackerHosts.forEach { add(it) } })
        add("functionalHosts", JsonArray().apply { sim.functionalHosts.forEach { add(it) } })
        add("reviewHosts", JsonArray().apply { sim.reviewHosts.forEach { add(it) } })
        add("apps", JsonArray().apply {
            sim.apps.forEach { simulated ->
                add(JsonObject().apply {
                    addProperty("package", simulated.app.pkg)
                    addProperty("category", simulated.app.category.name)
                    addProperty("before", simulated.app.score)
                    addProperty("afterRevoke", simulated.afterRevoke)
                    addProperty("afterBlock", simulated.afterBlock)
                    addProperty("afterBoth", simulated.afterBoth)
                    addProperty("reduction", simulated.reduction)
                    add("revoke", JsonArray().apply {
                        simulated.app.permissions.forEach { add(it) }
                    })
                    add("block", JsonArray().apply {
                        simulated.trackerHosts.forEach { add(it) }
                    })
                    add("keep", JsonArray().apply {
                        simulated.functionalHosts.forEach { add(it) }
                    })
                    add("review", JsonArray().apply {
                        simulated.reviewHosts.forEach { add(it) }
                    })
                    add("consequences", JsonArray().apply {
                        simulated.consequences.forEach { add(it) }
                    })
                })
            }
        })
    }
    return GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root)
}
