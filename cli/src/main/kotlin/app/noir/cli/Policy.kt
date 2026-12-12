/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.Exposure
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File

internal const val POLICY_FILE = "noir.policy.json"

internal data class PolicyRules(
    /** Apps below this score are not part of the baseline. */
    val minScore: Int = 0,
    /** A package that is not in the baseline fails when its score reaches this. */
    val newAppScore: Int = 12,
    /** Any app above this score fails, baseline or not. */
    val maxScore: Int = 40,
    val forbidPermissions: List<String> = emptyList(),
    val forbidHosts: List<String> = emptyList()
)

internal data class PolicyApp(
    val score: Int,
    val category: String,
    val permissions: List<String>,
    val endpoints: List<String>
)

internal data class Policy(
    val version: Int = 1,
    val generatedAt: String,
    val device: String,
    val rules: PolicyRules,
    val apps: Map<String, PolicyApp>
)

internal data class PolicyViolation(
    val pkg: String,
    val kind: String,
    val detail: String
)

internal data class PolicyChange(
    val pkg: String,
    val oldScore: Int,
    val newScore: Int,
    val addedPermissions: List<String>,
    val addedEndpoints: List<String>,
    val newUploadHosts: List<String>
)

internal data class PolicyDiff(
    val ok: Boolean,
    val violations: List<PolicyViolation>,
    val added: List<ReportApp>,
    val removed: List<String>,
    val changed: List<PolicyChange>,
    val baselineApps: Int,
    val currentApps: Int
)

private val POLICY_GSON = GsonBuilder()
    .setPrettyPrinting()
    .disableHtmlEscaping()
    .create()

private fun JsonObject.strings(key: String): List<String> {
    val value = get(key) ?: return emptyList()
    if (!value.isJsonArray) return emptyList()
    return value.asJsonArray.mapNotNull { element ->
        if (element.isJsonPrimitive) element.asString else null
    }
}

internal fun buildPolicy(
    snapshot: ReportSnapshot,
    rules: PolicyRules,
    generatedAt: String = snapshot.generated
): Policy {
    val apps = snapshot.apps.values
        .filter { it.score >= rules.minScore }
        .sortedBy { it.pkg }
        .associate { app ->
            app.pkg to PolicyApp(
                score = app.score,
                category = app.categoryKey ?: app.category,
                permissions = app.permissions.sorted(),
                endpoints = app.endpoints.sorted()
            )
        }
    return Policy(
        generatedAt = generatedAt,
        device = snapshot.device,
        rules = rules.copy(
            forbidPermissions = rules.forbidPermissions.map { it.trim() }.filter { it.isNotEmpty() }.distinct(),
            forbidHosts = rules.forbidHosts.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        ),
        apps = apps
    )
}

internal fun renderPolicyJson(policy: Policy): String {
    val root = JsonObject().apply {
        addProperty("version", policy.version)
        addProperty("generatedAt", policy.generatedAt)
        addProperty("device", policy.device)
        add("rules", JsonObject().apply {
            addProperty("minScore", policy.rules.minScore)
            addProperty("newAppScore", policy.rules.newAppScore)
            addProperty("maxScore", policy.rules.maxScore)
            add("forbidPermissions", JsonArray().apply {
                policy.rules.forbidPermissions.sorted().forEach { add(it) }
            })
            add("forbidHosts", JsonArray().apply {
                policy.rules.forbidHosts.sorted().forEach { add(it) }
            })
        })
        add("apps", JsonObject().apply {
            policy.apps.toSortedMap().forEach { (pkg, app) ->
                add(pkg, JsonObject().apply {
                    addProperty("score", app.score)
                    addProperty("category", app.category)
                    add("permissions", JsonArray().apply {
                        app.permissions.sorted().forEach { add(it) }
                    })
                    add("endpoints", JsonArray().apply {
                        app.endpoints.sorted().forEach { add(it) }
                    })
                })
            }
        })
    }
    return POLICY_GSON.toJson(root)
}

internal fun writePolicy(file: File, policy: Policy) {
    file.parentFile?.mkdirs()
    file.writeText(renderPolicyJson(policy))
}

internal fun readPolicy(file: File): Policy {
    val root = JsonParser.parseString(file.readText()).asJsonObject
    val rulesObj = root.get("rules")?.takeIf { it.isJsonObject }?.asJsonObject
    val rules = PolicyRules(
        minScore = rulesObj?.get("minScore")?.takeIf { it.isJsonPrimitive }?.asInt ?: 0,
        newAppScore = rulesObj?.get("newAppScore")?.takeIf { it.isJsonPrimitive }?.asInt ?: 12,
        maxScore = rulesObj?.get("maxScore")?.takeIf { it.isJsonPrimitive }?.asInt ?: 40,
        forbidPermissions = rulesObj?.strings("forbidPermissions") ?: emptyList(),
        forbidHosts = rulesObj?.strings("forbidHosts") ?: emptyList()
    )
    val appsObj = root.get("apps")?.takeIf { it.isJsonObject }?.asJsonObject ?: JsonObject()
    val apps = appsObj.entrySet().associate { (pkg, value) ->
        val app = value.asJsonObject
        pkg to PolicyApp(
            score = app.get("score")?.takeIf { it.isJsonPrimitive }?.asInt ?: 0,
            category = app.get("category")?.takeIf { it.isJsonPrimitive }?.asString ?: "",
            permissions = app.strings("permissions").sorted(),
            endpoints = app.strings("endpoints").sorted()
        )
    }
    return Policy(
        version = root.get("version")?.takeIf { it.isJsonPrimitive }?.asInt ?: 1,
        generatedAt = root.get("generatedAt")?.takeIf { it.isJsonPrimitive }?.asString ?: "",
        device = root.get("device")?.takeIf { it.isJsonPrimitive }?.asString ?: "",
        rules = rules,
        apps = apps
    )
}

internal fun checkPolicy(policy: Policy, snapshot: ReportSnapshot): PolicyDiff {
    val baseline = policy.apps
    // A baseline created with --min-score only covers apps at or above it;
    // ignore everything below the same line so low-score apps are not "new".
    val current = snapshot.apps.filterValues { it.score >= policy.rules.minScore }
    val violations = ArrayList<PolicyViolation>()
    val added = ArrayList<ReportApp>()
    val removed = ArrayList<String>()
    val changed = ArrayList<PolicyChange>()

    baseline.keys.filter { it !in current }.sorted().forEach { removed += it }

    current.values.sortedBy { it.pkg }.forEach { app ->
        val base = baseline[app.pkg]
        if (base == null) {
            added += app
            if (app.score >= policy.rules.newAppScore) {
                violations += PolicyViolation(
                    app.pkg,
                    "new-app",
                    "new app with score ${app.score} (>= ${policy.rules.newAppScore})"
                )
            }
        } else {
            val addedPermissions = app.permissions.filter { it !in base.permissions }.sorted()
            val addedEndpoints = app.endpoints.filter { it !in base.endpoints }.sorted()
            val newHosts = addedEndpoints.mapNotNull { Exposure.hostOf(it) }.distinct().sorted()
            if (addedPermissions.isNotEmpty()) {
                violations += PolicyViolation(
                    app.pkg,
                    "permission",
                    "new permission(s): ${addedPermissions.joinToString()}"
                )
            }
            if (addedEndpoints.isNotEmpty()) {
                val shown = addedEndpoints.take(10).joinToString()
                val more = if (addedEndpoints.size > 10) " … ${addedEndpoints.size - 10} more" else ""
                violations += PolicyViolation(app.pkg, "endpoint", "new endpoint(s): $shown$more")
            }
            if (app.score > base.score) {
                violations += PolicyViolation(
                    app.pkg,
                    "score",
                    "score ${base.score} -> ${app.score} (+${app.score - base.score})"
                )
            }
            if (addedPermissions.isNotEmpty() || addedEndpoints.isNotEmpty() || app.score != base.score) {
                changed += PolicyChange(
                    pkg = app.pkg,
                    oldScore = base.score,
                    newScore = app.score,
                    addedPermissions = addedPermissions,
                    addedEndpoints = addedEndpoints,
                    newUploadHosts = newHosts
                )
            }
        }

        if (app.score > policy.rules.maxScore) {
            violations += PolicyViolation(
                app.pkg,
                "max-score",
                "score ${app.score} > max ${policy.rules.maxScore}"
            )
        }
        policy.rules.forbidPermissions.forEach { permission ->
            if (permission in app.permissions) {
                violations += PolicyViolation(
                    app.pkg,
                    "forbidden-permission",
                    "forbidden permission $permission"
                )
            }
        }
        val hosts = app.endpoints.mapNotNull { Exposure.hostOf(it) }.distinct()
        policy.rules.forbidHosts.forEach { pattern ->
            hosts.filter { hostMatches(pattern, it) }.forEach { host ->
                violations += PolicyViolation(
                    app.pkg,
                    "forbidden-host",
                    "forbidden host $host (matches $pattern)"
                )
            }
        }
    }

    return PolicyDiff(
        ok = violations.isEmpty(),
        violations = violations,
        added = added,
        removed = removed,
        changed = changed,
        baselineApps = baseline.size,
        currentApps = current.size
    )
}

/** Exact host, or a subdomain when the pattern starts with `.` or `*.`. */
internal fun hostMatches(pattern: String, host: String): Boolean {
    val p = pattern.trim().lowercase()
        .removePrefix("http://")
        .removePrefix("https://")
        .substringBefore('/')
    val h = host.trim().lowercase()
    if (p.isEmpty() || h.isEmpty()) return false
    return when {
        p.startsWith("*.") -> {
            val suffix = p.removePrefix("*.")
            h == suffix || h.endsWith(".$suffix")
        }
        p.startsWith(".") -> h == p.removePrefix(".") || h.endsWith(p)
        else -> h == p || h.endsWith(".$p")
    }
}

private fun signed(value: Int): String = if (value > 0) "+$value" else value.toString()

internal fun renderPolicyCheck(
    policyPath: String,
    reportPath: String,
    policy: Policy,
    diff: PolicyDiff
): String = buildString {
    appendLine("NOIR policy check")
    appendLine("  policy   $policyPath")
    appendLine("  report   $reportPath")
    appendLine(
        "  baseline ${diff.baselineApps} app(s) · current ${diff.currentApps} · " +
            "generated ${policy.generatedAt.ifBlank { "unknown" }}"
    )
    appendLine(
        "  result   ${if (diff.ok) "OK" else "${diff.violations.size} violation(s)"}"
    )

    if (diff.added.isNotEmpty()) {
        appendLine()
        appendLine("[+] added (${diff.added.size})")
        diff.added.take(20).forEach { app ->
            appendLine("  + ${app.pkg}  score ${app.score}  ${app.category}")
            if (app.score >= policy.rules.newAppScore) {
                appendLine("      ! new app at or above new-app score ${policy.rules.newAppScore}")
            }
        }
        if (diff.added.size > 20) appendLine("  … ${diff.added.size - 20} more")
    }

    if (diff.changed.isNotEmpty()) {
        appendLine()
        appendLine("[~] changed (${diff.changed.size})")
        diff.changed.take(20).forEach { change ->
            appendLine(
                "  ~ ${change.pkg}  ${change.oldScore} -> ${change.newScore} " +
                    "(${signed(change.newScore - change.oldScore)})"
            )
            change.addedPermissions.forEach { appendLine("      + permission $it") }
            change.addedEndpoints.take(10).forEach { appendLine("      + endpoint $it") }
            if (change.addedEndpoints.size > 10) {
                appendLine("      … ${change.addedEndpoints.size - 10} new endpoint(s)")
            }
            if (change.newUploadHosts.isNotEmpty()) {
                appendLine("      + upload host ${change.newUploadHosts.joinToString(", ")}")
            }
        }
        if (diff.changed.size > 20) appendLine("  … ${diff.changed.size - 20} more")
    }

    if (diff.removed.isNotEmpty()) {
        appendLine()
        appendLine("[-] removed (${diff.removed.size})")
        diff.removed.take(20).forEach { appendLine("  - $it") }
        if (diff.removed.size > 20) appendLine("  … ${diff.removed.size - 20} more")
    }

    if (diff.violations.isNotEmpty()) {
        appendLine()
        appendLine("violations:")
        diff.violations.take(50).forEach {
            appendLine("  ! ${it.pkg}  ${it.detail}  [${it.kind}]")
        }
        if (diff.violations.size > 50) appendLine("  … ${diff.violations.size - 50} more")
    } else {
        appendLine()
        appendLine("no new permissions, endpoints, hosts or score increases")
    }
}

internal fun renderPolicyCheckJson(
    policyPath: String,
    reportPath: String,
    diff: PolicyDiff
): String {
    val root = JsonObject().apply {
        addProperty("ok", diff.ok)
        addProperty("policy", policyPath)
        addProperty("report", reportPath)
        addProperty("baseline", diff.baselineApps)
        addProperty("current", diff.currentApps)
        add("violations", JsonArray().apply {
            diff.violations.forEach { violation ->
                add(JsonObject().apply {
                    addProperty("package", violation.pkg)
                    addProperty("kind", violation.kind)
                    addProperty("detail", violation.detail)
                })
            }
        })
        add("added", JsonArray().apply {
            diff.added.forEach { app ->
                add(JsonObject().apply {
                    addProperty("package", app.pkg)
                    addProperty("score", app.score)
                    addProperty("category", app.category)
                })
            }
        })
        add("removed", JsonArray().apply { diff.removed.forEach { add(it) } })
        add("changed", JsonArray().apply {
            diff.changed.forEach { change ->
                add(JsonObject().apply {
                    addProperty("package", change.pkg)
                    addProperty("oldScore", change.oldScore)
                    addProperty("newScore", change.newScore)
                    add("addedPermissions", JsonArray().apply {
                        change.addedPermissions.forEach { add(it) }
                    })
                    add("addedEndpoints", JsonArray().apply {
                        change.addedEndpoints.forEach { add(it) }
                    })
                    add("newUploadHosts", JsonArray().apply {
                        change.newUploadHosts.forEach { add(it) }
                    })
                })
            }
        })
    }
    return POLICY_GSON.toJson(root)
}
