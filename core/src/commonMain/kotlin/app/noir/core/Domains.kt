/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

enum class DomainClass {
    /** Analytics / ads / crash reporting — safe to block for privacy. */
    TRACKER,
    /** Unknown purpose — the user should decide. */
    REVIEW,
    /** Push, login, updates, payments, store, cloud sync — blocking breaks features. */
    FUNCTIONAL
}

data class DomainExport(
    val trackers: List<String>,
    val review: List<String>,
    val functional: List<String>
)

/**
 * Splits the hosts an app actually talks to into "safe to block" and "do not
 * touch". A single unfiltered list is dangerous: importing it into Pi-hole or
 * AdGuard takes out push, Play Services, login and update endpoints.
 *
 * Classification is label-based, not substring soup: `status` must not be
 * mistaken for `stat`, and `schemas.android.com` is not a network endpoint.
 */
object Domains {

    private val IGNORED_HOSTS = setOf(
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "xmlpull.org",
        "jakarta.apache.org",
        "apache.org",
        "ns.adobe.com",
        "xml.apache.org",
        "java.sun.com",
        "www.bea.com",
        "github.com",
        "githubusercontent.com",
        "codeberg.org",
        "schemas.microsoft.com",
        "schemas.xmlsoap.org",
        "openxmlformats.org",
        "openoffice.org",
        "oasis-open.org",
        "openmobilealliance.org",
        "example.org",
        "example.net",
        "developer.mozilla.org",
        "developer.android.com",
        "issuetracker.google.com",
        "youtrack.jetbrains.com",
        "eclipse.org",
        "kotlinlang.org",
        "gradle.org",
        "slf4j.org",
        "json-schema.org",
        "spring.io",
        "reactjs.org",
        "vuejs.org",
        "nodejs.org",
        "npmjs.com",
        "bintray.com",
        "purl.org",
        "iptc.org",
        "npes.org",
        "ccil.org",
        "schema.org",
        "xmlns.com",
        "jetbrains.com",
        "oracle.com",
        "startssl.com",
        "wosign.com",
        "digicert.com",
        "globalsign.com",
        "sectigo.com",
        "letsencrypt.org",
        "verisign.com",
        "symantec.com",
        "localhost"
    )

    private val IPV4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    private val IPV6 = Regex("^[0-9a-fA-F:]+$")

    private val FUNCTIONAL_LABELS = setOf(
        "push", "xmpush", "mipush", "fcm", "gcm", "mtalk", "firebase", "jpush", "getui", "google",
        "account", "accounts", "login", "passport", "oauth", "sso", "signin",
        "update", "updater", "ota", "download", "dl",
        "pay", "mipay", "alipay", "unionpay", "wallet",
        "play", "vending", "market", "appstore",
        "cloud", "micloud", "icloud", "backup", "sync",
        "connect"
    )

    private val FUNCTIONAL_SUBSTRINGS = listOf(
        "googleapis", "google.com", "gstatic", "oppomobile", "heytapmobi"
    )

    // Push transports are functional even when their labels also look like
    // analytics (umengcloud, tpns). Blocking them silently kills notifications.
    private val PUSH_LABELS = setOf(
        "push", "xmpush", "mipush", "fcm", "gcm", "mtalk",
        "umengcloud", "tpns", "getui", "jpush", "firebase"
    )

    private val BLOCK_EXACT = setOf(
        "log", "logs", "ads", "ad", "mon", "px", "ut", "mam", "up4"
    )

    private val BLOCK_SUBSTRINGS = listOf(
        "applog", "errlog", "errnewlog", "rtlog", "rtapplog", "uplog", "apmlog", "aegis-log",
        "monitor", "beacon", "track", "collect", "crash", "metrics",
        "telemetry", "umeng", "appsflyer", "adjust", "oceanengine", "zijieapi", "qplus",
        "snssdk", "cnzz", "growingio", "sensorsdata", "mixpanel", "amplitude", "pangle",
        "sigmob", "adashx", "pingma", "talkingdata", "bugtrace", "huatuo", "apmplus",
        "coverage", "zxid", "oaid", "wkanx", "videoreport",
        "doubleclick", "googlesyndication", "googleadservices", "adservice", "adsystem",
        "app-measurement"
    )

    // These are safe to match inside a concatenated label (e.g.
    // rttgpsreport) without turning ordinary words into trackers.
    private val BLOCK_CONTAINS = listOf("report", "analytics")

    private val TEST_LABELS = setOf(
        "test", "testing", "staging", "stg", "dev", "daily", "preview", "sandbox"
    )

    fun export(apps: List<AppEntry>): DomainExport {
        val trackers = LinkedHashSet<String>()
        val review = LinkedHashSet<String>()
        val functional = LinkedHashSet<String>()

        apps.forEach { app ->
            app.uploadEndpoints.forEach { url ->
                val host = Exposure.hostOf(url) ?: return@forEach
                if (isIgnored(host) || isTestHost(host)) return@forEach
                when (classify(host)) {
                    DomainClass.TRACKER -> trackers.add(host)
                    DomainClass.REVIEW -> review.add(host)
                    DomainClass.FUNCTIONAL -> functional.add(host)
                }
            }
        }

        return DomainExport(
            trackers = trackers.sorted(),
            review = review.sorted(),
            functional = functional.sorted()
        )
    }

    fun classify(host: String): DomainClass {
        val labels = host.lowercase().split('.')
        if (labels.any { it in TEST_LABELS }) return DomainClass.REVIEW
        if (labels.any { it in PUSH_LABELS }) return DomainClass.FUNCTIONAL

        // Tracker labels win over generic functional labels: tracking.googleapis.evil.com
        // must not become "do not block" because it contains googleapis.
        if (labels.any { it in BLOCK_EXACT }) return DomainClass.TRACKER
        if (labels.any { label ->
                BLOCK_SUBSTRINGS.any { label.startsWith(it) } ||
                    BLOCK_CONTAINS.any { label.contains(it) }
            }
        ) return DomainClass.TRACKER
        // `stat` / `stats` / `statistic` are trackers; `static`, `station` and
        // `status` are not.
        if (labels.any { it == "stat" || it == "stats" || it.startsWith("statistic") }) {
            return DomainClass.TRACKER
        }

        if (labels.any { it in FUNCTIONAL_LABELS }) return DomainClass.FUNCTIONAL
        if (labels.any { it in FUNCTIONAL_SUBSTRINGS }) return DomainClass.FUNCTIONAL

        return DomainClass.REVIEW
    }

    fun isTestHost(host: String): Boolean =
        host.lowercase().split('.').any { it in TEST_LABELS }

    fun isIgnored(host: String): Boolean {
        val lower = host.lowercase()
        if (IGNORED_HOSTS.any { lower == it || lower.endsWith(".$it") }) return true
        if (IPV4.matches(lower)) return true
        if (lower.contains(':') && IPV6.matches(lower)) return true
        return false
    }
}
