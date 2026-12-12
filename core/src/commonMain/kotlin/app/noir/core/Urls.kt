/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

/**
 * Drops strings that look like URLs but cannot be a real endpoint: dependency
 * documentation, format templates, loopback/RFC1918 addresses and HTML debris.
 * Static extraction is deliberately broad, so this is the second pass that
 * keeps the report usable as an IOC list.
 */
object Urls {

    private val PLACEHOLDER = Regex("%(?:\\d+\\$)?[sdif]")
    private val HOST = Regex("^[a-z0-9][a-z0-9.-]*[a-z0-9]$")

    // CSS/HTML words that survive `strings` as host-like fragments.
    private val HTML_LABELS = setOf(
        "css", "jpg", "jpeg", "png", "gif", "svg", "js", "html", "htm",
        "text-decoration", "font-weight", "background", "margin", "padding",
        "display", "position", "border", "width", "height", "hortcut",
        "interpretation", "language", "recent", "world", "years"
    )

    private fun privateIpv4(host: String): Boolean = when {
        host.startsWith("10.") -> true
        host.startsWith("192.168.") -> true
        host.startsWith("169.254.") -> true
        host.startsWith("172.") -> {
            val second = host.removePrefix("172.").substringBefore('.').toIntOrNull() ?: return false
            second in 16..31
        }
        else -> false
    }

    fun isNoise(url: String): Boolean {
        val lower = url.lowercase()
        if (lower.contains("localhost") || lower.contains("127.0.0.1") || lower.contains("[::1]")) return true
        if (PLACEHOLDER.containsMatchIn(url)) return true
        // A second scheme means `strings` concatenated several URLs (common in
        // XML/JS blobs); the first "URL" is not a real endpoint.
        if (lower.indexOf("http://", 1) >= 0 || lower.indexOf("https://", 1) >= 0) return true
        // Spaces and HTML/JS punctuation are proof that `strings` matched a
        // fragment rather than a URL. Percent-encoding uses '%' and is allowed.
        if (url.any { it == ' ' || it == '<' || it == '>' || it == '"' || it == '\'' }) return true

        val host = Exposure.hostOf(url) ?: return true
        if (Domains.isIgnored(host) || Domains.isTestHost(host)) return true
        if (privateIpv4(host)) return true
        if (host == "0.0.0.0") return true
        if (host.endsWith(".local") || host.endsWith(".lan") || host.endsWith(".internal")) return true
        if (!HOST.matches(host)) return true
        // A host must have a dot (domain or IPv4); bare words are HTML debris.
        if (!host.contains('.')) return true
        val labels = host.split('.')
        // Single-letter TLDs and file/CSS extensions are fragments, not hosts.
        if (labels.last().length < 2) return true
        if (labels.any { it in HTML_LABELS }) return true
        return false
    }

    fun sanitize(urls: List<String>): List<String> =
        urls.filterNot(::isNoise).distinct()
}
