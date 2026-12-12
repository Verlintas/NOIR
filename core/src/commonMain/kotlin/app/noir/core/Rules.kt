/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

/**
 * The heuristics that turn raw permissions and URL strings into a risk signal.
 *
 * Everything here is deliberately simple and explainable: no ML, no opaque scoring.
 * A finding is always traceable to a permission or a string that exists in the APK.
 */
object Rules {

    val SENSITIVE: List<String> = listOf(
        "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
        "READ_CONTACTS",
        "READ_SMS",
        "RECEIVE_SMS",
        "READ_CALL_LOG",
        "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS",
        "READ_PRIVILEGED_PHONE_STATE",
        "RECORD_AUDIO",
        "CAMERA",
        "BODY_SENSORS",
        "PACKAGE_USAGE_STATS",
        "QUERY_ALL_PACKAGES",
        "GET_ACCOUNTS",
        "READ_CALENDAR",
        "MANAGE_EXTERNAL_STORAGE",
        "READ_EXTERNAL_STORAGE",
        "READ_MEDIA_IMAGES",
        "READ_MEDIA_VIDEO",
        "READ_MEDIA_AUDIO",
        "SYSTEM_ALERT_WINDOW",
        "REQUEST_INSTALL_PACKAGES",
        "FOREGROUND_SERVICE_MEDIA_PROJECTION",
        "CAPTURE_AUDIO_OUTPUT",
        "CAPTURE_VOICE_COMMUNICATION_OUTPUT",
        "WRITE_SECURE_SETTINGS"
    )

    private val UPLOAD = Regex(
        "/(report|reports|upload|uploads|collect|collection|track|tracking|tracker|" +
            "stat|stats|statistic|statistics|beacon|log|logs|logging|analytics|metrics|" +
            "crash|crashes)([/?]|$)",
        RegexOption.IGNORE_CASE
    )

    private val COMMAND = Regex(
        "/(command|commands|cmd|dispatch|execute|script)([/?]|$)",
        RegexOption.IGNORE_CASE
    )

    /** Only the path is evidence; query parameters often contain unrelated URLs. */
    private fun pathOf(url: String): String = url.substringBefore('?').substringBefore('#')

    fun isUpload(url: String): Boolean = UPLOAD.containsMatchIn(pathOf(url))

    fun isCommand(url: String): Boolean {
        if (COMMAND.containsMatchIn(pathOf(url))) return true
        // WebSocket and CoAP are bidirectional channels: chat/push apps use
        // them for more than a one-way upload, and carrier OMA-DM uses CoAP.
        return when (url.substringBefore("://").lowercase()) {
            "ws", "wss", "coap", "coaps" -> true
            else -> false
        }
    }

    private fun isTrackerHost(url: String): Boolean {
        val host = Exposure.hostOf(url) ?: return false
        return !Domains.isIgnored(host) && !Domains.isTestHost(host) &&
            Domains.classify(host) == DomainClass.TRACKER
    }

    fun score(
        permissions: List<String>,
        endpoints: List<String>,
        isSystem: Boolean,
        debuggable: Boolean
    ): Int = breakdown(permissions, endpoints, isSystem, debuggable).values.sum()

    /** The same points `score` adds, so the report can explain the number. */
    fun breakdown(
        permissions: List<String>,
        endpoints: List<String>,
        isSystem: Boolean,
        debuggable: Boolean
    ): Map<String, Int> {
        val parts = LinkedHashMap<String, Int>()
        if (permissions.isNotEmpty()) parts["permissions"] = permissions.size
        if ("QUERY_ALL_PACKAGES" in permissions) parts["query_all_packages"] = 2
        if ("READ_PRIVILEGED_PHONE_STATE" in permissions) parts["privileged_phone_state"] = 3
        if ("FOREGROUND_SERVICE_MEDIA_PROJECTION" in permissions) parts["media_projection"] = 4
        if (isSystem) parts["system"] = 2
        if (debuggable) parts["debuggable"] = 2
        if (endpoints.any { isCommand(it) }) parts["command_endpoints"] = 2
        // A known tracker host is upload evidence even when the path has no
        // /collect or /report keyword.
        if (endpoints.any { isUpload(it) || isTrackerHost(it) }) parts["upload_endpoints"] = 3
        return parts
    }
}
