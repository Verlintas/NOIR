/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

import java.io.File

data class CachedPermissions(val requested: Set<String>, val granted: Set<String>)

/**
 * Caches `dumpsys package <pkg>` results so a scan does not ask the device 300+
 * times on every run. The full dump omits `requested permissions` for most
 * packages, so the detail call is what separates an app's own request from the
 * shared-UID grant. VersionCode invalidates an entry after an update.
 */
object PermissionCache {

    private const val VERSION = "v1"
    private val file = File(
        File(System.getProperty("user.home"), ".noir").apply { mkdirs() },
        "permissions-$VERSION.tsv"
    )
    private val map = HashMap<String, CachedPermissions>()

    init {
        if (file.exists()) {
            runCatching {
                file.forEachLine { line ->
                    val parts = line.split('\t')
                    if (parts.size >= 3) {
                        map[parts[0]] = CachedPermissions(
                            requested = parts[1].split(',').filter { it.isNotBlank() }.toSet(),
                            granted = parts[2].split(',').filter { it.isNotBlank() }.toSet()
                        )
                    }
                }
            }
        }
    }

    private fun key(pkg: String, versionCode: String?): String = "$pkg|${versionCode ?: "?"}"

    fun get(pkg: String, versionCode: String?): CachedPermissions? = map[key(pkg, versionCode)]

    fun put(pkg: String, versionCode: String?, requested: Set<String>, granted: Set<String>) {
        map[key(pkg, versionCode)] = CachedPermissions(requested, granted)
    }

    fun flush() {
        runCatching {
            file.writeText(
                map.entries.joinToString("\n") { (key, value) ->
                    "$key\t${value.requested.joinToString(",")}\t${value.granted.joinToString(",")}"
                }
            )
        }
    }
}
