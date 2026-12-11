/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.platform.Platform

/**
 * macOS 28 drops Rosetta, so an Intel build running on Apple silicon has a
 * deadline. Detect it and say so plainly instead of leaving the user with the
 * system dialog and no idea which download to pick.
 */
internal object MacArch {

    private val arch = System.getProperty("os.arch").lowercase()

    private val appleSilicon: Boolean by lazy {
        if (!Platform.isMac) return@lazy false
        runCatching {
            val process = ProcessBuilder("sysctl", "-n", "hw.optional.arm64")
                .redirectErrorStream(true)
                .start()
            val out = process.inputStream.bufferedReader().use { it.readText() }.trim()
            process.waitFor()
            out == "1"
        }.getOrDefault(false)
    }

    val rosetta: Boolean
        get() = Platform.isMac && appleSilicon && (arch == "x86_64" || arch == "amd64")

    fun describe(): String = when {
        rosetta -> "x86_64 (Rosetta on Apple silicon)"
        Platform.isMac && appleSilicon -> "aarch64 (Apple silicon)"
        Platform.isMac -> "x86_64 (Intel)"
        else -> arch
    }

    fun rosettaHint(): String? = if (!rosetta) {
        null
    } else {
        t(
            """
            [!] 这个 NOIR 是 Intel (x86_64) 版本，正在通过 Rosetta 运行。
                macOS 28 将无法打开它。请下载 Apple Silicon 版本：
                https://github.com/Verlintas/NOIR/releases/latest
            """.trimIndent(),
            """
            [!] This NOIR build is Intel (x86_64) and runs under Rosetta.
                macOS 28 will not open it. Download the Apple silicon build:
                https://github.com/Verlintas/NOIR/releases/latest
            """.trimIndent()
        )
    }
}
