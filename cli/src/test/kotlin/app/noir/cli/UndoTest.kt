/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.adb.Adb
import app.noir.core.platform.Platform
import com.google.gson.JsonParser
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class UndoTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = Files.createTempDirectory("noir-undo-test").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun fakeAdb(): Adb {
        val script = File(dir, "adb").apply {
            writeText(
                """
                #!/bin/sh
                case "${'$'}4" in
                  *"appops set"*) echo "ok"; exit 0 ;;
                  *"pm install-existing"*) echo "installed"; exit 0 ;;
                  *"fail"*) echo "boom"; exit 1 ;;
                  *) echo "unknown: ${'$'}4"; exit 1 ;;
                esac
                """.trimIndent() + "\n"
            )
            setExecutable(true)
        }
        return Adb(script.absolutePath)
    }

    @Test
    fun `parses comments blanks and deduplicates`() {
        val commands = parseRollback(
            sequenceOf(
                "# NOIR rollback",
                "",
                "adb -s PLK110 shell cmd appops set --user 0 com.example PROJECT_MEDIA default",
                "adb -s PLK110 shell pm install-existing --user 0 com.example",
                "adb -s PLK110 shell pm install-existing --user 0 com.example"
            ),
            "rollback.txt"
        )
        assertEquals(2, commands.size)
        assertEquals("PLK110", commands[0].serial)
        assertEquals("rollback.txt", commands[0].source)
        assertTrue(commands[0].command.startsWith("cmd appops set"))
    }

    @Test
    fun `serial override replaces the file serial`() {
        val commands = parseRollback(
            sequenceOf("adb -s OLD shell cmd appops set com.example OP default"),
            "rollback.txt",
            serialOverride = "NEW"
        )
        assertEquals("NEW", commands.single().serial)
    }

    @Test
    fun `executes rollback commands and reports success`() {
        if (Platform.isWindows) return
        val adb = fakeAdb()
        val commands = parseRollback(
            sequenceOf(
                "adb -s PLK110 shell cmd appops set --user 0 com.example PROJECT_MEDIA default",
                "adb -s PLK110 shell pm install-existing --user 0 com.example"
            ),
            "rollback.txt"
        )
        val results = undoRollback(adb, commands)
        assertEquals(2, results.size)
        assertTrue(results.all { it.ok })
        assertTrue(renderUndo("noir-out", results).contains("restored 2/2"))
        val root = JsonParser.parseString(renderUndoJson("noir-out", results)).asJsonObject
        assertTrue(root.get("ok").asBoolean)
        assertEquals(2, root.getAsJsonArray("commands").size())
    }

    @Test
    fun `reports a failed rollback and exits non-zero`() {
        if (Platform.isWindows) return
        val adb = fakeAdb()
        val commands = parseRollback(
            sequenceOf("adb -s PLK110 shell fail"),
            "rollback.txt"
        )
        val results = undoRollback(adb, commands)
        assertFalse(results.single().ok)
        assertTrue(renderUndo("noir-out", results).contains("1 failed"))
    }

    @Test
    fun `missing serial is an error unless a default is supplied`() {
        if (Platform.isWindows) return
        val commands = parseRollback(
            sequenceOf("adb shell cmd appops set com.example OP default"),
            "rollback.txt"
        )
        val adb = fakeAdb()
        assertFalse(undoRollback(adb, commands).single().ok)
        assertTrue(undoRollback(adb, commands, defaultSerial = "PLK110").single().ok)
    }

    @Test
    fun `dry run json lists commands without applying`() {
        val commands = parseRollback(
            sequenceOf("adb -s PLK110 shell cmd appops set com.example OP default"),
            "rollback.txt"
        )
        val root = JsonParser.parseString(renderUndoPlanJson("noir-out", commands)).asJsonObject
        assertFalse(root.get("applied").asBoolean)
        assertEquals(1, root.getAsJsonArray("commands").size())
        assertTrue(renderUndoPlan("noir-out", commands).contains("dry"))
    }
}
