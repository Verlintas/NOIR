/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import com.google.gson.JsonParser
import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SigningTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = Files.createTempDirectory("noir-signing-test").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun report(name: String = "report.json", body: String = """{"apps":[{"package":"com.example.a","score":12}]}"""): File =
        File(dir, name).apply { writeText(body) }

    @Test
    fun `signs a report and verifies the exact bytes`() {
        val report = report()
        val keyFile = File(dir, "keys/report-signing.pk8")
        val (key, created) = loadOrCreateSigningKey(keyFile)
        assertTrue(created)
        assertTrue(keyFile.isFile)
        assertTrue(publicKeyFile(keyFile).isFile)

        val sigFile = File(dir, SIGNATURE_FILE)
        val info = signReportFile(report, key, sigFile)
        assertTrue(sigFile.isFile)

        val json = JsonParser.parseString(sigFile.readText()).asJsonObject
        assertEquals("Ed25519", json.get("algorithm").asString)
        assertEquals(info.sha256, json.get("sha256").asString)
        assertEquals(info.keyId, json.get("keyId").asString)

        val outcome = verifyReportFile(report, sigFile)
        assertTrue(outcome.ok, outcome.reason)
        assertEquals(info.sha256, outcome.sha256)
    }

    @Test
    fun `tampering with one byte invalidates the signature`() {
        val report = report()
        val (key, _) = loadOrCreateSigningKey(File(dir, "k.pk8"))
        val sigFile = File(dir, SIGNATURE_FILE)
        signReportFile(report, key, sigFile)

        report.writeText(report.readText().replace("12", "13"))
        val outcome = verifyReportFile(report, sigFile)
        assertFalse(outcome.ok)
        val reason = outcome.reason ?: ""
        assertTrue(reason.contains("signature") || reason.contains("sha256"))
    }

    @Test
    fun `a signature from another key does not verify`() {
        val report = report()
        val (keyA, _) = loadOrCreateSigningKey(File(dir, "a.pk8"))
        val (keyB, _) = loadOrCreateSigningKey(File(dir, "b.pk8"))
        signReportFile(report, keyA, File(dir, "a.sig.json"))
        signReportFile(report, keyB, File(dir, "b.sig.json"))

        val outcome = verifyReportFile(report, File(dir, "b.sig.json"))
        assertTrue(outcome.ok)

        // Swap in a signature made by A over different bytes; B's public key must reject it.
        val other = File(dir, "other.json").apply { writeText("""{"apps":[]}""") }
        signReportFile(other, keyA, File(dir, "other.sig.json"))
        val swapped = File(dir, "swapped.sig.json")
        val sigB = JsonParser.parseString(File(dir, "b.sig.json").readText()).asJsonObject
        val sigOther = JsonParser.parseString(File(dir, "other.sig.json").readText()).asJsonObject
        sigB.addProperty("signature", sigOther.get("signature").asString)
        swapped.writeText(sigB.toString())

        assertFalse(verifyReportFile(report, swapped).ok)
    }

    @Test
    fun `loading an existing key pair does not regenerate it`() {
        val keyFile = File(dir, "keys/report-signing.pk8")
        val (first, created) = loadOrCreateSigningKey(keyFile)
        assertTrue(created)
        val (second, again) = loadOrCreateSigningKey(keyFile)
        assertFalse(again)
        assertEquals(keyId(first.publicKey.encoded), keyId(second.publicKey.encoded))
    }

    @Test
    fun `incomplete key pair is rejected`() {
        val keyFile = File(dir, "keys/report-signing.pk8")
        generateSigningKey(keyFile, force = false)
        publicKeyFile(keyFile).delete()
        val error = runCatching { loadOrCreateSigningKey(keyFile) }.exceptionOrNull()
        assertTrue(error is NoirException)
    }
}
