/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.cli

import app.noir.core.platform.Platform
import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.OffsetDateTime
import java.util.Base64

/** Default file name written next to report.json. */
internal const val SIGNATURE_FILE = "report.sig.json"

internal fun signingKeyDir(): File = File(noirHome(), "keys")

internal fun defaultSigningKey(): File = File(signingKeyDir(), "report-signing.pk8")

internal fun publicKeyFile(privateKey: File): File =
    File(privateKey.parentFile, privateKey.nameWithoutExtension + ".pub")

internal data class SigningKey(val privateKey: PrivateKey, val publicKey: PublicKey)

private fun restrict(file: File) {
    // POSIX permissions are a no-op on Windows; never fail because of them.
    runCatching {
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
    }
}

internal fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

internal fun keyId(encodedPublicKey: ByteArray): String = "sha256:" + sha256Hex(encodedPublicKey).take(16)

/**
 * Creates an Ed25519 key pair. The private key is PKCS#8 DER, the public key
 * X.509 SPKI DER, both raw so any standard crypto tool can read them.
 */
internal fun generateSigningKey(keyFile: File, force: Boolean): SigningKey {
    val pubFile = publicKeyFile(keyFile)
    if (!force && (keyFile.exists() || pubFile.exists())) {
        throw NoirException(
            t("签名密钥已存在：${keyFile.path}", "signing key already exists: ${keyFile.path}"),
            t(
                "加 --force 覆盖它（已有签名仍然可以验证，但不能再签新报告）。",
                "Use --force to replace it (old signatures still verify, but you cannot sign new reports)."
            )
        )
    }
    keyFile.parentFile?.mkdirs()
    val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    keyFile.writeBytes(pair.private.encoded)
    pubFile.writeBytes(pair.public.encoded)
    restrict(keyFile)
    return SigningKey(pair.private, pair.public)
}

/** Loads the key pair, creating it on first use. Returns (key, created). */
internal fun loadOrCreateSigningKey(keyFile: File): Pair<SigningKey, Boolean> {
    val pubFile = publicKeyFile(keyFile)
    val hasKey = keyFile.isFile
    val hasPub = pubFile.isFile
    if (hasKey && hasPub) {
        val factory = KeyFactory.getInstance("Ed25519")
        val privateKey = factory.generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
        val publicKey = factory.generatePublic(X509EncodedKeySpec(pubFile.readBytes()))
        return SigningKey(privateKey, publicKey) to false
    }
    if (hasKey != hasPub) {
        throw NoirException(
            t("签名密钥不完整：${keyFile.path}", "signing key is incomplete: ${keyFile.path}"),
            t(
                "私钥和公钥必须成对存在。运行 noir keygen --force 重新生成。",
                "The private and public key must exist together. Run noir keygen --force to create a new pair."
            )
        )
    }
    return generateSigningKey(keyFile, force = false) to true
}

internal data class SignatureInfo(
    val file: String,
    val size: Long,
    val sha256: String,
    val signedAt: String,
    val keyId: String,
    val publicKey: String,
    val signature: String
)

private val SIGNATURE_JSON = GsonBuilder()
    .setPrettyPrinting()
    .disableHtmlEscaping()
    .create()

private fun renderSignature(info: SignatureInfo): String {
    val root = JsonObject().apply {
        addProperty("version", 1)
        addProperty("algorithm", "Ed25519")
        addProperty("file", info.file)
        addProperty("size", info.size)
        addProperty("sha256", info.sha256)
        addProperty("signedAt", info.signedAt)
        addProperty("keyId", info.keyId)
        addProperty("publicKey", info.publicKey)
        addProperty("signature", info.signature)
    }
    return SIGNATURE_JSON.toJson(root)
}

/**
 * Signs the exact bytes of report.json. Signing the file rather than a
 * re-serialised model means any edit — a changed score, a removed app, a
 * reformatted number — invalidates the signature.
 */
internal fun signReportFile(report: File, key: SigningKey, out: File): SignatureInfo {
    val bytes = report.readBytes()
    val signature = Signature.getInstance("Ed25519").run {
        initSign(key.privateKey)
        update(bytes)
        sign()
    }
    val spki = key.publicKey.encoded
    val info = SignatureInfo(
        file = report.name,
        size = bytes.size.toLong(),
        sha256 = sha256Hex(bytes),
        signedAt = OffsetDateTime.now().toString(),
        keyId = keyId(spki),
        publicKey = Base64.getEncoder().encodeToString(spki),
        signature = Base64.getEncoder().encodeToString(signature)
    )
    out.parentFile?.mkdirs()
    out.writeText(renderSignature(info))
    return info
}

internal data class VerifyOutcome(
    val ok: Boolean,
    val reason: String?,
    val file: String,
    val sha256: String,
    val declaredSha256: String,
    val keyId: String,
    val signedAt: String
)

internal fun verifyReportFile(report: File, sigFile: File): VerifyOutcome {
    val root = runCatching {
        JsonParser.parseString(sigFile.readText()).asJsonObject
    }.getOrElse {
        throw NoirException(
            t("签名文件不是有效 JSON：${sigFile.path}", "signature file is not valid JSON: ${sigFile.path}")
        )
    }
    val declaredSha = root.get("sha256")?.takeIf { !it.isJsonNull }?.asString ?: ""
    val key = root.get("keyId")?.takeIf { !it.isJsonNull }?.asString ?: ""
    val signedAt = root.get("signedAt")?.takeIf { !it.isJsonNull }?.asString ?: ""
    val publicKey = root.get("publicKey")?.takeIf { !it.isJsonNull }?.asString
    val signature = root.get("signature")?.takeIf { !it.isJsonNull }?.asString
    val bytes = report.readBytes()
    val actual = sha256Hex(bytes)

    fun outcome(ok: Boolean, reason: String?) =
        VerifyOutcome(ok, reason, report.name, actual, declaredSha, key, signedAt)

    if (publicKey.isNullOrBlank() || signature.isNullOrBlank()) {
        return outcome(false, "signature file is missing publicKey or signature")
    }
    val verified = runCatching {
        val factory = KeyFactory.getInstance("Ed25519")
        val pub = factory.generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(publicKey)))
        val sig = Base64.getDecoder().decode(signature)
        Signature.getInstance("Ed25519").run {
            initVerify(pub)
            update(bytes)
            verify(sig)
        }
    }.getOrDefault(false)
    if (!verified) return outcome(false, "Ed25519 signature does not match report.json")
    if (actual != declaredSha) return outcome(false, "sha256 does not match the signature file")
    return outcome(true, null)
}
