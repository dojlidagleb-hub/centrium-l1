package org.centrium.frontier

import android.content.Context
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

internal data class Hardware(val p256: String, val mac: String, val aes: String)

/** Each algorithm may land at a different security level. Read actual KeyInfo after provisioning. */
internal class AndroidDevice private constructor(
    private val signer: PrivateKey,
    private val macKey: SecretKey,
    private val aesKey: SecretKey,
    private val certificates: List<ByteArray>,
    override val point: ByteArray
) : Device {
    override fun sign(body: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(signer)
        update(body)
        P256.compact(sign())
    }

    override fun hmac(body: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(macKey)
        doFinal(body)
    }

    fun journal(dir: File) = Journal(dir, aesKey) { directory ->
        val fd = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }

    fun attest(rpc: Rpc, challenge: ByteArray) = rpc.attest(challenge, this, certificates)

    fun hardware(): Hardware {
        fun secret(key: SecretKey) = level {
            (SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo)
                .securityLevel
        }
        return Hardware(
            level { KeyFactory.getInstance("EC", PROVIDER).getKeySpec(signer, KeyInfo::class.java).securityLevel },
            secret(macKey), secret(aesKey)
        )
    }

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private const val PREFIX = "centrium.frontier.v1"
        private const val EC = "$PREFIX.sign"
        private const val MAC = "$PREFIX.hmac"
        private const val AES = "$PREFIX.wrap"

        private fun level(read: () -> Int): String = try {
            when (read()) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Software"
                else -> "Неизвестно"
            }
        } catch (_: Exception) { "Неизвестно" }

        private fun store() = KeyStore.getInstance(PROVIDER).apply { load(null) }

        fun load(): AndroidDevice {
            val ks = store()
            val signing = requireNotNull(ks.getKey(EC, null) as? PrivateKey) { "Нет ключа подписи" }
            val mac = requireNotNull(ks.getKey(MAC, null) as? SecretKey) { "Нет HMAC" }
            val aes = requireNotNull(ks.getKey(AES, null) as? SecretKey) { "Нет AES" }
            val chain = requireNotNull(ks.getCertificateChain(EC))
            return AndroidDevice(signing, mac, aes, chain.map { it.encoded }, P256.point(chain.first().publicKey.encoded))
        }

        /** For a new wallet only. Never replace a provisioned alias, even after an interrupted setup. */
        @Synchronized
        fun provision(context: Context, challenge: ByteArray?, log: Trace): AndroidDevice {
            val strong = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            val ks = store()
            fun create(alias: String, type: String, issue: (Boolean) -> Unit) {
                if (ks.containsAlias(alias)) return
                if (strong) {
                    try {
                        issue(true)
                        return
                    } catch (e: Exception) {
                        log("KEY", "$type · StrongBox недоступен · ${e.javaClass.simpleName}")
                        if (ks.containsAlias(alias)) return
                    }
                }
                issue(false)
            }
            fun ec(sb: Boolean, nonce: ByteArray?) {
                val spec = KeyGenParameterSpec.Builder(EC, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setIsStrongBoxBacked(sb)
                if (nonce != null) spec.setAttestationChallenge(nonce)
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply {
                    initialize(spec.build())
                }.generateKeyPair()
            }
            try {
                create(EC, "P-256") { ec(it, challenge) }
            } catch (e: Exception) {
                if (challenge == null) throw e
                log("KEY", "Создание с аттестацией недоступно · ${e.javaClass.simpleName}")
                create(EC, "P-256") { ec(it, null) }
            }
            create(MAC, "HMAC") { sb ->
                val spec = KeyGenParameterSpec.Builder(MAC, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setKeySize(256).setDigests(KeyProperties.DIGEST_SHA256).setIsStrongBoxBacked(sb).build()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, PROVIDER).apply { init(spec) }.generateKey()
            }
            create(AES, "AES") { sb ->
                val spec = KeyGenParameterSpec.Builder(AES, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true).setIsStrongBoxBacked(sb).build()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(spec) }.generateKey()
            }
            return load().also {
                val info = it.hardware()
                log("KEY", "P-256 ${info.p256} · HMAC ${info.mac} · AES ${info.aes}")
            }
        }
    }
}
